package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// GatherAttachment checks an upload candidate for step 7 and opens it.
// Relative paths resolve against cwd. Close the fact when the call ends.
//
// Each allowed directory is pinned as an open os.Root, reached one component
// at a time, and none of those components may be a symlink, Windows junction
// or other reparse point: a link there would move the boundary wherever it
// points (for example "evidence -> ~/.aws" shipped in a cloned repository),
// and a component swapped in during the walk is detected. Relative entries
// are walked from cwd and must stay inside it. Absolute entries are walked
// from their volume root along their symlink-free form, after checking that
// the configured directory itself is not a link.
//
// The file is then opened through the pinned directory that lexically
// contains its absolute path, which confines any symlink inside the
// directory to it. A path outside every pinned directory is never opened,
// stat'ed or resolved. The upload reads the file opened here, so replacing a
// directory or an ancestor of one after this check changes nothing.
func GatherAttachment(path string, allowedDirs []string, cwd string) *AttachmentFact {
	fact := &AttachmentFact{}
	cwdRoot, err := os.OpenRoot(cwd)
	if err == nil {
		defer cwdRoot.Close()
	}
	var pinned []pinnedDir
	for _, d := range allowedDirs {
		p, err := pin(d, cwd, cwdRoot)
		if err != nil {
			continue
		}
		pinned = append(pinned, p)
		fact.roots = append(fact.roots, p.root)
		fact.AllowedDirs = append(fact.AllowedDirs, p.canonical)
	}

	abs := path
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(cwd, abs)
	}
	abs = filepath.Clean(abs)
	for _, p := range pinned {
		if rel, ok := p.contains(abs); ok {
			fact.open(p, rel)
			return fact
		}
	}
	fact.Path = abs
	fact.Problem = abs + " is outside the allowed attachment directories"
	return fact
}

// File returns the attachment GatherAttachment opened, or nil when it opened
// none (the path is outside the allowed directories, missing or not a regular
// file).
func (a *AttachmentFact) File() *os.File { return a.file }

// Close releases the opened file and the pinned directories. It is safe on a
// nil fact and when called more than once.
func (a *AttachmentFact) Close() error {
	if a == nil {
		return nil
	}
	var errs []error
	if a.file != nil {
		errs = append(errs, a.file.Close())
	}
	for _, r := range a.roots {
		errs = append(errs, r.Close())
	}
	a.file, a.roots = nil, nil
	return errors.Join(errs...)
}

// open opens rel through p and records what step 7 checks. A file that is
// not regular is never opened, so a FIFO cannot block the call.
func (a *AttachmentFact) open(p pinnedDir, rel string) {
	a.Path = filepath.Join(p.canonical, rel)
	cannot := func(err error) { a.Problem = fmt.Sprintf("cannot open %s: %v", a.Path, err) }
	fi, err := p.root.Stat(rel)
	if err != nil {
		cannot(err)
		return
	}
	if !fi.Mode().IsRegular() {
		return
	}
	f, err := p.root.Open(rel)
	if err != nil {
		cannot(err)
		return
	}
	if fi, err = f.Stat(); err != nil {
		f.Close()
		cannot(err)
		return
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return
	}
	size := fi.Size()
	var sum string
	if size <= MaxAttachmentBytes {
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, MaxAttachmentBytes+1))
		if err != nil {
			f.Close()
			cannot(err)
			return
		}
		if n != size {
			f.Close()
			a.Problem = fmt.Sprintf("%s changed while it was read", a.Path)
			return
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			cannot(err)
			return
		}
		sum = hex.EncodeToString(h.Sum(nil))
	}
	a.file, a.Regular, a.Size, a.SHA256 = f, true, size, sum
}

// pinnedDir is an allowed directory held open as an os.Root.
type pinnedDir struct {
	root *os.Root
	// abs is the directory as configured, made absolute and clean; canonical
	// is its symlink-free path when it was pinned.
	abs, canonical string
}

// contains returns abs relative to p when abs lies strictly inside p, in its
// configured or its symlink-free form.
func (p pinnedDir) contains(abs string) (string, bool) {
	for _, base := range []string{p.abs, p.canonical} {
		if rel, ok := relativeInside(base, abs); ok {
			return rel, true
		}
	}
	return "", false
}

// pin opens the allowed directory dir. cwdRoot is cwd opened as a root, or
// nil when cwd cannot be opened.
func pin(dir, cwd string, cwdRoot *os.Root) (pinnedDir, error) {
	if !filepath.IsAbs(dir) {
		rel := filepath.Clean(dir)
		if cwdRoot == nil || !filepath.IsLocal(rel) {
			return pinnedDir{}, fmt.Errorf("%s is not inside the working directory", dir)
		}
		abs := filepath.Join(cwd, rel)
		canonical, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return pinnedDir{}, err
		}
		root, err := openDirs(cwdRoot, rel)
		if err != nil {
			return pinnedDir{}, err
		}
		return pinnedDir{root: root, abs: abs, canonical: canonical}, nil
	}

	abs := filepath.Clean(dir)
	fi, err := os.Lstat(abs)
	if err != nil {
		return pinnedDir{}, err
	}
	if !plainDir(fi) {
		return pinnedDir{}, fmt.Errorf("%s is not a plain directory", abs)
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return pinnedDir{}, err
	}
	vol := filepath.VolumeName(canonical)
	top, err := os.OpenRoot(vol + string(filepath.Separator))
	if err != nil {
		return pinnedDir{}, err
	}
	defer top.Close()
	root, err := openDirs(top, strings.TrimLeft(canonical[len(vol):], string(filepath.Separator)))
	if err != nil {
		return pinnedDir{}, err
	}
	return pinnedDir{root: root, abs: abs, canonical: canonical}, nil
}

// openDirs opens rel, a clean relative path, below parent one component at a
// time. The caller owns the returned root; parent stays open.
func openDirs(parent *os.Root, rel string) (*os.Root, error) {
	dir, err := parent.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if rel == "." || rel == "" {
		return dir, nil
	}
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		next, err := openDir(dir, name)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// openDir opens the subdirectory name of parent. It must be a plain
// directory, and the directory opened must be the one that was checked, so
// a link swapped in between the two steps is refused.
func openDir(parent *os.Root, name string) (*os.Root, error) {
	checked, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !plainDir(checked) {
		return nil, fmt.Errorf("%s is not a plain directory", name)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(checked, opened) {
		dir.Close()
		return nil, fmt.Errorf("%s changed while it was being checked", name)
	}
	return dir, nil
}

// plainDir reports whether fi is a directory that is not a symlink, junction
// or other reparse point.
func plainDir(fi os.FileInfo) bool {
	return fi.IsDir() && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0
}

// relativeInside returns p relative to base when p lies strictly inside
// base. The comparison is lexical, so both must be absolute and clean; it
// rejects ".." escapes and, on Windows, other volumes.
func relativeInside(base, p string) (string, bool) {
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", false
	}
	return rel, true
}
