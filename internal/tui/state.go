package tui

import (
	"strconv"
	"strings"

	"github.com/Aero123421/h1ctl/internal/config"
)

// undoEntry is the draft as it was before one staged edit.
type undoEntry struct {
	label  string
	before config.Config
}

// staged is the edit model: original is the last saved (or, when the file
// is untrusted, the safe baseline) config, draft holds staged edits, and
// undo holds a snapshot of the draft before each edit. Only edit mutates the
// draft, so every change is undoable and shows up in Diff.
type staged struct {
	original config.Config
	draft    config.Config
	undo     []undoEntry
}

func newStaged(original, draft config.Config) staged {
	return staged{original: original.Clone(), draft: draft.Clone()}
}

// Diff lists every staged change against original, in config.Diff order.
func (s staged) Diff() []config.Change { return config.Diff(s.original, s.draft) }

// HasRiskierChange reports whether saving would grant agents more room.
func (s staged) HasRiskierChange() bool { return config.HasLooser(s.Diff()) }

// edit applies mutate to a copy of the draft. It records an undo snapshot
// and reports true only when the draft actually changed. label names the
// edit for the undo toast; empty means "describe the changes".
func (s *staged) edit(label string, mutate func(*config.Config)) bool {
	next := s.draft.Clone()
	mutate(&next)
	next.Normalize()
	changes := config.Diff(s.draft, next)
	if len(changes) == 0 {
		return false
	}
	if label == "" {
		label = describe(changes)
	}
	s.undo = append(s.undo, undoEntry{label: label, before: s.draft})
	s.draft = next
	return true
}

// undoLast restores the draft from before the latest edit.
func (s *staged) undoLast() (label string, ok bool) {
	if len(s.undo) == 0 {
		return "", false
	}
	last := s.undo[len(s.undo)-1]
	s.undo = s.undo[:len(s.undo)-1]
	s.draft = last.before
	return last.label, true
}

// commit makes a saved config the new baseline and forgets the undo history.
func (s *staged) commit(saved config.Config) {
	s.original = saved.Clone()
	s.draft = saved.Clone()
	s.undo = nil
}

// maxDescribed bounds describe so undo toasts stay on one line.
const maxDescribed = 2

func describe(changes []config.Change) string {
	parts := make([]string, 0, maxDescribed+1)
	for i, c := range changes {
		if i == maxDescribed {
			parts = append(parts, "+"+strconv.Itoa(len(changes)-maxDescribed))
			break
		}
		parts = append(parts, c.String())
	}
	return strings.Join(parts, ", ")
}
