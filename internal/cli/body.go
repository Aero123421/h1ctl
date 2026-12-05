package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// maxBodyBytes bounds request bodies read from --file or stdin.
const maxBodyBytes = 2 << 20

// readBody loads the --file document, validates its attributes against the
// registry and builds the JSON:API request document. The document may be the
// attributes object itself or a full {"data":{"type":..,"attributes":{..}}}.
// Relative paths resolve against cwd and "-" reads stdin. Call it only after
// policy.Precheck passed, so a blocked call never touches the file.
func (inv *invocation) readBody(stdin io.Reader, cwd string) error {
	t := inv.tool
	raw, err := readLimited(inv.bodyFile, stdin, cwd)
	if err != nil {
		return err
	}
	attrs, err := decodeAttributes(t, inv.path["id"], raw)
	if err != nil {
		return usage("--file: %v", err)
	}
	if err := inv.applyProgram(t.Body, attrs); err != nil {
		return err
	}
	for _, f := range t.Body.Fields {
		v, ok := attrs[f.Name]
		if !ok {
			if f.Required {
				return usage("--file: missing required attribute %q (%s)", f.Name, f.Description.EN)
			}
			continue
		}
		if err := checkField(f, v); err != nil {
			return usage("--file: %v", err)
		}
	}
	for name := range attrs {
		if _, ok := t.Body.Field(name); !ok {
			return usage("--file: unknown attribute %q; allowed: %s", name, fieldNames(t.Body))
		}
	}
	doc, err := json.Marshal(map[string]any{"data": map[string]any{"type": t.Body.Type, "attributes": attrs}})
	if err != nil {
		return fmt.Errorf("encoding the request body: %w", err)
	}
	inv.body, inv.attrs = doc, attrs
	return nil
}

func readLimited(file string, stdin io.Reader, cwd string) ([]byte, error) {
	var r io.Reader
	if file == "-" {
		if stdin == nil {
			return nil, usage("--file - needs a request body on stdin")
		}
		r = stdin
	} else {
		path := file
		if !filepath.IsAbs(path) {
			path = filepath.Join(cwd, path)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, usage("--file: %v", err)
		}
		if fi.Mode()&os.ModeNamedPipe != 0 || fi.Mode()&os.ModeSocket != 0 || fi.Mode()&os.ModeDevice != 0 {
			return nil, usage("--file: %s is not a regular file", file)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, usage("--file: %v", err)
		}
		defer f.Close()
		if fi, err = f.Stat(); err != nil {
			return nil, usage("--file: %v", err)
		}
		if !fi.Mode().IsRegular() {
			return nil, usage("--file: %s is not a regular file", file)
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBodyBytes+1))
	if err != nil {
		return nil, usage("--file: %v", err)
	}
	if len(data) > maxBodyBytes {
		return nil, usage("--file: the request body is larger than %d bytes", maxBodyBytes)
	}
	return data, nil
}

func decodeAttributes(t tools.Tool, expectedID string, raw []byte) (map[string]any, error) {
	b := t.Body
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, errors.New("not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON object")
	}
	data, wrapped := doc["data"]
	if !wrapped {
		return doc, nil
	}
	if len(doc) != 1 {
		return nil, errors.New(`a JSON:API document may only contain "data"`)
	}
	obj, ok := data.(map[string]any)
	if !ok {
		return nil, errors.New(`"data" must be an object`)
	}
	if typ, ok := obj["type"]; ok && typ != b.Type {
		return nil, fmt.Errorf(`"data.type" must be %q`, b.Type)
	}
	for k := range obj {
		if k == "id" && t.Method == "PATCH" {
			gotID := idString(obj["id"])
			if expectedID != "" && gotID != expectedID {
				return nil, fmt.Errorf(`"data.id" (%q) does not match --id %q`, gotID, expectedID)
			}
			continue
		}
		if k != "type" && k != "attributes" {
			return nil, fmt.Errorf(`unexpected key "data.%s"`, k)
		}
	}
	attrs, ok := obj["attributes"].(map[string]any)
	if !ok {
		return nil, errors.New(`"data.attributes" must be an object`)
	}
	return attrs, nil
}

// applyProgram reconciles --program with the body's team_handle.
func (inv *invocation) applyProgram(b *tools.Body, attrs map[string]any) error {
	if _, ok := b.Field("team_handle"); !ok {
		return nil
	}
	if raw, ok := attrs["team_handle"]; ok {
		s, isStr := raw.(string)
		if !isStr || !tools.ValidHandle(s) {
			return usage("--file: team_handle must be a program handle such as \"security\"")
		}
		h := tools.NormalizeHandle(s)
		if inv.program != "" && inv.program != h {
			return usage("--program %q does not match team_handle %q in --file", inv.program, h)
		}
		inv.program = h
		attrs["team_handle"] = h
		return nil
	}
	if inv.program != "" {
		attrs["team_handle"] = inv.program
	}
	return nil
}

func checkField(f tools.BodyField, v any) error {
	switch f.Kind {
	case tools.KindInteger:
		n, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("attribute %q must be a number", f.Name)
		}
		if i, err := n.Int64(); err != nil || i < 1 {
			return fmt.Errorf("attribute %q must be a positive whole number", f.Name)
		}
	case tools.KindBoolean:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("attribute %q must be true or false", f.Name)
		}
	default:
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return fmt.Errorf("attribute %q must be a non-empty string", f.Name)
		}
		if len(f.Enum) > 0 && !slices.Contains(f.Enum, s) {
			return fmt.Errorf("attribute %q must be one of %s", f.Name, strings.Join(f.Enum, ", "))
		}
	}
	return nil
}

func fieldNames(b *tools.Body) string {
	names := make([]string, len(b.Fields))
	for i, f := range b.Fields {
		names[i] = f.Name
	}
	return strings.Join(names, ", ")
}
