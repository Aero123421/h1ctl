package tui

import (
	"slices"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func changeStrings(cs []config.Change) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.String()
	}
	return out
}

func TestStagedDiffRiskAndUndo(t *testing.T) {
	s := newStaged(config.Default(), config.Default())
	if len(s.Diff()) != 0 || s.HasRiskierChange() {
		t.Fatal("a fresh draft must have no changes")
	}
	reportsGet, _ := tools.Lookup("reports.get")
	intentsDelete, _ := tools.Lookup("intents.delete")

	if !s.edit("", func(c *config.Config) { c.Mode = config.ModeReadOnly }) {
		t.Fatal("mode change was not staged")
	}
	if s.HasRiskierChange() {
		t.Error("normal -> read-only is stricter, not riskier")
	}
	s.edit("", func(c *config.Config) { c.SetPermission(reportsGet, tools.Allow) })
	if !s.HasRiskierChange() {
		t.Error("ask -> allow must count as a riskier change")
	}
	want := []string{"mode normal->read-only", "reports.get ask->allow"}
	if got := changeStrings(s.Diff()); !slices.Equal(got, want) {
		t.Errorf("Diff = %v, want %v", got, want)
	}

	if s.edit("", func(c *config.Config) { c.SetPermission(intentsDelete, tools.Deny) }) {
		t.Error("an edit that changes nothing must not be staged")
	}
	if len(s.undo) != 2 {
		t.Errorf("undo depth = %d, want 2 (no-op edits push nothing)", len(s.undo))
	}

	label, ok := s.undoLast()
	if !ok || label != "reports.get ask->allow" {
		t.Errorf("undo label = %q, %v", label, ok)
	}
	if s.HasRiskierChange() {
		t.Error("undo did not remove the looser change")
	}
	s.undoLast()
	if len(s.Diff()) != 0 {
		t.Errorf("after undoing everything Diff = %v", changeStrings(s.Diff()))
	}
	if _, ok := s.undoLast(); ok {
		t.Error("undo on an empty stack reported success")
	}
}

func TestStagedPresetAndAllowlistEditsAreUndoable(t *testing.T) {
	s := newStaged(config.Default(), config.Default())
	ro, _ := config.LookupPreset(config.PresetReadOnly)
	s.edit("Read-only", func(c *config.Config) { *c = ro.Apply(*c) })
	s.edit("", func(c *config.Config) { c.Programs.Allowlist = append(c.Programs.Allowlist, "Zeta", "acme") })
	if got := s.draft.Programs.Allowlist; !slices.Equal(got, []string{"acme", "zeta"}) {
		t.Errorf("allowlist = %v, want normalized [acme zeta]", got)
	}
	label, _ := s.undoLast()
	if label != "programs.allowlist +acme, programs.allowlist +zeta" {
		t.Errorf("undo label = %q", label)
	}
	if label, _ := s.undoLast(); label != "Read-only" {
		t.Errorf("undo label = %q, want the preset name", label)
	}
	if len(s.Diff()) != 0 {
		t.Errorf("Diff after undo = %v", changeStrings(s.Diff()))
	}
}

func TestStagedCommitReplacesBaseline(t *testing.T) {
	s := newStaged(config.Default(), config.Default())
	s.edit("", func(c *config.Config) { c.Mode = config.ModeStopped })
	saved := s.draft.Clone()
	saved.Revision = 4
	s.commit(saved)
	if len(s.Diff()) != 0 || len(s.undo) != 0 || s.original.Revision != 4 {
		t.Errorf("after commit: diff %v, undo %d, revision %d", s.Diff(), len(s.undo), s.original.Revision)
	}
}
