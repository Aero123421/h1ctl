package tui

import (
	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

func (m *Model) openReview() tea.Cmd {
	if ok, why := m.canSave(); !ok {
		return m.notify(toastWarn, tr(m.lang(), why))
	}
	if m.trust != config.StateTampered && len(m.st.Diff()) == 0 {
		return m.notify(toastInfo, tr(m.lang(), mNoChanges))
	}
	m.overlay = &reviewOverlay{resign: m.trust == config.StateTampered}
	return nil
}

// saveCmd signs and writes cfg: Recover for a tampered config, otherwise
// Save against the loaded revision.
func (m Model) saveCmd(cfg config.Config) tea.Cmd {
	b, rev, recovering := m.backend, m.st.original.Revision, m.trust == config.StateTampered
	return func() tea.Msg {
		if recovering {
			c, err := b.Recover(cfg)
			return saveMsg{c, err, true}
		}
		c, err := b.Save(cfg, rev)
		return saveMsg{c, err, false}
	}
}

func (m *Model) saveDone(msg saveMsg) tea.Cmd {
	if m.wizard != nil {
		return m.wizard.saved(m, msg)
	}
	o, ok := m.overlay.(*reviewOverlay)
	if !ok {
		return nil
	}
	o.saving = false
	if msg.err != nil {
		o.err = msg.err
		return nil
	}
	changes := m.st.Diff()
	m.commit(msg.cfg)
	m.overlay = nil
	if msg.recover {
		return m.notify(toastInfo, tr(m.lang(), mRecovered))
	}
	return m.notify(toastInfo, savedText(m.lang(), changes))
}

// commit records a successful save or recovery.
func (m *Model) commit(saved config.Config) {
	m.st.commit(saved)
	m.trust, m.problem = config.StateVerified, ""
	c := saved.Clone()
	m.saved = &c
}

func savedText(lang config.Language, changes []config.Change) string {
	if lang == config.LangEN {
		return config.Summary(changes)
	}
	return trf(lang, mSavedCountFmt, len(changes))
}

// summary is the post-exit line. A session that created the first config or
// re-signed a tampered one had no trusted config to diff against, so it
// reports the result against the defaults; otherwise it lists every change
// between the session's start and the last save. The CLI prints it to the
// terminal, so its config values are escaped like the screen's.
func (m Model) summary() string {
	if m.saved == nil {
		return ""
	}
	var s string
	switch m.startTrust {
	case config.StateFirstRun:
		s = config.BaselineSummary("Created", config.Diff(config.Default(), *m.saved))
	case config.StateTampered:
		s = config.BaselineSummary("Re-signed", config.Diff(config.Default(), *m.saved))
	default:
		s = config.Summary(config.Diff(m.start, *m.saved))
	}
	return disp(s)
}
