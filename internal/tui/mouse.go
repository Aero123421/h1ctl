package tui

import (
	tea "charm.land/bubbletea/v2"
)

// handleWheel turns the wheel into up/down key presses, so scrolling
// behaves exactly like the keyboard on every screen.
func (m *Model) handleWheel(msg tea.MouseWheelMsg) tea.Cmd {
	switch msg.Button {
	case tea.MouseWheelUp:
		return m.handleKey(tea.KeyPressMsg{Code: tea.KeyUp})
	case tea.MouseWheelDown:
		return m.handleKey(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	return nil
}

// handleClick selects a tab or a list row under the pointer. Overlays and
// the wizard are keyboard-only.
func (m *Model) handleClick(msg tea.MouseClickMsg) tea.Cmd {
	if msg.Button != tea.MouseLeft || !m.loaded || m.wizard != nil || m.overlay != nil {
		return nil
	}
	th := m.theme()
	w, h := m.size()
	banner := len(m.bannerLines(th, w))
	tabY, bodyY := 1+banner, 3+banner
	switch {
	case msg.Y == tabY:
		x := 0
		for t, label := range m.tabLabels() {
			x += width(label)
			if msg.X < x {
				return m.switchTab(tab(t))
			}
			x += width(tabGap)
		}
	case msg.Y >= bodyY:
		m.clickBody(msg.X, msg.Y-bodyY, w, m.bodyHeight(th, w, h))
	}
	return nil
}

func (m *Model) clickBody(x, y, w, bodyH int) {
	switch m.tab {
	case tabPermissions:
		filterH, listH, panel := m.permsLayout(w, bodyH)
		rows := m.permRows()
		i := m.perms.scroll + y - filterH
		if y >= filterH && y < filterH+listH && i < len(rows) && rows[i].selectable() && (!panel || x < permListW) {
			m.perms.cursor = rows[i].key()
		}
	case tabLog:
		i := m.log.scroll + y - logChrome
		if y >= logChrome && y < logChrome+logListHeight(bodyH) && i < len(m.logEntries()) {
			m.log.cursor = i
		}
	case tabSettings:
		lines := settingLines()
		i := m.settings.scroll + y
		if y < settingsListHeight(bodyH) && i < len(lines) && lines[i].row != nil {
			m.settings.cursor = lines[i].row.id
		}
	}
}
