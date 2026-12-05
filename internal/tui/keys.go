package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// keyID names one row of the keybinding table.
type keyID int

const (
	keyMove keyID = iota
	keyChange
	keyTab
	keyFilter
	keyEnter
	keySave
	keyUndo
	keyPresets
	keyHelp
	keyEsc
	keyQuit
	keyInterrupt
	keyBlocked
	keyReset
	keyYes
	keyCopy
	keyCount
)

// glyphText is a label in both glyph sets.
type glyphText struct{ unicode, ascii string }

func (g glyphText) in(gs glyphSet) string {
	if gs.ascii {
		return g.ascii
	}
	return g.unicode
}

// binding is the single source of truth for one key: what it matches, how
// it is labeled in the footer, the help overlay and README.md, and what it
// does. Footer hints refer to bindings by keyID, so a key can never be
// documented one way and handled another.
type binding struct {
	match key.Binding
	// label is the full key label (help overlay, README); short is the
	// footer label.
	label, short glyphText
	help         tools.Text
}

func newBinding(keys []string, label, short glyphText, help tools.Text) binding {
	return binding{match: key.NewBinding(key.WithKeys(keys...)), label: label, short: short, help: help}
}

func same(s string) glyphText { return glyphText{s, s} }

// bindings is indexed by keyID; its order is the help and README order.
var bindings = [keyCount]binding{
	keyMove: newBinding([]string{"up", "down", "k", "j"},
		glyphText{"↑↓ j/k", "up/down j/k"}, glyphText{"↑↓", "j/k"},
		tools.Text{EN: "Move", JA: "移動"}),
	keyChange: newBinding([]string{"left", "right", "h", "l"},
		glyphText{"←→ h/l", "left/right h/l"}, glyphText{"←→", "h/l"},
		tools.Text{EN: "Change value", JA: "値を変更"}),
	keyTab: newBinding([]string{"tab", "1", "2", "3"},
		same("tab 1 2 3"), same("tab"),
		tools.Text{EN: "Switch screen", JA: "画面の切り替え"}),
	keyFilter: newBinding([]string{"/"},
		same("/"), same("/"),
		tools.Text{EN: "Live filter (Permissions)", JA: "絞り込み (権限タブ)"}),
	keyEnter: newBinding([]string{"enter"},
		same("enter"), same("enter"),
		tools.Text{EN: "Open / confirm (saves stricter-only changes)", JA: "開く / 確定 (厳しくなる変更だけなら保存)"}),
	keySave: newBinding([]string{"s"},
		same("s"), same("s"),
		tools.Text{EN: "Save (review the diff first)", JA: "保存 (差分を確認してから)"}),
	keyUndo: newBinding([]string{"u"},
		same("u"), same("u"),
		tools.Text{EN: "Undo last staged change", JA: "直前の変更を取り消す"}),
	keyPresets: newBinding([]string{"p"},
		same("p"), same("p"),
		tools.Text{EN: "Presets", JA: "プリセット"}),
	keyHelp: newBinding([]string{"?"},
		same("?"), same("?"),
		tools.Text{EN: "Full help", JA: "ヘルプ"}),
	keyEsc: newBinding([]string{"esc"},
		same("esc"), same("esc"),
		tools.Text{EN: "Back / close overlay / clear filter", JA: "戻る / 閉じる / 絞り込み解除"}),
	keyQuit: newBinding([]string{"q"},
		same("q"), same("q"),
		tools.Text{EN: "Quit (asks first if there are unsaved changes)", JA: "終了 (未保存の変更があれば確認)"}),
	keyInterrupt: newBinding([]string{"ctrl+c"},
		same("ctrl+c"), same("ctrl+c"),
		tools.Text{EN: "Quit now (press twice to discard unsaved changes)", JA: "すぐに終了 (未保存の変更があれば 2 回押す)"}),
	keyBlocked: newBinding([]string{"f"},
		same("f"), same("f"),
		tools.Text{EN: "Log: show blocked entries only", JA: "ログ: ブロックされた記録だけを表示"}),
	keyReset: newBinding([]string{"r"},
		same("r"), same("r"),
		tools.Text{EN: "Tampered config: reset to safe defaults", JA: "改ざん時: 安全な既定値に戻す"}),
	keyYes: newBinding([]string{"y"},
		same("y"), same("y"),
		tools.Text{EN: "Confirm (required for looser changes)", JA: "確定 (緩くなる変更には必須)"}),
	keyCopy: newBinding([]string{"c"},
		same("c"), same("c"),
		tools.Text{EN: "Setup: copy the agent instructions", JA: "セットアップ: エージェント向け説明をコピー"}),
}

// is reports whether msg is one of the binding's keys.
func is(msg tea.KeyPressMsg, id keyID) bool { return key.Matches(msg, bindings[id].match) }

// direction maps the move and change keys to -1 (up, left) or +1.
func direction(msg tea.KeyPressMsg) int {
	switch msg.String() {
	case "up", "k", "left", "h":
		return -1
	case "down", "j", "right", "l":
		return 1
	}
	return 0
}

// arrow reports the direction of an arrow key only, for contexts where
// letters are typed into a text field.
func arrow(msg tea.KeyPressMsg) int {
	switch msg.String() {
	case "up":
		return -1
	case "down":
		return 1
	}
	return 0
}

// keyCtx selects which hints the footer shows.
type keyCtx int

const (
	ctxLoading keyCtx = iota
	ctxPerms
	ctxPermsTampered
	ctxFilter
	ctxLog
	ctxSettings
	ctxHelp
	ctxPresets
	ctxReview
	ctxReviewLooser
	ctxBusy
	ctxQuit
	ctxListEditor
	ctxProxy
	ctxLogin
	ctxLogout
	ctxWizardLogin
	ctxWizardPreset
	ctxWizardDone
	ctxCount
)

// hint is one footer entry: a binding plus the verb it means here.
type hint struct {
	key  keyID
	verb msgID
}

// footers lists 5-6 hints per context, most useful first.
var footers = map[keyCtx][]hint{
	ctxLoading:       {{keyInterrupt, vQuit}},
	ctxPerms:         {{keyMove, vMove}, {keyChange, vChange}, {keyFilter, vFilter}, {keyPresets, vPresets}, {keySave, vSave}, {keyHelp, vHelp}},
	ctxPermsTampered: {{keyMove, vMove}, {keyChange, vChange}, {keyReset, vReset}, {keySave, vResign}, {keyUndo, vUndo}, {keyHelp, vHelp}},
	ctxFilter:        {{keyMove, vMove}, {keyEnter, vKeepFilter}, {keyEsc, vClear}},
	ctxLog:           {{keyMove, vMove}, {keyBlocked, vBlockedOnly}, {keyEnter, vShowTool}, {keyTab, vScreens}, {keyHelp, vHelp}, {keyQuit, vQuit}},
	ctxSettings:      {{keyMove, vMove}, {keyChange, vChange}, {keyEnter, vOpen}, {keySave, vSave}, {keyUndo, vUndo}, {keyHelp, vHelp}},
	ctxHelp:          {{keyMove, vScroll}, {keyEsc, vClose}},
	ctxPresets:       {{keyMove, vMove}, {keyEnter, vStage}, {keyEsc, vClose}},
	ctxReview:        {{keyMove, vScroll}, {keyEnter, vSave}, {keyYes, vSave}, {keyEsc, vKeepEditing}},
	ctxReviewLooser:  {{keyMove, vScroll}, {keyYes, vSave}, {keyEsc, vKeepEditing}},
	ctxBusy:          {{keyInterrupt, vQuit}},
	ctxQuit:          {{keyYes, vDiscardQuit}, {keyEsc, vKeepEditing}},
	ctxListEditor:    {{keyMove, vMove}, {keyEnter, vToggle}, {keyEsc, vClose}},
	ctxProxy:         {{keyEnter, vApply}, {keyEsc, vCancel}},
	ctxLogin:         {{keyTab, vNextField}, {keyEnter, vLogIn}, {keyEsc, vCancel}},
	ctxLogout:        {{keyYes, vLogOut}, {keyEsc, vCancel}},
	ctxWizardLogin:   {{keyTab, vNextField}, {keyEnter, vContinue}, {keyEsc, vQuit}},
	ctxWizardPreset:  {{keyMove, vMove}, {keyEnter, vSaveContinue}, {keyEsc, vBack}},
	ctxWizardDone:    {{keyCopy, vCopy}, {keyMove, vScroll}, {keyEnter, vFinish}, {keyEsc, vBack}},
}

// arrowKeys labels the up and down arrows alone: the keys arrow matches.
var arrowKeys = glyphText{"↑↓", "up/down"}

// footerKeys overrides a binding's footer label in one context. In the
// filter and the list editors letters type into the text field, so j and k
// do not move there: only the arrows do.
var footerKeys = map[keyCtx]map[keyID]glyphText{
	ctxFilter:     {keyMove: arrowKeys},
	ctxListEditor: {keyMove: arrowKeys},
}

// footerKey is the key label of h in the footer of context c.
func footerKey(g glyphSet, c keyCtx, h hint) string {
	if label, ok := footerKeys[c][h.key]; ok {
		return label.in(g)
	}
	return bindings[h.key].short.in(g)
}

// footerLine renders the hints for c as keycaps followed by their verbs.
// When they do not fit w cells, the hints first move closer together, then
// drop from the end.
func footerLine(th theme, lang config.Language, c keyCtx, w int) string {
	hs := footers[c]
	gaps, verb := []string{"  ", " "}, th.secondary
	if th.noColor {
		gaps, verb = []string{"   ", "  ", " "}, th.muted
	}
	for n := len(hs); n > 0; n-- {
		parts := make([]string, 0, n)
		for _, h := range hs[:n] {
			parts = append(parts, th.keycap(footerKey(th.g, c, h))+" "+verb.Render(tr(lang, h.verb)))
		}
		for _, gap := range gaps {
			if line := strings.Join(parts, gap); width(line) <= w {
				return line
			}
		}
	}
	return ""
}

// helpLines renders the full keybinding table. The action comes first and
// the key label last, so ambiguous-width arrows never shift a column.
// When w > 0, the action column shrinks so the right-hand keycaps stay visible.
func helpLines(th theme, lang config.Language, w int) []string {
	actionW, keyW := 0, 0
	for _, b := range bindings {
		actionW = max(actionW, width(b.help.In(string(lang))))
		keyW = max(keyW, width(th.keycap(b.label.in(th.g))))
	}
	if w > 0 {
		actionW = min(actionW, max(1, w-keyW-2))
	}
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		action := clip(b.help.In(string(lang)), actionW)
		out = append(out, th.plain.Render(padRight(action, actionW))+"  "+th.keycap(b.label.in(th.g)))
	}
	return out
}

// KeybindingsMarkdown renders the keybinding table for README.md as a GitHub
// markdown table (columns Key | Action) from the same definitions that drive
// the footer and the help overlay. lang is "en" or "ja".
func KeybindingsMarkdown(lang string) string {
	var b strings.Builder
	if lang == string(config.LangJA) {
		b.WriteString("| キー | 操作 |\n|---|---|\n")
	} else {
		b.WriteString("| Key | Action |\n|---|---|\n")
	}
	for _, k := range bindings {
		alts := strings.Fields(k.label.unicode)
		for i, a := range alts {
			alts[i] = "`" + a + "`"
		}
		fmt.Fprintf(&b, "| %s | %s |\n", strings.Join(alts, " "), k.help.In(lang))
	}
	return b.String()
}
