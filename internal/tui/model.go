package tui

import (
	"context"
	"errors"
	"os"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
)

// Timing and size limits.
const (
	toastTTL       = 4 * time.Second
	networkTimeout = 30 * time.Second
	auditLimit     = 1000
)

// tab is one of the three screens.
type tab int

const (
	tabPermissions tab = iota
	tabLog
	tabSettings
	tabCount
)

// Results of Backend calls. Each is produced by a tea.Cmd, never by Update.
type (
	loadedMsg  struct{ loaded config.Loaded }
	accountMsg struct {
		gen  int
		acct Account
		err  error
	}
	auditMsg struct {
		req     int
		entries []audit.Entry
		err     error
	}
	verifyMsg struct {
		req int
		res audit.VerifyResult
		err error
	}
	programsMsg struct {
		gen  int
		list []Program
		err  error
	}
	loginMsg struct {
		acct Account
		err  error
	}
	logoutMsg struct{ err error }
	connMsg   struct {
		gen int
		err error
	}
	saveMsg struct {
		cfg     config.Config
		err     error
		recover bool
	}
	spinMsg         struct{}
	toastExpiredMsg struct{ id int }
)

type toastKind int

const (
	toastNone toastKind = iota
	toastInfo
	toastWarn
	toastError
	// toastArmed is the Ctrl+C warning; a second Ctrl+C while it shows
	// quits without saving.
	toastArmed
)

type toast struct {
	kind toastKind
	text string
	id   int
}

// accountState tracks Backend.Account.
type accountState struct {
	loading bool
	acct    Account
	err     error
}

// programsState caches Backend.Programs for the session.
type programsState struct {
	loading, fetched bool
	list             []Program
	err              error
}

// overlay is the single modal shown above the tabs. Holding it in one field
// makes nested modals unrepresentable.
type overlay interface {
	context(m Model) keyCtx
	key(m *Model, msg tea.KeyPressMsg) tea.Cmd
	// view returns the box title and content lines for an inner area of
	// w x h cells.
	view(m Model, th theme, w, h int) (string, []string)
	// tone colors the card's border by what confirming the overlay does.
	tone(m Model) tone
	busy() bool
}

// paster is implemented by screens with a text field.
type paster interface{ paste(m *Model, s string) }

// Model is the root Bubble Tea model of h1ctl config.
type Model struct {
	backend Backend
	getenv  func(string) string
	now     func() time.Time
	ctx     context.Context
	// after delivers msg after d; tests replace it so no real timer runs.
	after func(time.Duration, tea.Msg) tea.Cmd

	w, h int
	dark bool
	// profile is the color depth the terminal renders; noColor is NO_COLOR.
	profile  colorprofile.Profile
	noColor  bool
	initLang config.Language

	loaded  bool
	trust   config.State
	problem string
	st      staged

	// start is the baseline of the session summary and startTrust the
	// trust state it was loaded in; saved is the last config saved this
	// session.
	start      config.Config
	startTrust config.State
	saved      *config.Config

	acct     accountState
	acctGen  int
	programs programsState

	wizard   *wizard
	tab      tab
	perms    permsView
	log      logView
	settings settingsView
	overlay  overlay

	toast    toast
	toastSeq int
	frame    int
	spinning bool
}

// New builds the root model (used by Run and by tests).
func New(opts Options) Model {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	m := Model{
		backend:  opts.Backend,
		getenv:   getenv,
		now:      now,
		ctx:      context.Background(),
		after:    func(d time.Duration, msg tea.Msg) tea.Cmd { return tea.Tick(d, func(time.Time) tea.Msg { return msg }) },
		dark:     true,
		profile:  colorprofile.TrueColor,
		noColor:  getenv("NO_COLOR") != "",
		initLang: localeLanguage(getenv),
		acct:     accountState{loading: true},
		perms:    permsView{cursor: rowKeyMode},
	}
	m.st = newStaged(config.Default(), m.firstRunDraft(config.Default()))
	m.log.loading, m.log.verifying, m.log.req = true, true, 1
	return m
}

// Run starts the TUI on the terminal (alt screen) and returns the one-line
// save summary to print after the program exits ("" when nothing was saved
// this session).
func Run(ctx context.Context, opts Options) (string, error) {
	if opts.Backend == nil {
		return "", errors.New("tui: no backend")
	}
	m := New(opts)
	m.ctx = ctx
	final, err := tea.NewProgram(m, tea.WithContext(ctx)).Run()
	if fm, ok := final.(Model); ok {
		return fm.summary(), err
	}
	return "", err
}

// Init starts every background load and renders immediately.
func (m Model) Init() tea.Cmd {
	b := m.backend
	return tea.Batch(
		func() tea.Msg { return loadedMsg{b.Load()} },
		m.accountCmd(),
		m.auditCmds(m.log.req),
		tea.RequestBackgroundColor,
	)
}

func (m Model) accountCmd() tea.Cmd {
	b, gen := m.backend, m.acctGen
	return func() tea.Msg {
		a, err := b.Account()
		return accountMsg{gen: gen, acct: a, err: err}
	}
}

func (m Model) auditCmds(req int) tea.Cmd {
	b := m.backend
	return tea.Batch(
		func() tea.Msg {
			e, err := b.AuditEntries(auditLimit)
			return auditMsg{req, e, err}
		},
		func() tea.Msg {
			r, err := b.VerifyAudit()
			return verifyMsg{req, r, err}
		},
	)
}

// netCmd runs f in a command, with a context bounded by the session and
// networkTimeout.
func (m Model) netCmd(f func(context.Context) tea.Msg) tea.Cmd {
	parent := m.ctx
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, networkTimeout)
		defer cancel()
		return f(ctx)
	}
}

// Update handles one message. It never blocks: Backend work happens in the
// commands it returns.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tea.BackgroundColorMsg:
		m.dark = msg.IsDark()
	case tea.ColorProfileMsg:
		m.profile = msg.Profile
	case tea.KeyPressMsg, tea.PasteMsg, tea.MouseWheelMsg, tea.MouseClickMsg:
		cmd = m.handleInput(msg)
	case tea.InterruptMsg:
		cmd = m.interrupt()
	case spinMsg:
		m.spinning = false
		m.frame++
	case toastExpiredMsg:
		if msg.id == m.toast.id {
			m.toast = toast{}
		}
	default:
		cmd = m.handleResult(msg)
	}
	m.clampScroll()
	return m, tea.Batch(cmd, m.keepSpinning())
}

// keepSpinning schedules the next spinner frame while anything loads.
func (m *Model) keepSpinning() tea.Cmd {
	if m.spinning || !m.busy() {
		return nil
	}
	m.spinning = true
	return m.after(m.theme().g.spinner.FPS, spinMsg{})
}

func (m Model) busy() bool {
	return !m.loaded || m.acct.loading || m.log.loading || m.log.verifying || m.programs.loading ||
		m.settings.testing || (m.overlay != nil && m.overlay.busy()) || (m.wizard != nil && m.wizard.busy())
}

func (m *Model) handleResult(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case loadedMsg:
		m.applyLoaded(msg.loaded)
	case accountMsg:
		if msg.gen == m.acctGen {
			m.acct = accountState{acct: msg.acct, err: msg.err}
		}
	case auditMsg:
		if msg.req == m.log.req {
			m.log.loading, m.log.entries, m.log.err = false, msg.entries, msg.err
		}
	case verifyMsg:
		if msg.req == m.log.req {
			m.log.verifying, m.log.verify, m.log.verifyErr = false, msg.res, msg.err
		}
	case programsMsg:
		if msg.gen == m.acctGen {
			m.programs = programsState{fetched: msg.err == nil, list: msg.list, err: msg.err}
		}
	case loginMsg:
		return m.loginDone(msg)
	case logoutMsg:
		return m.logoutDone(msg)
	case connMsg:
		return m.connDone(msg)
	case saveMsg:
		return m.saveDone(msg)
	}
	return nil
}

func (m *Model) applyLoaded(l config.Loaded) {
	m.loaded, m.trust, m.problem = true, l.State, l.Problem
	switch l.State {
	case config.StateTampered:
		// The untrusted file is staged against safe defaults, so the
		// review shows exactly how it deviates from them.
		draft := config.Default()
		if l.Unverified != nil {
			draft = *l.Unverified
		}
		m.st = newStaged(config.Default(), draft)
	case config.StateUnverifiable:
		current := l.Config
		if l.Unverified != nil {
			current = *l.Unverified
		}
		m.st = newStaged(current, current)
	case config.StateFirstRun:
		m.st = newStaged(l.Config, m.firstRunDraft(l.Config))
		m.wizard = newWizard()
	default:
		m.st = newStaged(l.Config, l.Config)
	}
	m.start = m.st.original.Clone()
	m.startTrust = l.State
}

// firstRunDraft is c shown in the locale's language: before a config
// exists, that is the best guess at what the user reads.
func (m Model) firstRunDraft(c config.Config) config.Config {
	c = c.Clone()
	c.Display.Language = m.initLang
	return c
}

// lang is the UI language: the staged display setting, so switching it
// previews immediately.
func (m Model) lang() config.Language { return m.st.draft.Display.Language }

func (m Model) theme() theme {
	d := m.st.draft.Display
	return newTheme(m.noColor, m.dark, asciiGlyphs(d.Borders, m.getenv), m.profile)
}

// size is the terminal size, assuming 80x24 until the first WindowSizeMsg.
func (m Model) size() (int, int) {
	if m.w <= 0 || m.h <= 0 {
		return 80, 24
	}
	return m.w, m.h
}

// notify shows a toast and schedules its expiry.
func (m *Model) notify(kind toastKind, text string) tea.Cmd {
	m.toastSeq++
	m.toast = toast{kind: kind, text: text, id: m.toastSeq}
	return m.after(toastTTL, toastExpiredMsg{m.toastSeq})
}

// stage is the only way the TUI changes the draft config.
func (m *Model) stage(label string, mutate func(*config.Config)) bool {
	return m.st.edit(label, mutate)
}

// dirty reports whether quitting would lose something the user staged. In
// fail-closed states the draft starts out different from the baseline, so
// only the user's own edits count.
func (m Model) dirty() bool {
	switch {
	case m.wizard != nil:
		return false
	case m.trust.FailsClosed():
		return len(m.st.undo) > 0
	}
	return len(m.st.Diff()) > 0
}

func (m Model) canSave() (bool, msgID) {
	switch m.trust {
	case config.StateNoKeychain:
		return false, mSaveDisabledNoKeychain
	case config.StateUnverifiable:
		return false, mSaveDisabledUnverifiable
	}
	return true, 0
}

// handleInput routes a key, paste or mouse event. While the terminal is too
// small, View shows nothing to act on, so only ctrl+c, and q with nothing
// staged, still quit; everything else waits for a resize.
func (m *Model) handleInput(msg tea.Msg) tea.Cmd {
	if m.tooSmall() {
		k, ok := msg.(tea.KeyPressMsg)
		switch {
		case ok && is(k, keyInterrupt):
			return m.interrupt()
		case ok && is(k, keyQuit) && !m.dirty():
			return tea.Quit
		}
		return nil
	}
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	case tea.PasteMsg:
		m.handlePaste(msg.Content)
	case tea.MouseWheelMsg:
		return m.handleWheel(msg)
	case tea.MouseClickMsg:
		return m.handleClick(msg)
	}
	return nil
}

func (m *Model) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	if is(msg, keyInterrupt) {
		return m.interrupt()
	}
	switch {
	case !m.loaded:
		return nil
	case m.wizard != nil:
		return m.wizard.key(m, msg)
	case m.overlay != nil:
		return m.overlay.key(m, msg)
	case m.tab == tabPermissions && m.perms.typing:
		return m.filterKey(msg)
	}
	var cmd tea.Cmd
	handled := false
	switch m.tab {
	case tabPermissions:
		cmd, handled = m.permsKey(msg)
	case tabLog:
		cmd, handled = m.logKey(msg)
	case tabSettings:
		cmd, handled = m.settingsKey(msg)
	}
	if handled {
		return cmd
	}
	return m.globalKey(msg)
}

func (m *Model) globalKey(msg tea.KeyPressMsg) tea.Cmd {
	switch {
	case is(msg, keyTab):
		var next tab
		switch msg.String() {
		case "1":
			next = tabPermissions
		case "2":
			next = tabLog
		case "3":
			next = tabSettings
		default:
			next = (m.tab + 1) % tabCount
		}
		return m.switchTab(next)
	case is(msg, keySave):
		return m.openReview()
	case is(msg, keyUndo):
		label, ok := m.st.undoLast()
		if !ok {
			return m.notify(toastInfo, tr(m.lang(), mNothingToUndo))
		}
		return m.notify(toastInfo, trf(m.lang(), mUndoneFmt, label))
	case is(msg, keyPresets):
		m.overlay = newPresetsOverlay()
	case is(msg, keyHelp):
		m.overlay = &helpOverlay{}
	case is(msg, keyQuit):
		if !m.dirty() {
			return tea.Quit
		}
		m.overlay = &quitOverlay{}
	case is(msg, keyReset):
		if m.trust != config.StateTampered {
			return m.notify(toastInfo, tr(m.lang(), mResetOnlyTampered))
		}
		m.stage(tr(m.lang(), mResetToDefaults), func(c *config.Config) { *c = config.Default() })
	case is(msg, keyFilter):
		return m.notify(toastInfo, tr(m.lang(), mFilterOnPermissions))
	}
	return nil
}

// interrupt is Ctrl+C: quit at once, unless that would discard staged
// edits, in which case the first press only warns.
func (m *Model) interrupt() tea.Cmd {
	if !m.dirty() || m.toast.kind == toastArmed {
		return tea.Quit
	}
	if n := len(m.st.Diff()); n > 0 {
		return m.notify(toastArmed, trf(m.lang(), mCtrlCWarnFmt, n))
	}
	return m.notify(toastArmed, tr(m.lang(), mCtrlCWarnReset))
}

func (m *Model) switchTab(t tab) tea.Cmd {
	if t == m.tab {
		return nil
	}
	m.tab = t
	if t == tabLog {
		m.log.req++
		m.log.loading, m.log.verifying = true, true
		return m.auditCmds(m.log.req)
	}
	return nil
}

func (m *Model) handlePaste(s string) {
	switch {
	case m.wizard != nil:
		m.wizard.paste(m, s)
	case m.overlay != nil:
		if p, ok := m.overlay.(paster); ok {
			p.paste(m, s)
		}
	case m.tab == tabPermissions && m.perms.typing:
		m.perms.filter.insert(s)
	}
}
