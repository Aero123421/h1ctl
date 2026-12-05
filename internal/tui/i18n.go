package tui

import (
	"fmt"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// msgID names one UI string. Every ID has an English and a Japanese text;
// tests check both exist and contain no ambiguous-width or control runes.
type msgID int

// tr returns the text of id in lang.
func tr(lang config.Language, id msgID) string { return messages[id].In(string(lang)) }

// trf formats the text of id in lang.
func trf(lang config.Language, id msgID, args ...any) string {
	return fmt.Sprintf(tr(lang, id), args...)
}

const (
	// Header and chrome.
	mAppName msgID = iota
	mSigLoading
	mSigSigned
	mSigFirstRun
	mSigNoKeychain
	mSigTampered
	mSigUnverifiable
	mModeFmt
	mModeBlocked
	mModeForcedFmt
	mUnsavedFmt
	mNotLoggedIn
	mTabPermissions
	mTabLog
	mTabSettings
	mBannerTampered
	mBannerUnverifiable
	mBannerNoKeychain
	mReasonFmt
	mLoadingConfig
	mTooSmallFmt

	// Toasts shared by several screens.
	mUseChangeKeysFmt
	mNothingToUndo
	mUndoneFmt
	mNoChanges
	mSaveDisabledNoKeychain
	mSaveDisabledUnverifiable
	mLoginDisabledNoKeychain
	mCtrlCWarnFmt
	mCtrlCWarnReset
	mFilterOnPermissions
	mSavedCountFmt
	mRecovered
	mResetToDefaults
	mResetOnlyTampered
	mLoggedInFmt
	mLoggedOut
	mCopied

	// Permissions tab.
	mRowMode
	mRowPrograms
	mListedFmt
	mEnterEdit
	mChanged
	mFilterLabel
	mFilterNoMatchFmt
	mDetailMode
	mDetailModeRisk
	mDetailPrograms
	mDetailAllowlistFmt
	mAllowlistEmpty
	mDetCategory
	mDetDefault
	mDetHourly
	mCallsPerHourFmt
	mDetSaved
	mDetStaged
	mDetRisk
	mRowsFmt

	// Log tab.
	mLogTitle
	mLogAll
	mLogBlocked
	mChainOKFmt
	mChainBrokenFmt
	mChainErrFmt
	mChainChecking
	mLogLoading
	mLogErrFmt
	mLogEmpty
	mLogEmptyBlocked
	mColTime
	mColTool
	mColProgram
	mColDecision
	mColOutcome
	mLogDetailFmt
	mLogJumpHintFmt
	mLogNotBlocked
	mLogNotToolFmt
	mJumpedFmt
	mEntryFmt

	// Settings tab.
	mSecAccount
	mSecOutput
	mSecDisplay
	mAccountLabel
	mAccountFmt
	mSourceKeychain
	mSourceEnv
	mChecking
	mAccountErrFmt
	mSetLogin
	mSetLogout
	mSetTest
	mSetSanitization
	mSetFieldLen
	mSetLanguage
	mSetBorders
	mSetMouse
	mEnterOpen
	mEnterRun
	mHelpLogin
	mHelpLogout
	mHelpTest
	mHelpSanitization
	mHelpFieldLen
	mHelpLanguage
	mHelpBorders
	mHelpMouse
	mTesting
	mConnOKFmt
	mConnFailFmt
	mConn401
	mConnNoCreds
	mLogoutEnv
	mSecSafety
	mSetAttachDirs
	mSetProxy
	mHelpAttachDirs
	mHelpProxy
	mNoneValue

	// Overlays.
	mHelpTitle
	mPresetsTitle
	mRecommended
	mPresetsNote
	mPresetStagedFmt
	mReviewTitleFmt
	mResignTitle
	mRiskLooser
	mRiskStricter
	mRiskNeutral
	mReviewLooserNote
	mReviewSubmissionAllowFmt
	mReviewSubmissionOnlyY
	mReviewEnterRejected
	mReviewStricterNote
	mResignNote
	mResignEmpty
	mRangeFmt
	mSaving
	mSaveConflict
	mSaveFailedFmt
	mQuitTitle
	mQuitDiscardFmt
	mQuitDiscardReset
	mAllowTitleFmt
	mAllowInput
	mAllowAddFmt
	mAllowInvalidFmt
	mAllowLoading
	mAllowErrFmt
	mAllowModeAll
	mLoginTitle
	mUsernameLabel
	mTokenLabel
	mLoginHint
	mCheckingLogin
	m401Title
	m401User
	m401Create
	m401Org
	mLoginErrFmt
	mLogoutTitle
	mLogoutConfirmFmt
	mLoggingOut
	mLogoutErrFmt
	mLoginEmpty
	mListEmpty
	mDirsTitleFmt
	mDirsInput
	mDirsRelative
	mDirsEmptyNote
	mDirsInvalid
	mProxyTitle
	mProxyInput
	mProxyInvalidFmt
	mProxyOnly
	mProxyEmpty
	mProxyFormats

	// First-run wizard.
	mWizTitle
	mWizStep1
	mWizStep2
	mWizStep3
	mWizWelcome
	mWizLoggedInFmt
	mWizSkipLogin
	mWizPresetIntro
	mWizDone
	mWizSnippetIntro
	mWizCopyHint

	// Footer verbs.
	vMove
	vChange
	vFilter
	vPresets
	vSave
	vResign
	vReset
	vUndo
	vHelp
	vQuit
	vKeepFilter
	vClear
	vBlockedOnly
	vShowTool
	vScreens
	vOpen
	vScroll
	vClose
	vStage
	vKeepEditing
	vDiscardQuit
	vToggle
	vNextField
	vLogIn
	vCancel
	vLogOut
	vContinue
	vSaveContinue
	vBack
	vCopy
	vFinish
	vApply

	msgCount
)

var messages = map[msgID]tools.Text{
	mAppName:            {EN: "h1ctl", JA: "h1ctl"},
	mSigLoading:         {EN: "loading", JA: "読み込み中"},
	mSigSigned:          {EN: "signed", JA: "署名済み"},
	mSigFirstRun:        {EN: "not saved yet", JA: "未保存"},
	mSigNoKeychain:      {EN: "no keychain", JA: "キーチェーンなし"},
	mSigTampered:        {EN: "TAMPERED", JA: "改ざん検知"},
	mSigUnverifiable:    {EN: "unverifiable", JA: "検証不能"},
	mModeFmt:            {EN: "mode: %s", JA: "モード: %s"},
	mModeBlocked:        {EN: "all tools blocked", JA: "全ツール停止"},
	mModeForcedFmt:      {EN: "%s (forced)", JA: "%s (強制)"},
	mUnsavedFmt:         {EN: "%d unsaved", JA: "未保存 %d 件"},
	mNotLoggedIn:        {EN: "not logged in", JA: "未ログイン"},
	mTabPermissions:     {EN: "Permissions", JA: "権限"},
	mTabLog:             {EN: "Log", JA: "ログ"},
	mTabSettings:        {EN: "Settings", JA: "設定"},
	mBannerTampered:     {EN: "TAMPERED: every tool is blocked (exit code 7) until you reset (r) or re-sign (s) the config.", JA: "改ざん検知: 設定をリセット (r) するか再署名 (s) するまで、すべてのツールがブロックされます (終了コード 7)。"},
	mBannerUnverifiable: {EN: "UNVERIFIABLE: every tool is blocked (exit code 7). Saving needs a working OS keychain.", JA: "検証不能: すべてのツールがブロックされています (終了コード 7)。保存には OS キーチェーンが必要です。"},
	mBannerNoKeychain:   {EN: "OS keychain unavailable: running read-only with defaults; settings cannot be saved.", JA: "OS キーチェーンを利用できません: 既定値の読み取り専用で動作中のため、設定を保存できません。"},
	mReasonFmt:          {EN: "Reason: %s", JA: "理由: %s"},
	mLoadingConfig:      {EN: "Loading configuration...", JA: "設定を読み込んでいます..."},
	mTooSmallFmt:        {EN: "Enlarge the terminal to at least %dx%d.", JA: "ターミナルを %dx%d 以上に広げてください。"},

	mUseChangeKeysFmt:         {EN: "Press %s to change this value.", JA: "%s で値を変更します。"},
	mNothingToUndo:            {EN: "Nothing to undo.", JA: "取り消す変更はありません。"},
	mUndoneFmt:                {EN: "Undone: %s", JA: "取り消しました: %s"},
	mNoChanges:                {EN: "No changes to save.", JA: "保存する変更はありません。"},
	mSaveDisabledNoKeychain:   {EN: "Saving is disabled: without the OS keychain the config cannot be signed.", JA: "保存できません: OS キーチェーンがないため設定に署名できません。"},
	mSaveDisabledUnverifiable: {EN: "Saving is disabled: the OS keychain is needed to verify and sign the config.", JA: "保存できません: 設定の検証と署名には OS キーチェーンが必要です。"},
	mLoginDisabledNoKeychain:  {EN: "Login is unavailable: the OS keychain is needed to store credentials.", JA: "ログインできません: 認証情報の保存には OS キーチェーンが必要です。"},
	mCtrlCWarnFmt:             {EN: "%d unsaved changes. Press ctrl+c again to quit without saving.", JA: "未保存の変更 %d 件。もう一度 ctrl+c で保存せずに終了します。"},
	mCtrlCWarnReset:           {EN: "Unsaved reset. Press ctrl+c again to quit without saving.", JA: "未保存のリセットがあります。もう一度 ctrl+c で終了します。"},
	mFilterOnPermissions:      {EN: "The filter works on the Permissions screen (press 1).", JA: "絞り込みは権限画面で使えます (1 を押してください)。"},
	mSavedCountFmt:            {EN: "Saved %d changes.", JA: "%d 件の変更を保存しました。"},
	mRecovered:                {EN: "Config re-signed: tools follow it again.", JA: "設定を再署名しました。ツールは再びこの設定に従います。"},
	mResetToDefaults:          {EN: "reset to safe defaults", JA: "安全な既定値に戻す"},
	mResetOnlyTampered:        {EN: "r resets only a tampered config.", JA: "r は改ざんされた設定のリセット専用です。"},
	mLoggedInFmt:              {EN: "Logged in as @%s.", JA: "@%s としてログインしました。"},
	mLoggedOut:                {EN: "Logged out: the API token was removed from the OS keychain.", JA: "ログアウトしました。API トークンを OS キーチェーンから削除しました。"},
	mCopied:                   {EN: "Copied to the clipboard.", JA: "クリップボードにコピーしました。"},

	mRowMode:            {EN: "Mode", JA: "モード"},
	mRowPrograms:        {EN: "Programs", JA: "プログラム"},
	mListedFmt:          {EN: "listed (%d)", JA: "listed (%d)"},
	mEnterEdit:          {EN: "enter: edit", JA: "enter: 編集"},
	mChanged:            {EN: "* changed", JA: "* 変更"},
	mFilterLabel:        {EN: "Filter:", JA: "絞り込み:"},
	mFilterNoMatchFmt:   {EN: "No tools match %q.", JA: "%q に一致するツールはありません。"},
	mDetailMode:         {EN: "Global switch. normal: per-tool permissions apply. read-only: every write tool is denied. stopped: kill switch, every tool is denied.", JA: "全体の切り替え。normal: ツールごとの権限に従う。read-only: 書き込み系ツールをすべて拒否。stopped: 緊急停止、すべてのツールを拒否。"},
	mDetailModeRisk:     {EN: "Moving right is stricter and saves with enter; moving left needs y.", JA: "右へ動かすと厳しくなり enter で保存できます。左へ動かす変更は y が必要です。"},
	mDetailPrograms:     {EN: "all: tools may target any program. listed: private, draft, destructive and submission tools reach only allowlisted programs.", JA: "all: どのプログラムも対象にできます。listed: 非公開読み取り、下書き、破壊的操作、提出のツールは許可リストのプログラムだけを対象にします。"},
	mDetailAllowlistFmt: {EN: "Allowlist: %s. Press enter to edit it.", JA: "許可リスト: %s。enter で編集します。"},
	mAllowlistEmpty:     {EN: "(empty)", JA: "(空)"},
	mDetCategory:        {EN: "Category", JA: "分類"},
	mDetDefault:         {EN: "Default", JA: "既定値"},
	mDetHourly:          {EN: "Hourly cap", JA: "時間あたり上限"},
	mCallsPerHourFmt:    {EN: "%d calls", JA: "%d 回"},
	mDetSaved:           {EN: "Saved", JA: "保存済み"},
	mDetStaged:          {EN: "Staged", JA: "変更後"},
	mDetRisk:            {EN: "Risk", JA: "リスク"},
	mRowsFmt:            {EN: "rows %d-%d of %d", JA: "%d-%d 行 / 全 %d 行"},

	mLogTitle:        {EN: "Audit log", JA: "監査ログ"},
	mLogAll:          {EN: "all entries", JA: "すべて"},
	mLogBlocked:      {EN: "blocked only", JA: "ブロックのみ"},
	mChainOKFmt:      {EN: "chain verified (%d entries)", JA: "チェーン検証済み (%d 件)"},
	mChainBrokenFmt:  {EN: "chain BROKEN at line %d: %s", JA: "チェーン破損 (%d 行目): %s"},
	mChainErrFmt:     {EN: "chain not checked: %s", JA: "チェーンを検証できません: %s"},
	mChainChecking:   {EN: "checking the hash chain...", JA: "ハッシュチェーンを検証しています..."},
	mLogLoading:      {EN: "Loading the audit log...", JA: "監査ログを読み込んでいます..."},
	mLogErrFmt:       {EN: "Cannot read the audit log: %s", JA: "監査ログを読み込めません: %s"},
	mLogEmpty:        {EN: "No audit entries yet.", JA: "監査ログはまだありません。"},
	mLogEmptyBlocked: {EN: "No blocked entries. Press f to show all entries.", JA: "ブロックされた記録はありません。f ですべて表示します。"},
	mColTime:         {EN: "Time", JA: "日時"},
	mColTool:         {EN: "Tool", JA: "ツール"},
	mColProgram:      {EN: "Program", JA: "プログラム"},
	mColDecision:     {EN: "Decision", JA: "判定"},
	mColOutcome:      {EN: "Outcome", JA: "結果"},
	mLogDetailFmt:    {EN: "#%d %s %s exit %d %d ms", JA: "#%d %s %s 終了コード %d %d ms"},
	mLogJumpHintFmt:  {EN: "enter: show %s in Permissions", JA: "enter: 権限画面で %s を表示"},
	mLogNotBlocked:   {EN: "Only blocked entries link to a permission.", JA: "権限に移動できるのはブロックされた記録だけです。"},
	mLogNotToolFmt:   {EN: "%s is not a tool, so it has no permission row.", JA: "%s はツールではないため、権限の行がありません。"},
	mJumpedFmt:       {EN: "Showing %s. Change it with %s.", JA: "%s を表示しています。%s で変更できます。"},
	mEntryFmt:        {EN: "entry %d of %d", JA: "%d 件目 / 全 %d 件"},

	mSecAccount:       {EN: "ACCOUNT", JA: "アカウント"},
	mSecOutput:        {EN: "OUTPUT", JA: "出力"},
	mSecDisplay:       {EN: "DISPLAY", JA: "表示"},
	mAccountLabel:     {EN: "Account", JA: "アカウント"},
	mAccountFmt:       {EN: "@%s (%s)", JA: "@%s (%s)"},
	mSourceKeychain:   {EN: "keychain", JA: "キーチェーン"},
	mSourceEnv:        {EN: "env, read-only", JA: "環境変数、読み取り専用"},
	mChecking:         {EN: "checking...", JA: "確認中..."},
	mAccountErrFmt:    {EN: "unavailable: %s", JA: "取得できません: %s"},
	mSetLogin:         {EN: "Log in", JA: "ログイン"},
	mSetLogout:        {EN: "Log out", JA: "ログアウト"},
	mSetTest:          {EN: "Test connection", JA: "接続テスト"},
	mSetSanitization:  {EN: "Sanitization", JA: "サニタイズ"},
	mSetFieldLen:      {EN: "Max field length", JA: "最大フィールド長"},
	mSetLanguage:      {EN: "Language", JA: "言語"},
	mSetBorders:       {EN: "Borders", JA: "罫線"},
	mSetMouse:         {EN: "Mouse", JA: "マウス"},
	mEnterOpen:        {EN: "enter: open", JA: "enter: 開く"},
	mEnterRun:         {EN: "enter: run", JA: "enter: 実行"},
	mHelpLogin:        {EN: "Store a HackerOne Hacker API token in the OS keychain. h1ctl checks it with HackerOne first.", JA: "HackerOne の Hacker API トークンを OS キーチェーンに保存します。保存前に HackerOne で確認します。"},
	mHelpLogout:       {EN: "Delete the stored API token from the OS keychain. The config signing key stays.", JA: "保存した API トークンを OS キーチェーンから削除します。設定の署名鍵は残ります。"},
	mHelpTest:         {EN: "Call the HackerOne API with the stored credentials.", JA: "保存した認証情報で HackerOne API を呼び出します。"},
	mHelpSanitization: {EN: "strict also escapes every other invisible or format-affecting character in third-party text. standard is looser.", JA: "strict は第三者のテキストに含まれるその他の不可視文字や書式文字もすべてエスケープします。standard はより緩い設定です。"},
	mHelpFieldLen:     {EN: "Longer fields are truncated to this many characters. A larger limit lets more untrusted text reach agents (looser).", JA: "これより長いフィールドは切り詰めます。上限を大きくすると、信頼できないテキストがより多くエージェントに届きます (緩くなる)。"},
	mHelpLanguage:     {EN: "Language of this screen. Applies now as a preview; saved with s.", JA: "この画面の言語です。すぐにプレビューされ、s で保存します。"},
	mHelpBorders:      {EN: "auto draws box lines on any UTF-8 terminal and ASCII on non-UTF-8 locales, basic terminals or when RUNEWIDTH_EASTASIAN=1.", JA: "auto は UTF-8 のターミナルでは罫線文字を、UTF-8 以外のロケール、簡易ターミナル、RUNEWIDTH_EASTASIAN=1 のときは ASCII を使います。"},
	mHelpMouse:        {EN: "on: the wheel moves the selection and clicks select rows and screens.", JA: "on: ホイールで選択を移動し、クリックで行や画面を選びます。"},
	mTesting:          {EN: "testing...", JA: "テスト中..."},
	mConnOKFmt:        {EN: "ok at %s", JA: "%s に成功"},
	mConnFailFmt:      {EN: "failed: %s", JA: "失敗: %s"},
	mConn401:          {EN: "failed: HackerOne rejected the stored credentials (401). Log in again.", JA: "失敗: 保存された認証情報が拒否されました (401)。ログインし直してください。"},
	mConnNoCreds:      {EN: "not logged in", JA: "未ログイン"},
	mLogoutEnv:        {EN: "Credentials come from H1_USERNAME and H1_API_TOKEN; unset them to log out.", JA: "認証情報は環境変数 H1_USERNAME/H1_API_TOKEN 由来です。解除で無効になります。"},
	mSecSafety:        {EN: "SAFETY", JA: "安全"},
	mSetAttachDirs:    {EN: "Attachment dirs", JA: "添付ディレクトリ"},
	mSetProxy:         {EN: "Proxy", JA: "プロキシ"},
	mHelpAttachDirs:   {EN: "intents attach uploads only files inside these directories (symlinks and .. are resolved first). Adding a directory is looser.", JA: "intents attach はこれらのディレクトリ内のファイルだけをアップロードします (シンボリックリンクと .. は先に解決)。追加すると緩くなります。"},
	mHelpProxy:        {EN: "The only proxy h1ctl uses; HTTP_PROXY and HTTPS_PROXY are always ignored. Setting or changing it is looser.", JA: "h1ctl が使う唯一のプロキシです。HTTP_PROXY と HTTPS_PROXY は常に無視します。設定や変更は緩くなります。"},
	mNoneValue:        {EN: "none", JA: "なし"},

	mHelpTitle:                {EN: "Keys", JA: "キー操作"},
	mPresetsTitle:             {EN: "Presets", JA: "プリセット"},
	mRecommended:              {EN: "recommended", JA: "推奨"},
	mPresetsNote:              {EN: "A preset sets tool permissions only. Nothing is saved until you press s.", JA: "プリセットはツールの権限だけを変更します。s を押すまで保存されません。"},
	mPresetStagedFmt:          {EN: "Staged preset %s. Review and save with s.", JA: "プリセット %s を反映しました。s で確認して保存します。"},
	mReviewTitleFmt:           {EN: "Review %d changes", JA: "変更の確認 (%d 件)"},
	mResignTitle:              {EN: "Re-sign the config", JA: "設定の再署名"},
	mRiskLooser:               {EN: "LOOSER", JA: "緩和"},
	mRiskStricter:             {EN: "stricter", JA: "強化"},
	mRiskNeutral:              {EN: "neutral", JA: "影響なし"},
	mReviewLooserNote:         {EN: "Includes LOOSER changes (!): only y saves.", JA: "緩和 (!) を含むため、y でのみ保存できます。"},
	mReviewSubmissionAllowFmt: {EN: "Submission allow active (programs: %s): removes per-call approval for report submission.", JA: "提出ツールが allow です (プログラム範囲: %s)。確認なしで提出できるようになります。"},
	mReviewSubmissionOnlyY:    {EN: "Only y saves while a submission tool is set to allow.", JA: "提出ツールが allow の間は y でのみ保存できます。"},
	mReviewEnterRejected:      {EN: "enter does not save looser changes. Press y to save or esc to keep editing.", JA: "緩和を含む変更は enter では保存しません。y で保存、esc で編集に戻ります。"},
	mReviewStricterNote:       {EN: "Stricter or neutral changes only: enter or y saves.", JA: "強化または影響なしの変更のみ: enter か y で保存します。"},
	mResignNote:               {EN: "Re-signing makes h1ctl trust and enforce exactly this config. Only y re-signs.", JA: "再署名すると h1ctl はこの設定を信頼して適用します。y でのみ再署名します。"},
	mResignEmpty:              {EN: "No differences from the safe defaults.", JA: "安全な既定値との差分はありません。"},
	mRangeFmt:                 {EN: "%d-%d of %d", JA: "%d-%d / 全 %d 件"},
	mSaving:                   {EN: "Saving...", JA: "保存しています..."},
	mSaveConflict:             {EN: "Another h1ctl changed the config after it was loaded, so nothing was saved. Quit and run h1ctl config again to reload.", JA: "読み込み後に別の h1ctl が設定を変更したため、保存しませんでした。終了して h1ctl config を開き直してください。"},
	mSaveFailedFmt:            {EN: "Save failed: %s", JA: "保存に失敗しました: %s"},
	mQuitTitle:                {EN: "Quit", JA: "終了"},
	mQuitDiscardFmt:           {EN: "Discard %d unsaved changes?", JA: "未保存の変更 %d 件を破棄しますか?"},
	mQuitDiscardReset:         {EN: "Discard unsaved reset?", JA: "未保存のリセットを破棄しますか?"},
	mAllowTitleFmt:            {EN: "Program allowlist (%d)", JA: "プログラム許可リスト (%d)"},
	mAllowInput:               {EN: "Add or filter:", JA: "追加 / 絞り込み:"},
	mAllowAddFmt:              {EN: "add %s", JA: "%s を追加"},
	mAllowInvalidFmt:          {EN: "%q is not a program handle (letters, digits, - and _).", JA: "%q はプログラムのハンドルではありません (英数字、- と _)。"},
	mAllowLoading:             {EN: "Loading your programs...", JA: "プログラムを読み込んでいます..."},
	mAllowErrFmt:              {EN: "Cannot load suggestions: %s", JA: "候補を読み込めません: %s"},
	mAllowModeAll:             {EN: "Programs is set to all: the allowlist applies once you switch it to listed.", JA: "プログラムが all のため、listed に切り替えるまで許可リストは適用されません。"},
	mLoginTitle:               {EN: "Log in to HackerOne", JA: "HackerOne にログイン"},
	mUsernameLabel:            {EN: "HackerOne username", JA: "HackerOne ユーザー名"},
	mTokenLabel:               {EN: "API token", JA: "API トークン"},
	mLoginHint:                {EN: "Create a Hacker API token at hackerone.com/settings/api_token/edit", JA: "Hacker API トークンは hackerone.com/settings/api_token/edit で作成します"},
	mCheckingLogin:            {EN: "Checking with HackerOne...", JA: "HackerOne に確認しています..."},
	m401Title:                 {EN: "HackerOne rejected these credentials (401).", JA: "HackerOne がこの認証情報を拒否しました (401)。"},
	m401User:                  {EN: "The username is your HackerOne username (handle), not your email address.", JA: "ユーザー名はメールアドレスではなく HackerOne のユーザー名 (ハンドル) です。"},
	m401Create:                {EN: "Create a Hacker API token at hackerone.com/settings/api_token/edit", JA: "Hacker API トークンは hackerone.com/settings/api_token/edit で作成します。"},
	m401Org:                   {EN: "Organization (Customer API) tokens do not work with the Hacker API.", JA: "組織用 (Customer API) のトークンは Hacker API では使えません。"},
	mLoginErrFmt:              {EN: "Login failed: %s", JA: "ログインに失敗しました: %s"},
	mLogoutTitle:              {EN: "Log out", JA: "ログアウト"},
	mLogoutConfirmFmt:         {EN: "Log out @%s? The API token is deleted from the OS keychain; the config signing key stays.", JA: "@%s からログアウトしますか? API トークンを OS キーチェーンから削除します。設定の署名鍵は残ります。"},
	mLoggingOut:               {EN: "Logging out...", JA: "ログアウトしています..."},
	mLogoutErrFmt:             {EN: "Logout failed: %s", JA: "ログアウトに失敗しました: %s"},
	mLoginEmpty:               {EN: "Enter both the username and the API token.", JA: "ユーザー名と API トークンの両方を入力してください。"},
	mListEmpty:                {EN: "Nothing to show. Type a value to add it.", JA: "表示する項目はありません。値を入力すると追加できます。"},
	mDirsTitleFmt:             {EN: "Attachment directories (%d)", JA: "添付ディレクトリ (%d)"},
	mDirsInput:                {EN: "Add directory:", JA: "ディレクトリを追加:"},
	mDirsRelative:             {EN: "Relative paths resolve against the directory h1ctl runs in, so ./evidence means a folder next to your work.", JA: "相対パスは h1ctl を実行したディレクトリを基準に解決します。./evidence は作業中のフォルダ内を指します。"},
	mDirsEmptyNote:            {EN: "The list is empty: no file can be uploaded as an attachment.", JA: "リストが空のため、添付ファイルは一切アップロードできません。"},
	mDirsInvalid:              {EN: "Enter a directory path without control or invisible characters.", JA: "制御文字や不可視文字を含まないパスを入力してください。"},
	mProxyTitle:               {EN: "Proxy", JA: "プロキシ"},
	mProxyInput:               {EN: "Proxy URL:", JA: "プロキシ URL:"},
	mProxyInvalidFmt:          {EN: "Not a usable proxy URL: %s", JA: "使用できないプロキシ URL です: %s"},
	mProxyOnly:                {EN: "HTTP_PROXY and HTTPS_PROXY are always ignored: this is the only proxy h1ctl ever uses.", JA: "HTTP_PROXY と HTTPS_PROXY は常に無視します。h1ctl が使うプロキシはここで設定したものだけです。"},
	mProxyEmpty:               {EN: "Leave it empty for a direct connection.", JA: "空にすると直接接続します。"},
	mProxyFormats:             {EN: "Formats: http://host:port, https://host:port or socks5://host:port", JA: "形式: http://host:port、https://host:port、socks5://host:port"},

	mWizTitle:        {EN: "setup", JA: "セットアップ"},
	mWizStep1:        {EN: "1 Login", JA: "1 ログイン"},
	mWizStep2:        {EN: "2 Choose preset", JA: "2 プリセット選択"},
	mWizStep3:        {EN: "3 Done", JA: "3 完了"},
	mWizWelcome:      {EN: "Welcome. h1ctl lets AI agents use the HackerOne Hacker API only within the permissions you set.", JA: "ようこそ。h1ctl は AI エージェントによる HackerOne Hacker API の利用を、あなたが決めた権限の範囲に制限します。"},
	mWizLoggedInFmt:  {EN: "Logged in as @%s (%s). Press enter to continue, or type new credentials to replace them.", JA: "@%s (%s) としてログイン済みです。enter で続行するか、新しい認証情報を入力して置き換えます。"},
	mWizSkipLogin:    {EN: "Skip login for now (set proxy or log in later)", JA: "今はログインをスキップ (後でプロキシ設定やログインが可能)"},
	mWizPresetIntro:  {EN: "Choose what AI agents may do. You can change every tool later with h1ctl config.", JA: "AI エージェントに許可する範囲を選んでください。各ツールは後で h1ctl config から変更できます。"},
	mWizDone:         {EN: "Setup complete: your config is signed and enforced.", JA: "セットアップ完了: 設定は署名され、適用されています。"},
	mWizSnippetIntro: {EN: "Add this block to CLAUDE.md or AGENTS.md so agents use h1ctl correctly:", JA: "エージェントが h1ctl を正しく使えるよう、次の内容を CLAUDE.md か AGENTS.md に追加してください:"},
	mWizCopyHint:     {EN: "c copies it. h1ctl guide prints it again at any time.", JA: "c でコピーします。h1ctl guide でいつでも再表示できます。"},

	vMove:         {EN: "move", JA: "移動"},
	vChange:       {EN: "change", JA: "変更"},
	vFilter:       {EN: "filter", JA: "絞り込み"},
	vPresets:      {EN: "presets", JA: "プリセット"},
	vSave:         {EN: "save", JA: "保存"},
	vResign:       {EN: "re-sign", JA: "再署名"},
	vReset:        {EN: "reset", JA: "リセット"},
	vUndo:         {EN: "undo", JA: "取り消し"},
	vHelp:         {EN: "help", JA: "ヘルプ"},
	vQuit:         {EN: "quit", JA: "終了"},
	vKeepFilter:   {EN: "keep filter", JA: "絞り込みを確定"},
	vClear:        {EN: "clear", JA: "解除"},
	vBlockedOnly:  {EN: "blocked only", JA: "ブロックのみ"},
	vShowTool:     {EN: "show tool", JA: "ツールを表示"},
	vScreens:      {EN: "screens", JA: "画面"},
	vOpen:         {EN: "open", JA: "開く"},
	vScroll:       {EN: "scroll", JA: "スクロール"},
	vClose:        {EN: "close", JA: "閉じる"},
	vStage:        {EN: "apply", JA: "反映"},
	vKeepEditing:  {EN: "keep editing", JA: "編集に戻る"},
	vDiscardQuit:  {EN: "discard and quit", JA: "破棄して終了"},
	vToggle:       {EN: "add/remove", JA: "追加/削除"},
	vNextField:    {EN: "next field", JA: "次の欄"},
	vLogIn:        {EN: "log in", JA: "ログイン"},
	vCancel:       {EN: "cancel", JA: "キャンセル"},
	vLogOut:       {EN: "log out", JA: "ログアウト"},
	vContinue:     {EN: "continue", JA: "続行"},
	vSaveContinue: {EN: "save and continue", JA: "保存して続行"},
	vBack:         {EN: "back", JA: "戻る"},
	vCopy:         {EN: "copy", JA: "コピー"},
	vFinish:       {EN: "open h1ctl config", JA: "設定画面へ"},
	vApply:        {EN: "apply", JA: "反映"},
}
