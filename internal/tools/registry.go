package tools

import (
	"net/http"
	"strconv"
)

// Pagination and output limits shared by the CLI, the API client and the JSON
// Schemas. They are part of the documented contract.
const (
	DefaultPageSize = 25
	MaxPageSize     = 100
	DefaultMaxItems = 500
	MaxMaxItems     = 50000
	// ScopesPageWindow is the most structured scopes HackerOne serves through
	// page[number] (page[number]*page[size] <= 9999); past it, pagination must
	// switch to filter[id__gt].
	ScopesPageWindow = 9999
	// MaxQueryLen bounds free-text query parameters.
	MaxQueryLen = 1000
	// MaxFieldOffset bounds --field-offset so callers cannot pass absurd values.
	MaxFieldOffset = 10_000_000
)

// Shared parameter definitions.
var (
	paramProgram = Param{
		Name: "program", Kind: KindString, In: InPath, API: "handle", Required: true,
		MaxLen: 100, Pattern: HandlePattern,
		Description: Text{EN: "Program handle, e.g. security", JA: "プログラムのハンドル (例: security)"},
	}
	paramReportID = Param{
		Name: "id", Kind: KindInteger, In: InPath, API: "id", Required: true, Pattern: IDPattern,
		Description: Text{EN: "Report ID", JA: "レポート ID"},
	}
	paramIntentID = Param{
		Name: "id", Kind: KindInteger, In: InPath, API: "id", Required: true, Pattern: IDPattern,
		Description: Text{EN: "Report intent ID", JA: "レポートインテント ID"},
	}
	paramBodyFile = Param{
		Name: "file", Kind: KindString, In: InBody, Required: true,
		Description: Text{
			EN: "Path to a JSON file with the request attributes, or - to read stdin",
			JA: "リクエスト属性を書いた JSON ファイルのパス。- で標準入力から読み込みます",
		},
	}
	paramTeamHandle = Param{
		Name: "program", Kind: KindString, In: InBodyField, API: "team_handle",
		MaxLen: 100, Pattern: HandlePattern,
		Description: Text{
			EN: "Program handle; fills team_handle when the body omits it",
			JA: "プログラムのハンドル。本文に team_handle がない場合に補完します",
		},
	}
)

var registry = []Tool{
	{
		ID: "programs.list", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/programs", Default: Allow, Scope: ScopeNone,
		Paginated: true, Untrusted: true, StripAccountFields: true, RateClass: RateRead,
		Description: Text{
			EN: "List the programs you can access, with handles and basic metadata.",
			JA: "アクセスできるプログラムをハンドルと基本情報付きで一覧表示します。",
		},
		Risk: Text{
			EN: "Lists accessible programs. Public data, low risk. Account-specific fields such as " +
				"bounty_earned_for_user and bookmarked are removed.",
			JA: "アクセス可能なプログラムを一覧表示します。公開情報のためリスクは低めです。" +
				"bounty_earned_for_user や bookmarked などアカウント固有の項目は取り除きます。",
		},
	},
	{
		ID: "programs.get", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/programs/{handle}", Default: Allow, Scope: ScopeHandle,
		Untrusted: true, StripAccountFields: true, RateClass: RateRead,
		Params: []Param{paramProgram},
		Description: Text{
			EN: "Show one program's policy and metadata.",
			JA: "指定したプログラムのポリシーとメタデータを表示します。",
		},
		Risk: Text{
			EN: "Reads program policy & metadata. The policy text is written by a third party. " +
				"Account-specific fields such as bounty_earned_for_user and bookmarked are removed.",
			JA: "プログラムのポリシーとメタデータを読み取ります。ポリシー本文は第三者が書いたテキストです。" +
				"bounty_earned_for_user や bookmarked などアカウント固有の項目は取り除きます。",
		},
	},
	{
		ID: "scopes.list", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/programs/{handle}/structured_scopes", Default: Allow, Scope: ScopeHandle,
		Paginated: true, Untrusted: true, RateClass: RateScopes,
		Params: []Param{paramProgram},
		Description: Text{
			EN: "List a program's structured scopes: assets, bounty eligibility and instructions.",
			JA: "プログラムの構造化スコープ (資産、報奨金の対象か、注意事項) を一覧表示します。",
		},
		Risk: Text{
			EN: "Lists structured scopes. --all switches to filter[id__gt] past 10,000 records.",
			JA: "構造化スコープを一覧表示します。--all で 10,000 件を超えると filter[id__gt] に切り替えます。",
		},
	},
	{
		ID: "scopes.exclusions", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/programs/{handle}/scope_exclusions", Default: Allow, Scope: ScopeHandle,
		Untrusted: true, RateClass: RateRead,
		Params: []Param{paramProgram},
		Description: Text{
			EN: "List a program's out-of-scope exclusions.",
			JA: "プログラムの対象外 (除外) 項目を一覧表示します。",
		},
		Risk: Text{
			EN: "Lists out-of-scope exclusions. Public data, low risk.",
			JA: "対象外の項目を一覧表示します。公開情報のためリスクは低めです。",
		},
	},
	{
		ID: "weaknesses.list", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/programs/{handle}/weaknesses", Default: Allow, Scope: ScopeHandle,
		Paginated: true, Untrusted: true, RateClass: RateRead,
		Params: []Param{paramProgram},
		Description: Text{
			EN: "List the CWE weakness types a program accepts.",
			JA: "プログラムが受け付ける CWE の脆弱性タイプを一覧表示します。",
		},
		Risk: Text{
			EN: "Lists program CWE weaknesses. Public data, low risk.",
			JA: "プログラムの CWE 一覧を読み取ります。公開情報のためリスクは低めです。",
		},
	},
	{
		ID: "hacktivity.search", Category: PublicRead, Method: http.MethodGet,
		Path: "/v1/hackers/hacktivity", Default: Allow, Scope: ScopeNone,
		Paginated: true, MaxPageSize: 50, OmitNextLink: true, Untrusted: true, RateClass: RateRead,
		Params: []Param{
			{
				Name: "query", Kind: KindString, In: InQuery, API: "queryString", MaxLen: MaxQueryLen,
				Description: Text{
					EN: "Lucene query, e.g. severity_rating:critical AND disclosed:true",
					JA: "Lucene 形式の検索クエリ (例: severity_rating:critical AND disclosed:true)",
				},
			},
			{
				Name: "sort", Kind: KindString, In: InQuery, API: "sort",
				Enum: []string{
					"-latest_disclosable_activity_at", "latest_disclosable_activity_at",
					"-disclosed_at", "disclosed_at",
					"-total_awarded_amount", "total_awarded_amount",
					"-votes", "votes",
				},
				Description: Text{
					EN: "Sort field; a leading - sorts descending",
					JA: "並び替えの項目。先頭に - を付けると降順になります",
				},
			},
		},
		Description: Text{
			EN: "Search publicly disclosed Hacktivity reports.",
			JA: "公開済みの Hacktivity レポートを検索します。",
		},
		Risk: Text{
			EN: "Searches public hacktivity reports. Results are third-party text.",
			JA: "公開 Hacktivity を検索します。結果は第三者が書いたテキストです。",
		},
	},
	{
		ID: "reports.list", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/me/reports", Default: Ask, Scope: ScopeNone,
		Paginated: true, Untrusted: true, MayHaveSignedURLs: true, RateClass: RateRead,
		Description: Text{
			EN: "List the reports you have submitted.",
			JA: "自分が提出したレポートを一覧表示します。",
		},
		Risk: Text{
			EN: "Lists your submitted reports and sends their titles and states to your AI provider.",
			JA: "提出済みレポートのタイトルや状態を一覧表示し、AI プロバイダーに送信します。",
		},
	},
	{
		ID: "reports.get", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/reports/{id}", Default: Ask, Scope: ScopeResource, Resource: ResourceReport,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateRead,
		Params: []Param{paramReportID},
		Description: Text{
			EN: "Show one of your reports, including the full write-up and comment activities.",
			JA: "自分のレポートを本文やコメント履歴付きで 1 件表示します。",
		},
		Risk: Text{
			EN: "Sends an unpublished vulnerability write-up to your AI provider.",
			JA: "未公開の脆弱性レポート本文を AI プロバイダーに送信します。",
		},
	},
	{
		ID: "intents.list", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/report_intents", Default: Ask, Scope: ScopeNone,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateRead,
		Description: Text{
			EN: "List all your draft report intents (not paginated).",
			JA: "下書き中のレポートインテントを全件表示します (ページネーションなし)。",
		},
		Risk: Text{
			EN: "Lists your draft report intents, which may describe unpatched vulnerabilities.",
			JA: "下書きのレポートインテントを一覧表示します。未修正の脆弱性が含まれる場合があります。",
		},
	},
	{
		ID: "intents.get", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/report_intents/{id}", Default: Ask, Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateRead,
		Params: []Param{paramIntentID},
		Description: Text{
			EN: "Show one draft report intent.",
			JA: "下書きのレポートインテントを 1 件表示します。",
		},
		Risk: Text{
			EN: "Reads draft report intent details, which may describe unpatched vulnerabilities.",
			JA: "下書きの詳細を読み取ります。未修正の脆弱性が含まれる場合があります。",
		},
	},
	{
		ID: "payments.balance", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/payments/balance", Default: Ask, Scope: ScopeNone,
		RateClass: RateRead,
		Description: Text{
			EN: "Show your current bounty balance.",
			JA: "現在の報奨金残高を表示します。",
		},
		Risk: Text{
			EN: "Exposes your account's bounty balance to your AI provider.",
			JA: "アカウントの報奨金残高を AI プロバイダーに開示します。",
		},
	},
	{
		ID: "payments.earnings", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/payments/earnings", Default: Ask, Scope: ScopeNone,
		Paginated: true, Untrusted: true, RateClass: RateRead,
		Description: Text{
			EN: "List your bounty earnings.",
			JA: "報奨金の獲得履歴を一覧表示します。",
		},
		Risk: Text{
			EN: "Exposes your bounty earning history to your AI provider.",
			JA: "報奨金の獲得履歴を AI プロバイダーに開示します。",
		},
	},
	{
		ID: "payments.payouts", Category: PrivateRead, Method: http.MethodGet,
		Path: "/v1/hackers/payments/payouts", Default: Ask, Scope: ScopeNone,
		Paginated: true, Untrusted: true, RateClass: RateRead,
		Description: Text{
			EN: "List your payouts.",
			JA: "出金 (支払い) 履歴を一覧表示します。",
		},
		Risk: Text{
			EN: "Exposes your payout history to your AI provider.",
			JA: "出金履歴を AI プロバイダーに開示します。",
		},
	},
	{
		ID: "intents.create", Category: Drafts, Method: http.MethodPost,
		Path: "/v1/hackers/report_intents", Default: Ask, Scope: ScopeHandle,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{paramBodyFile, paramTeamHandle},
		Body: &Body{Type: "report-intent", Fields: []BodyField{
			{Name: "team_handle", Kind: KindString, Required: true, Description: Text{
				EN: "Program handle (the program must have Report Assistant enabled)",
				JA: "プログラムのハンドル (Report Assistant が有効なプログラムに限ります)",
			}},
			{Name: "description", Kind: KindString, Required: true, Description: Text{
				EN: "Description of the vulnerability",
				JA: "脆弱性の説明",
			}},
		}},
		Description: Text{
			EN: "Create a draft report intent for a program with Report Assistant.",
			JA: "Report Assistant を使ってプログラム向けの下書きレポートインテントを作成します。",
		},
		Risk: Text{
			EN: "Creates a draft report intent on HackerOne. Nothing is submitted to the program.",
			JA: "HackerOne 上に下書きを作成します。プログラムへの提出は行われません。",
		},
	},
	{
		ID: "intents.update", Category: Drafts, Method: http.MethodPatch,
		Path: "/v1/hackers/report_intents/{id}", Default: Ask, Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{paramIntentID, paramBodyFile},
		Body: &Body{Type: "report-intent", Fields: []BodyField{
			{Name: "description", Kind: KindString, Required: true, Description: Text{
				EN: "New description of the vulnerability",
				JA: "脆弱性の新しい説明",
			}},
		}},
		Description: Text{
			EN: "Replace the description of a draft report intent.",
			JA: "下書きのレポートインテントの説明を書き換えます。",
		},
		Risk: Text{
			EN: "Modifies an existing draft report intent.",
			JA: "既存の下書きを変更します。",
		},
	},
	{
		ID: "intents.attach", Category: Drafts, Method: http.MethodPost,
		Path: "/v1/hackers/report_intents/{id}/attachments", Default: Ask, Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{
			paramIntentID,
			{
				Name: "file", Kind: KindString, In: InAttachment, API: "files[]", Required: true,
				Description: Text{
					EN: "File to upload; it must be inside an allowed attachment directory",
					JA: "アップロードするファイル。許可された添付ディレクトリ内のものに限ります",
				},
			},
		},
		Description: Text{
			EN: "Upload a local file as an attachment to a draft report intent.",
			JA: "ローカルファイルを下書きのレポートインテントに添付します。",
		},
		Risk: Text{
			EN: "Uploads a local file to HackerOne. Only files inside the allowed directories can be sent.",
			JA: "ローカルファイルを HackerOne にアップロードします。許可されたディレクトリ内のファイルだけを送れます。",
		},
	},
	{
		ID: "intents.delete", Category: Destructive, Method: http.MethodDelete,
		Path: "/v1/hackers/report_intents/{id}", Default: Deny, Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{paramIntentID},
		Description: Text{
			EN: "Delete a draft report intent.",
			JA: "下書きのレポートインテントを削除します。",
		},
		Risk: Text{
			EN: "Permanently deletes a report intent. This cannot be undone.",
			JA: "レポートインテントを完全に削除します。元に戻せません。",
		},
	},
	{
		ID: "intents.detach", Category: Destructive, Method: http.MethodDelete,
		Path: "/v1/hackers/report_intents/{id}/attachments/{attachment_id}", Default: Deny,
		Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{
			paramIntentID,
			{
				Name: "attachment-id", Kind: KindInteger, In: InPath, API: "attachment_id", Required: true,
				Pattern:     IDPattern,
				Description: Text{EN: "Attachment ID", JA: "添付ファイル ID"},
			},
		},
		Description: Text{
			EN: "Remove an attachment from a draft report intent.",
			JA: "下書きのレポートインテントから添付ファイルを削除します。",
		},
		Risk: Text{
			EN: "Permanently removes an attachment. This cannot be undone.",
			JA: "添付ファイルを完全に削除します。元に戻せません。",
		},
	},
	{
		ID: "intents.submit", Category: Submissions, Method: http.MethodPost,
		Path: "/v1/hackers/report_intents/{id}/submit", Default: Ask, Scope: ScopeResource, Resource: ResourceIntent,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{paramIntentID},
		Description: Text{
			EN: "Submit a ready report intent to its program as a report.",
			JA: "準備が整ったレポートインテントを、レポートとしてプログラムに提出します。",
		},
		Risk: Text{
			EN: "Submits the report to the program. Defaults to ask; allowing it lets AI submit reports without confirmation.",
			JA: "レポートをプログラムに提出します。既定は ask です。allow にすると AI が確認なしで提出できるようになります。",
		},
	},
	{
		ID: "reports.create", Category: Submissions, Method: http.MethodPost,
		Path: "/v1/hackers/reports", Default: Ask, Scope: ScopeHandle,
		Untrusted: true, MayHaveSignedURLs: true, RateClass: RateWrite,
		Params: []Param{paramBodyFile, paramTeamHandle},
		Body: &Body{Type: "report", Fields: []BodyField{
			{Name: "team_handle", Kind: KindString, Required: true, Description: Text{
				EN: "Program handle", JA: "プログラムのハンドル",
			}},
			{Name: "title", Kind: KindString, Required: true, Description: Text{
				EN: "Report title", JA: "レポートのタイトル",
			}},
			{Name: "vulnerability_information", Kind: KindString, Required: true, Description: Text{
				EN: "Full write-up: steps to reproduce and proof of concept",
				JA: "再現手順や PoC を含むレポート本文",
			}},
			{Name: "impact", Kind: KindString, Required: true, Description: Text{
				EN: "Impact of the vulnerability", JA: "脆弱性の影響",
			}},
			{Name: "severity_rating", Kind: KindString, Enum: []string{"none", "low", "medium", "high", "critical"}, Description: Text{
				EN: "Severity rating; some programs require it",
				JA: "深刻度。必須とするプログラムもあります",
			}},
			{Name: "weakness_id", Kind: KindInteger, Description: Text{
				EN: "Weakness ID from weaknesses list", JA: "weaknesses list で得た脆弱性タイプ ID",
			}},
			{Name: "structured_scope_id", Kind: KindInteger, Description: Text{
				EN: "Structured scope ID from scopes list", JA: "scopes list で得た構造化スコープ ID",
			}},
		}},
		Description: Text{
			EN: "Submit a new report directly (no custom fields or attachments).",
			JA: "新しいレポートを直接提出します (カスタム欄・添付は非対応)。",
		},
		Risk: Text{
			EN: "Directly submits a new report to the program. Defaults to ask; allowing it lets AI submit reports without confirmation.",
			JA: "新しいレポートをプログラムに直接提出します。既定は ask です。allow にすると AI が確認なしで提出できるようになります。",
		},
	},
}

// Options are the h1ctl-level flags every tool accepts in addition to its own
// parameters. Pagination options only apply to paginated tools.
var (
	OptionFields = Param{
		Name: "fields", Kind: KindString, In: InOption, MaxLen: 1000,
		Description: Text{
			EN: "Comma-separated keys to keep in each object, e.g. id,title,program.handle",
			JA: "各オブジェクトに残すキー (カンマ区切り)。例: id,title,program.handle",
		},
	}
	OptionFieldOffset = Param{
		Name: "field-offset", Kind: KindInteger, In: InOption,
		Description: Text{
			EN: "Skip the first N characters of fields longer than max_field_length to read truncated text",
			JA: "最大フィールド長を超える文字列の先頭 N 文字をスキップし、切り詰められた続きを読み取ります",
		},
	}
	OptionIncludeSignedURLs = Param{
		Name: "include-signed-urls", Kind: KindBoolean, In: InOption,
		Description: Text{
			EN: "Reveal expiring_url signed attachment URLs (redacted by default)",
			JA: "添付ファイルの署名付き一時 URL (expiring_url) を隠さずに出力します (既定ではマスク)",
		},
	}
	OptionDryRun = Param{
		Name: "dry-run", Kind: KindBoolean, In: InOption,
		Description: Text{
			EN: "Evaluate the permission policy and preview the request without sending it",
			JA: "リクエストを送らずに、権限ポリシーの判定とリクエスト内容だけを確認します",
		},
	}
	OptionPage = Param{
		Name: "page", Kind: KindInteger, In: InOption,
		Description: Text{EN: "Page number (default 1)", JA: "ページ番号 (既定値 1)"},
	}
	OptionPageSize = Param{
		Name: "page-size", Kind: KindInteger, In: InOption,
		Description: Text{EN: "Items per page, 1-100 (default 25)", JA: "1 ページの件数。1-100 (既定値 25)"},
	}
	OptionAll = Param{
		Name: "all", Kind: KindBoolean, In: InOption,
		Description: Text{
			EN: "Fetch every page, up to --max-items",
			JA: "--max-items を上限に全ページを取得します",
		},
	}
	OptionMaxItems = Param{
		Name: "max-items", Kind: KindInteger, In: InOption,
		Description: Text{
			EN: "Item cap for --all (default 500, max 50000)",
			JA: "--all の取得上限 (既定値 500、最大 50000)",
		},
	}
)

// Options returns the h1ctl-level flags accepted by t, in help order.
// OptionIncludeSignedURLs precedes OptionFields so a long --fields list cannot
// push --include-signed-urls past the 300-rune approval prompt summary cutoff.
func (t Tool) Options() []Param {
	var opts []Param
	if t.MayHaveSignedURLs {
		opts = append(opts, OptionIncludeSignedURLs)
	}
	opts = append(opts, OptionFields, OptionFieldOffset)
	if t.Paginated {
		pageSize := OptionPageSize
		if m := t.EffectiveMaxPageSize(); m != MaxPageSize {
			pageSize.Description = Text{
				EN: "Items per page, 1-" + strconv.Itoa(m) + " (default " + strconv.Itoa(DefaultPageSize) + ")",
				JA: "1 ページの件数。1-" + strconv.Itoa(m) + " (既定値 " + strconv.Itoa(DefaultPageSize) + ")",
			}
		}
		opts = append(opts, OptionPage, pageSize, OptionAll, OptionMaxItems)
	}
	return append(opts, OptionDryRun)
}

var index = func() map[ID]int {
	m := make(map[ID]int, len(registry))
	for i, t := range registry {
		m[t.ID] = i
	}
	return m
}()

// All returns every tool in presentation order (grouped by category). The
// returned slice is a copy; callers may not mutate the registry.
func All() []Tool {
	out := make([]Tool, len(registry))
	copy(out, registry)
	return out
}

// Lookup returns the tool with the given ID.
func Lookup(id ID) (Tool, bool) {
	i, ok := index[id]
	if !ok {
		return Tool{}, false
	}
	return registry[i], true
}

// LookupCLI returns the tool for a "<group> <action>" CLI path.
func LookupCLI(group, action string) (Tool, bool) {
	return Lookup(ID(group + "." + action))
}

// Groups returns the CLI groups in first-appearance order.
func Groups() []string {
	var groups []string
	seen := map[string]bool{}
	for _, t := range registry {
		if g := t.ID.Group(); !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	return groups
}

// InGroup returns the tools of one CLI group in registry order.
func InGroup(group string) []Tool {
	var out []Tool
	for _, t := range registry {
		if t.ID.Group() == group {
			out = append(out, t)
		}
	}
	return out
}
