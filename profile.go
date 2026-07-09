// profile.go: aws_profile 機能（S3 上の単一設定ドキュメント AWS_PROFILE_CONFIG_S3）の
// 設定ロード・認可判定・MCP リクエスト解釈・tools/list schema 加工を担う純関数群。
//
// 設計方針（plan.json の design 節を正とする）:
//   - 設定は S3 の 1 つの JSON ドキュメント（profiles / users / tools）に一本化する。
//   - profiles が非空のときのみ Enabled=true。空文字列（未取得）は Enabled=false で無効。
//   - Role ARN はサーバー設定（設定ドキュメント）からのみ解決し、クライアント入力からは受けない。
//   - 認可は deny-by-default。マッチしないユーザーは許可 profile ゼロ。
//   - 不明 profile と権限なしはクライアント向けに同一文言（存在情報を漏らさない）。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

// profileDef は profiles の 1 エントリ（profile 名 → 定義）。
type profileDef struct {
	RoleARN     string `json:"role_arn"`
	AccountID   string `json:"account_id"`
	ExternalID  string `json:"external_id,omitempty"`
	Description string `json:"description,omitempty"`
}

// profileConfig は設定ドキュメント（profiles / users / tools）をパースした結果。
type profileConfig struct {
	Enabled bool
	// Profiles は profile 名 → profileDef。
	Profiles map[string]profileDef
	// UserProfiles はキー（"sub:<subject>" / lower-cased email / "*"）→ 許可 profile 名リスト。
	UserProfiles map[string][]string
	// ToolAllowlist が nil の場合は全 tool が対象（未設定＝全 tool 対象）。
	// 非 nil の場合はこのセットに含まれる tool のみが対象。
	ToolAllowlist map[string]bool
}

// roleARNPattern は IAM Role ARN（role path 許容）のみを受け付ける。
// arn:{partition}:iam::{account 12桁}:role/{path}
var roleARNPattern = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role/(.+)$`)

// parseRoleARN は role_arn を厳密に検証し、ARN 内の account ID を返す。
// 非 IAM role ARN（user, group 等）や partition/account 桁数の不正は拒否する。
func parseRoleARN(arn string) (accountID string, err error) {
	m := roleARNPattern.FindStringSubmatch(arn)
	if m == nil {
		return "", fmt.Errorf("invalid role_arn (must be arn:<partition>:iam::<12-digit-account>:role/<path>): %q", arn)
	}
	if strings.Contains(m[3], "*") {
		return "", fmt.Errorf("role_arn must not contain wildcards: %q", arn)
	}
	return m[2], nil
}

// s3BucketPattern は S3 バケット名（3-63 文字・小文字英数とハイフン/ドット）を検証する。
var s3BucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// parseS3URI は s3://<bucket>/<key>[?versionId=<id>] を厳密にパースする。
// versionId は唯一許容するクエリパラメータで、指定時は非空値でなければならない。
// 他スキーム・bucket 名不正・key 空・key 内 ".." セグメント・不正クエリはすべて拒否する。
func parseS3URI(uri string) (bucket, key, versionId string, err error) {
	invalid := func() (string, string, string, error) {
		return "", "", "", fmt.Errorf("invalid AWS_PROFILE_CONFIG_S3 (must be s3://<bucket>/<key>[?versionId=...]): %q", uri)
	}

	u, perr := url.Parse(uri)
	if perr != nil || u.Scheme != "s3" || u.Fragment != "" {
		return invalid()
	}
	bucket = u.Host
	if !s3BucketPattern.MatchString(bucket) {
		return invalid()
	}
	key = strings.TrimPrefix(u.Path, "/")
	if key == "" {
		return invalid()
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == ".." {
			return invalid()
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		vals, ok := q["versionId"]
		if len(q) != 1 || !ok || len(vals) != 1 || vals[0] == "" {
			return invalid()
		}
		versionId = vals[0]
	}
	return bucket, key, versionId, nil
}

// profileConfigDocument は S3 上の設定ドキュメントの最上位スキーマ。
// Tools は省略（nil=全 tool 対象）と明示指定を区別するためポインタで受ける。
type profileConfigDocument struct {
	Profiles json.RawMessage `json:"profiles"`
	Users    json.RawMessage `json:"users"`
	Tools    *[]string       `json:"tools"`
}

// loadProfileConfigFromDocument は S3 設定ドキュメント（JSON バイト列）を検証し profileConfig を返す。
// profiles は必須・非空。tools は省略（=全 tool）か非空でなければならない。
// 実際の profile/user/tool 検証は loadProfileConfig へ委譲する。
func loadProfileConfigFromDocument(doc []byte) (profileConfig, error) {
	var d profileConfigDocument
	if err := json.Unmarshal(doc, &d); err != nil {
		return profileConfig{}, fmt.Errorf("invalid profile config document JSON: %w", err)
	}

	requiredErr := errors.New(`profile config document: "profiles" is required and must be non-empty`)
	if len(d.Profiles) == 0 {
		return profileConfig{}, requiredErr
	}
	var profilesMap map[string]json.RawMessage
	if err := json.Unmarshal(d.Profiles, &profilesMap); err == nil && len(profilesMap) == 0 {
		return profileConfig{}, requiredErr
	}

	if d.Tools != nil {
		if len(*d.Tools) == 0 {
			return profileConfig{}, errors.New(`profile config document: "tools" must be omitted (= all tools) or non-empty`)
		}
		for _, name := range *d.Tools {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				return profileConfig{}, errors.New(`profile config document: "tools" entries must not be empty or whitespace`)
			}
			if strings.Contains(trimmed, ",") {
				return profileConfig{}, fmt.Errorf(`profile config document: "tools" entry %q must not contain a comma`, name)
			}
		}
	}

	usersJSON := ""
	if len(d.Users) > 0 {
		usersJSON = string(d.Users)
	}
	toolsCSV := ""
	if d.Tools != nil {
		toolsCSV = strings.Join(*d.Tools, ",")
	}

	return loadProfileConfig(string(d.Profiles), usersJSON, toolsCSV)
}

// loadProfileConfig は設定ドキュメント由来の profiles/users/tools 文字列（JSON/CSV）を
// パース・厳密検証し profileConfig を返す。profiles が空文字列なら disabled として扱う。
// 設定ドキュメント（loadProfileConfigFromDocument）経由で呼ばれる。
//
// 検証内容:
//   - profilesJSON が不正 JSON、または role_arn が IAM Role ARN 形式でない → エラー
//   - account_id が空、または role_arn 内 account と account_id が不一致 → エラー
//   - usersJSON が不正 JSON、または存在しない profile 名を参照 → エラー
//   - toolsCSV は単純なカンマ区切り（空白 trim）。空文字列は「全 tool 対象」を意味し nil を返す。
func loadProfileConfig(profilesJSON, usersJSON, toolsCSV string) (profileConfig, error) {
	cfg := profileConfig{}

	if strings.TrimSpace(profilesJSON) == "" {
		// profiles 未取得 = 機能無効。
		return cfg, nil
	}

	var rawProfiles map[string]profileDef
	if err := json.Unmarshal([]byte(profilesJSON), &rawProfiles); err != nil {
		return profileConfig{}, fmt.Errorf("invalid profiles JSON: %w", err)
	}

	profiles := make(map[string]profileDef, len(rawProfiles))
	for name, def := range rawProfiles {
		if strings.TrimSpace(def.AccountID) == "" {
			return profileConfig{}, fmt.Errorf("profiles[%q]: account_id is required", name)
		}
		arnAccount, err := parseRoleARN(def.RoleARN)
		if err != nil {
			return profileConfig{}, fmt.Errorf("profiles[%q]: %w", name, err)
		}
		if arnAccount != def.AccountID {
			return profileConfig{}, fmt.Errorf("profiles[%q]: account_id %q does not match role_arn account %q", name, def.AccountID, arnAccount)
		}
		profiles[name] = def
	}

	userProfiles := make(map[string][]string)
	if strings.TrimSpace(usersJSON) != "" {
		var rawUsers map[string][]string
		if err := json.Unmarshal([]byte(usersJSON), &rawUsers); err != nil {
			return profileConfig{}, fmt.Errorf("invalid users JSON: %w", err)
		}
		for key, names := range rawUsers {
			normalizedKey := normalizeUserKey(key)
			for _, name := range names {
				if _, ok := profiles[name]; !ok {
					return profileConfig{}, fmt.Errorf("users[%q]: unknown profile %q", key, name)
				}
			}
			userProfiles[normalizedKey] = names
		}
	}

	var toolAllowlist map[string]bool
	if strings.TrimSpace(toolsCSV) != "" {
		toolAllowlist = make(map[string]bool)
		for _, name := range splitCSV(toolsCSV) {
			toolAllowlist[name] = true
		}
	}

	cfg.Enabled = true
	cfg.Profiles = profiles
	cfg.UserProfiles = userProfiles
	cfg.ToolAllowlist = toolAllowlist
	return cfg, nil
}

// normalizeUserKey は users のキーを正規化する。
// "sub:<subject>" と "*" はそのまま、email は小文字化する。
func normalizeUserKey(key string) string {
	if key == "*" || strings.HasPrefix(key, "sub:") {
		return key
	}
	return strings.ToLower(key)
}

// allowedProfilesForUser は sub, email から許可 profile 名リストを返す（重複除去済み）。
// 優先順位: "sub:<sub>" キー > email キー（小文字比較） > "*" フォールバック。
// 個別指定（sub または email）が存在する場合は "*" をマージしない。
func allowedProfilesForUser(cfg profileConfig, sub, email string) []string {
	if !cfg.Enabled {
		return nil
	}
	if sub != "" {
		if names, ok := cfg.UserProfiles["sub:"+sub]; ok {
			return dedupeStrings(names)
		}
	}
	if email != "" {
		if names, ok := cfg.UserProfiles[strings.ToLower(email)]; ok {
			return dedupeStrings(names)
		}
	}
	if names, ok := cfg.UserProfiles["*"]; ok {
		return dedupeStrings(names)
	}
	return nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// errUnknownProfile / errProfileForbidden は authorizeProfile の内部判別用 sentinel error。
// クライアント向けメッセージは呼び出し側で統一する（存在情報を漏らさないため）。
var (
	errUnknownProfile   = errors.New("unknown profile")
	errProfileForbidden = errors.New("profile forbidden for user")
)

// profileListRewriteInfo は tools/list 応答加工（S5）に必要な per-request 情報。
// context 経由で buildProxy の Rewrite/ModifyResponse に渡す。
type profileListRewriteInfo struct {
	allowedProfiles []string
	toolAllowlist   map[string]bool
}

// ctxKeyProfileListRewrite は profileListRewriteInfo の context キー（非公開型で衝突防止）。
type ctxKeyProfileListRewrite struct{}

// contextWithProfileListRewrite は tools/list 応答加工が必要なことを context に載せる。
func contextWithProfileListRewrite(ctx context.Context, info profileListRewriteInfo) context.Context {
	return context.WithValue(ctx, ctxKeyProfileListRewrite{}, info)
}

// profileListRewriteFromContext は contextWithProfileListRewrite で載せた情報を取り出す。
// 載っていない場合（profile 機能無効・tools/list 以外）は ok=false。
func profileListRewriteFromContext(ctx context.Context) (profileListRewriteInfo, bool) {
	v, ok := ctx.Value(ctxKeyProfileListRewrite{}).(profileListRewriteInfo)
	return v, ok
}

// profileCallAuditInfo は S7 監査ログのうち upstream 応答時（ModifyResponse）にしか
// 分からない情報（upstream_status）を、転送受理時に確定した属性群と合わせて記録するために
// context 経由で buildProxy の ModifyResponse に渡す per-request 情報。
type profileCallAuditInfo struct {
	userSub         string
	userEmail       string
	awsProfile      string
	accountID       string
	roleARN         string
	toolName        string
	jsonrpcID       string
	mcpSessionID    string
	roleSessionName string
}

// ctxKeyProfileCallAudit は profileCallAuditInfo の context キー（非公開型で衝突防止）。
type ctxKeyProfileCallAudit struct{}

// contextWithProfileCallAudit は profile 経由で転送する tools/call の監査情報を context に載せる。
func contextWithProfileCallAudit(ctx context.Context, info profileCallAuditInfo) context.Context {
	return context.WithValue(ctx, ctxKeyProfileCallAudit{}, info)
}

// profileCallAuditFromContext は contextWithProfileCallAudit で載せた情報を取り出す。
func profileCallAuditFromContext(ctx context.Context) (profileCallAuditInfo, bool) {
	v, ok := ctx.Value(ctxKeyProfileCallAudit{}).(profileCallAuditInfo)
	return v, ok
}

// profileSchemaConflicts は tools/list 応答加工（S5）が検出した「上流 schema が既に aws_profile を
// 持つ tool」を記録する。S6 の tools/call フローはここに載る tool を profile 対象外（従来経路）とする。
// key = tool 名, value = true。
var profileSchemaConflicts sync.Map

// isProfileTargetTool は tool が aws_profile 必須の対象かを判定する。
//   - cfg 無効 → false
//   - schema conflict tool（上流が既に aws_profile を持つ）→ false
//   - ToolAllowlist が nil（未設定）→ 全 tool 対象で true
//   - ToolAllowlist 非 nil → セットに含まれる tool のみ true
func isProfileTargetTool(cfg profileConfig, tool string) bool {
	if !cfg.Enabled {
		return false
	}
	if _, conflict := profileSchemaConflicts.Load(tool); conflict {
		return false
	}
	if cfg.ToolAllowlist == nil {
		return true
	}
	return cfg.ToolAllowlist[tool]
}

// profileCacheEntry は profile 専用 credential キャッシュのエントリ。
// createdAt は maxTTL 経過後の強制再作成（メモリリーク防止）に使う。
// sessionName は STS に渡した実際の RoleSessionName（ログ整合用）。
type profileCacheEntry struct {
	creds       *aws.CredentialsCache
	createdAt   time.Time
	sessionName string
}

// profileCredsCache は profile ごとの credential をキャッシュする専用 sync.Map。
// 既存 assumeRoleCredsCache とは独立（挙動を混ぜない）。
// キー: profileCacheKey(sub, role_arn, external_id)。
var profileCredsCache sync.Map

// profileCacheKey は profile credential キャッシュのキーを組み立てる。
// design security: key = sub + role_arn + external_id。
func profileCacheKey(sub, roleARN, externalID string) string {
	return sub + "::" + roleARN + "::" + externalID
}

// getProfileCredentials は profileDef の role_arn を直接使用して AssumeRole し、
// profile 専用キャッシュに格納した *aws.CredentialsCache と RoleSessionName を返す。
//
// 設計上の要点:
//   - Role ARN は def.RoleARN（サーバー設定由来）をそのまま使い、ARN 再構築をしない。
//   - external_id も def.ExternalID をそのまま渡す（設定由来のみ）。
//   - キャッシュキーは sub + role_arn + external_id。異なる external_id は別エントリ。
//   - maxTTL 経過後はエントリを削除して再作成する（既存 getAssumeRoleCredentials 慣習に倣う）。
//   - 非 transient な AssumeRole 失敗時はキャッシュエントリを削除する。
func getProfileCredentials(ctx context.Context, stsClient stscreds.AssumeRoleAPIClient, def profileDef, sub, email string, maxTTL time.Duration) (*aws.CredentialsCache, string, error) {
	cacheKey := profileCacheKey(sub, def.RoleARN, def.ExternalID)

	if cached, ok := profileCredsCache.Load(cacheKey); ok {
		entry := cached.(*profileCacheEntry)
		if time.Since(entry.createdAt) < maxTTL {
			return entry.creds, entry.sessionName, nil
		}
		profileCredsCache.CompareAndDelete(cacheKey, cached)
	}

	sessionName := buildSessionName("gw-pf-", sessionIdentifier(email, sub), "")

	provider := stscreds.NewAssumeRoleProvider(stsClient, def.RoleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = sessionName
		if def.ExternalID != "" {
			o.ExternalID = aws.String(def.ExternalID)
		}
	})

	evictingProvider := credentialsProviderFunc(func(innerCtx context.Context) (aws.Credentials, error) {
		c, err := provider.Retrieve(innerCtx)
		if err != nil {
			if classifyFederatedError(err) != federatedErrTransient {
				profileCredsCache.Delete(cacheKey)
			}
			return aws.Credentials{}, err
		}
		return c, nil
	})

	newEntry := &profileCacheEntry{
		creds: aws.NewCredentialsCache(evictingProvider, func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = 5 * time.Minute
		}),
		createdAt:   time.Now(),
		sessionName: sessionName,
	}
	actual, _ := profileCredsCache.LoadOrStore(cacheKey, newEntry)
	actualEntry := actual.(*profileCacheEntry)
	return actualEntry.creds, actualEntry.sessionName, nil
}

// authorizeProfile は profileName が cfg.Profiles に存在し、かつ sub/email に許可されているかを
// 判定し、成立時のみ profileDef を返す。
func authorizeProfile(cfg profileConfig, sub, email, profileName string) (profileDef, error) {
	def, ok := cfg.Profiles[profileName]
	if !ok {
		return profileDef{}, errUnknownProfile
	}
	allowed := allowedProfilesForUser(cfg, sub, email)
	for _, name := range allowed {
		if name == profileName {
			return def, nil
		}
	}
	return profileDef{}, errProfileForbidden
}

// mcpVerdict は parseMCPRequest の判定結果種別。
type mcpVerdict int

const (
	verdictPassthrough mcpVerdict = iota
	verdictToolsCall
	verdictToolsList
	verdictReject
)

// mcpParseResult は parseMCPRequest の結果。
type mcpParseResult struct {
	Verdict    mcpVerdict
	Tool       string // tools/call の場合のみ設定
	Profile    string // params.arguments.aws_profile（指定されていれば）
	HasProfile bool
	ID         json.RawMessage // JSON-RPC id（あれば）
	Reason     string          // verdictReject の理由
}

// parseMCPRequest は JSON-RPC リクエストボディから method/tool/aws_profile を抽出し、
// profiles 有効時の fail-closed 判定を行う純関数（HTTP 依存なし）。
//
// profilesEnabled=false の場合は常に verdictPassthrough を返す（fail-safe 透過）。
// profilesEnabled=true の場合:
//   - JSON parse 不能 / jsonrpc フィールド欠落 → verdictReject
//   - method が tasks/ prefix → verdictReject（profile と非同期タスクの binding 未対応）
//   - method が tools/call で arguments が非 object、または aws_profile が非 string → verdictReject
//   - method が tools/call → verdictToolsCall
//   - method が tools/list → verdictToolsList
//   - その他の正常 JSON-RPC（initialize, notifications 等） → verdictPassthrough
func parseMCPRequest(body []byte, profilesEnabled bool) mcpParseResult {
	if !profilesEnabled {
		return mcpParseResult{Verdict: verdictPassthrough}
	}

	var rpc struct {
		JSONRPC json.RawMessage `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil {
		return mcpParseResult{Verdict: verdictReject, Reason: "request body is not valid JSON-RPC"}
	}
	if len(rpc.JSONRPC) == 0 {
		return mcpParseResult{Verdict: verdictReject, ID: rpc.ID, Reason: "missing jsonrpc field"}
	}

	if strings.HasPrefix(rpc.Method, "tasks/") {
		return mcpParseResult{Verdict: verdictReject, ID: rpc.ID, Reason: "tasks/ methods are not supported when aws_profile is enabled"}
	}

	if rpc.Method == "tools/list" {
		return mcpParseResult{Verdict: verdictToolsList, ID: rpc.ID}
	}

	if rpc.Method != "tools/call" {
		return mcpParseResult{Verdict: verdictPassthrough, ID: rpc.ID}
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(rpc.Params) > 0 {
		if err := json.Unmarshal(rpc.Params, &params); err != nil {
			return mcpParseResult{Verdict: verdictReject, ID: rpc.ID, Reason: "invalid params"}
		}
	}

	result := mcpParseResult{Verdict: verdictToolsCall, Tool: params.Name, ID: rpc.ID}

	if len(params.Arguments) == 0 || string(bytesTrimSpace(params.Arguments)) == "null" {
		return result
	}

	var args map[string]json.RawMessage
	if err := json.Unmarshal(params.Arguments, &args); err != nil {
		return mcpParseResult{Verdict: verdictReject, ID: rpc.ID, Reason: "arguments must be a JSON object"}
	}

	if raw, ok := args["aws_profile"]; ok {
		var profile string
		if err := json.Unmarshal(raw, &profile); err != nil {
			return mcpParseResult{Verdict: verdictReject, ID: rpc.ID, Reason: "aws_profile must be a string"}
		}
		result.Profile = profile
		result.HasProfile = true
	}

	return result
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// stripAWSProfile は JSON-RPC リクエストボディの params.arguments.aws_profile キーのみを削除し、
// 他のキー（他の arguments キー・_meta 等）はそのまま保持する。
// arguments が不在、または aws_profile キーが存在しない場合は元のボディをそのまま返す。
func stripAWSProfile(body []byte) ([]byte, error) {
	var rpc map[string]json.RawMessage
	if err := json.Unmarshal(body, &rpc); err != nil {
		return nil, fmt.Errorf("stripAWSProfile: invalid JSON: %w", err)
	}
	paramsRaw, ok := rpc["params"]
	if !ok {
		return body, nil
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(paramsRaw, &params); err != nil {
		return body, nil
	}
	argsRaw, ok := params["arguments"]
	if !ok {
		return body, nil
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(argsRaw, &args); err != nil {
		return body, nil
	}
	if _, ok := args["aws_profile"]; !ok {
		return body, nil
	}
	delete(args, "aws_profile")
	newArgs, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("stripAWSProfile: %w", err)
	}
	params["arguments"] = newArgs
	newParams, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("stripAWSProfile: %w", err)
	}
	rpc["params"] = newParams
	newBody, err := json.Marshal(rpc)
	if err != nil {
		return nil, fmt.Errorf("stripAWSProfile: %w", err)
	}
	return newBody, nil
}

// injectAWSProfileSchema は tools/list 応答ボディの result.tools[].inputSchema に
// aws_profile enum property を注入する純関数。allowedProfiles が指定した tool（toolAllowlist が
// nil の場合は全 tool）のみを加工対象とする。
//
// 上流 schema に既に aws_profile property が存在する tool は conflict として報告し、加工しない
// （呼び出し側で warn ログ + その tool を profile 対象外にする判断材料）。
// tools が空 / result がない（error 応答等） / tools/list 形状でない場合は原文のまま返す。
func injectAWSProfileSchema(body []byte, allowedProfiles []string, toolAllowlist map[string]bool) (newBody []byte, conflicts []string, err error) {
	var rpc map[string]json.RawMessage
	if err := json.Unmarshal(body, &rpc); err != nil {
		return body, nil, nil
	}
	resultRaw, ok := rpc["result"]
	if !ok {
		return body, nil, nil
	}

	var result struct {
		Tools []json.RawMessage `json:"tools"`
		Rest  map[string]json.RawMessage
	}
	var resultMap map[string]json.RawMessage
	if err := json.Unmarshal(resultRaw, &resultMap); err != nil {
		return body, nil, nil
	}
	toolsRaw, ok := resultMap["tools"]
	if !ok {
		return body, nil, nil
	}
	if err := json.Unmarshal(toolsRaw, &result.Tools); err != nil {
		return body, nil, nil
	}

	enumJSON, err := json.Marshal(allowedProfiles)
	if err != nil {
		return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
	}

	newTools := make([]json.RawMessage, len(result.Tools))
	for i, toolRaw := range result.Tools {
		var tool map[string]json.RawMessage
		if err := json.Unmarshal(toolRaw, &tool); err != nil {
			newTools[i] = toolRaw
			continue
		}

		var toolName string
		if nameRaw, ok := tool["name"]; ok {
			_ = json.Unmarshal(nameRaw, &toolName)
		}

		if toolAllowlist != nil && !toolAllowlist[toolName] {
			newTools[i] = toolRaw
			continue
		}

		var schema map[string]json.RawMessage
		if raw, ok := tool["inputSchema"]; ok {
			if err := json.Unmarshal(raw, &schema); err != nil {
				newTools[i] = toolRaw
				continue
			}
		}
		if schema == nil {
			schema = make(map[string]json.RawMessage)
		}

		var properties map[string]json.RawMessage
		if raw, ok := schema["properties"]; ok {
			if err := json.Unmarshal(raw, &properties); err != nil {
				newTools[i] = toolRaw
				continue
			}
		}
		if properties == nil {
			properties = make(map[string]json.RawMessage)
		}

		if _, exists := properties["aws_profile"]; exists {
			conflicts = append(conflicts, toolName)
			newTools[i] = toolRaw
			continue
		}

		awsProfileProp := fmt.Sprintf(`{"type":"string","enum":%s,"description":"AWS profile to use for this tool call (required)."}`, string(enumJSON))
		properties["aws_profile"] = json.RawMessage(awsProfileProp)
		newPropertiesJSON, err := json.Marshal(properties)
		if err != nil {
			return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
		}
		schema["properties"] = newPropertiesJSON

		var required []string
		if raw, ok := schema["required"]; ok {
			_ = json.Unmarshal(raw, &required)
		}
		hasRequired := false
		for _, r := range required {
			if r == "aws_profile" {
				hasRequired = true
				break
			}
		}
		if !hasRequired {
			required = append(required, "aws_profile")
		}
		requiredJSON, err := json.Marshal(required)
		if err != nil {
			return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
		}
		schema["required"] = requiredJSON

		newSchemaJSON, err := json.Marshal(schema)
		if err != nil {
			return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
		}
		tool["inputSchema"] = newSchemaJSON

		newToolJSON, err := json.Marshal(tool)
		if err != nil {
			return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
		}
		newTools[i] = newToolJSON
	}

	newToolsJSON, err := json.Marshal(newTools)
	if err != nil {
		return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
	}
	resultMap["tools"] = newToolsJSON
	newResultJSON, err := json.Marshal(resultMap)
	if err != nil {
		return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
	}
	rpc["result"] = newResultJSON

	newBodyJSON, err := json.Marshal(rpc)
	if err != nil {
		return nil, nil, fmt.Errorf("injectAWSProfileSchema: %w", err)
	}
	return newBodyJSON, conflicts, nil
}
