package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestLoadProfileConfig: 正常 JSON / 不正 JSON はエラー / 未設定なら disabled / account_id 必須
func TestLoadProfileConfig(t *testing.T) {
	t.Run("正常 JSON", func(t *testing.T) {
		cfg, err := loadProfileConfig(
			`{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"111111111111"}}`,
			"", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.Enabled {
			t.Fatal("expected Enabled=true")
		}
		if len(cfg.Profiles) != 1 || cfg.Profiles["dev"].AccountID != "111111111111" {
			t.Fatalf("unexpected profiles: %+v", cfg.Profiles)
		}
	})

	t.Run("不正 JSON はエラー", func(t *testing.T) {
		_, err := loadProfileConfig(`not a json`, "", "")
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("未設定なら disabled", func(t *testing.T) {
		cfg, err := loadProfileConfig("", "", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Enabled {
			t.Fatal("expected Enabled=false")
		}
	})

	t.Run("account_id 必須", func(t *testing.T) {
		_, err := loadProfileConfig(`{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev"}}`, "", "")
		if err == nil {
			t.Fatal("expected error for missing account_id")
		}
	})
}

// TestLoadProfileConfig_RoleARN: role_arn の厳密 parse / ARN 内 account と account_id 不一致は起動エラー
func TestLoadProfileConfig_RoleARN(t *testing.T) {
	cases := []struct {
		name         string
		profilesJSON string
		wantErr      bool
	}{
		{
			name:         "partition・role path 付き ARN を許容",
			profilesJSON: `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/path/to/McpDev","account_id":"111111111111"}}`,
			wantErr:      false,
		},
		{
			name:         "aws-cn partition を許容",
			profilesJSON: `{"dev":{"role_arn":"arn:aws-cn:iam::111111111111:role/McpDev","account_id":"111111111111"}}`,
			wantErr:      false,
		},
		{
			name:         "非 IAM role ARN (user) は拒否",
			profilesJSON: `{"dev":{"role_arn":"arn:aws:iam::111111111111:user/McpDev","account_id":"111111111111"}}`,
			wantErr:      true,
		},
		{
			name:         "ARN 内 account と account_id の不一致は起動エラー",
			profilesJSON: `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"222222222222"}}`,
			wantErr:      true,
		},
		{
			name:         "account 桁数不正は拒否",
			profilesJSON: `{"dev":{"role_arn":"arn:aws:iam::123:role/McpDev","account_id":"123"}}`,
			wantErr:      true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadProfileConfig(tc.profilesJSON, "", "")
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestLoadProfileConfig_Users: email キー（小文字正規化）/ sub: プレフィックスキー / "*" 既定 /
// 未定義 profile 名を参照する mapping は起動エラー
func TestLoadProfileConfig_Users(t *testing.T) {
	profilesJSON := `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"111111111111"},"prod":{"role_arn":"arn:aws:iam::222222222222:role/McpProd","account_id":"222222222222"}}`

	t.Run("email キー（小文字正規化）", func(t *testing.T) {
		cfg, err := loadProfileConfig(profilesJSON, `{"A@Example.com":["dev"]}`, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := cfg.UserProfiles["a@example.com"]; !ok {
			t.Fatalf("expected normalized lowercase key, got: %+v", cfg.UserProfiles)
		}
	})

	t.Run("sub: プレフィックスキー", func(t *testing.T) {
		cfg, err := loadProfileConfig(profilesJSON, `{"sub:1234567890":["prod"]}`, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := cfg.UserProfiles["sub:1234567890"]; !ok {
			t.Fatalf("expected sub key preserved, got: %+v", cfg.UserProfiles)
		}
	})

	t.Run("* 既定", func(t *testing.T) {
		cfg, err := loadProfileConfig(profilesJSON, `{"*":["dev"]}`, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := cfg.UserProfiles["*"]; !ok {
			t.Fatalf("expected * key preserved, got: %+v", cfg.UserProfiles)
		}
	})

	t.Run("未定義 profile 名を参照する mapping は起動エラー", func(t *testing.T) {
		_, err := loadProfileConfig(profilesJSON, `{"a@example.com":["nonexistent"]}`, "")
		if err == nil {
			t.Fatal("expected error for unknown profile reference")
		}
	})
}

// TestLoadProfileConfig_Tools: カンマ区切りパース / 未設定は全 tool 対象
func TestLoadProfileConfig_Tools(t *testing.T) {
	profilesJSON := `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"111111111111"}}`

	t.Run("カンマ区切りパース", func(t *testing.T) {
		cfg, err := loadProfileConfig(profilesJSON, "", "call_aws, get_regional_availability")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ToolAllowlist == nil {
			t.Fatal("expected non-nil ToolAllowlist")
		}
		if !cfg.ToolAllowlist["call_aws"] || !cfg.ToolAllowlist["get_regional_availability"] {
			t.Fatalf("unexpected allowlist: %+v", cfg.ToolAllowlist)
		}
	})

	t.Run("未設定は全 tool 対象", func(t *testing.T) {
		cfg, err := loadProfileConfig(profilesJSON, "", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ToolAllowlist != nil {
			t.Fatalf("expected nil ToolAllowlist (all tools), got: %+v", cfg.ToolAllowlist)
		}
	})
}

func mustProfileConfig(t *testing.T, profilesJSON, usersJSON, toolsCSV string) profileConfig {
	t.Helper()
	cfg, err := loadProfileConfig(profilesJSON, usersJSON, toolsCSV)
	if err != nil {
		t.Fatalf("loadProfileConfig failed: %v", err)
	}
	return cfg
}

// TestAllowedProfilesForUser: sub キーが email より優先 / email は case-insensitive / "*" フォールバック /
// マッチなしは空 / 個別指定があるユーザーに "*" をマージしない
func TestAllowedProfilesForUser(t *testing.T) {
	profilesJSON := `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"111111111111"},"prod":{"role_arn":"arn:aws:iam::222222222222:role/McpProd","account_id":"222222222222"},"sandbox":{"role_arn":"arn:aws:iam::333333333333:role/McpSandbox","account_id":"333333333333"}}`
	usersJSON := `{"sub:1234567890":["prod"],"a@heptagon.co.jp":["dev"],"*":["sandbox"]}`
	cfg := mustProfileConfig(t, profilesJSON, usersJSON, "")

	cases := []struct {
		name  string
		sub   string
		email string
		want  []string
	}{
		{"sub キーが email より優先", "1234567890", "a@heptagon.co.jp", []string{"prod"}},
		{"email は case-insensitive マッチ", "", "A@Heptagon.co.jp", []string{"dev"}},
		{"* フォールバック", "unknown-sub", "unknown@example.com", []string{"sandbox"}},
		{"マッチなしは空（* もなければ）", "unknown-sub", "unknown@example.com", []string{"sandbox"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := allowedProfilesForUser(cfg, tc.sub, tc.email)
			if !equalStringSlices(got, tc.want) {
				t.Errorf("allowedProfilesForUser(%q, %q) = %v, want %v", tc.sub, tc.email, got, tc.want)
			}
		})
	}

	t.Run("個別指定があるユーザーに * をマージしない", func(t *testing.T) {
		got := allowedProfilesForUser(cfg, "1234567890", "a@heptagon.co.jp")
		if !equalStringSlices(got, []string{"prod"}) {
			t.Errorf("expected only individually-assigned profiles, got %v", got)
		}
	})

	t.Run("マッチなし・* 未定義は空（deny by default）", func(t *testing.T) {
		noWildcardCfg := mustProfileConfig(t, profilesJSON, `{"a@heptagon.co.jp":["dev"]}`, "")
		got := allowedProfilesForUser(noWildcardCfg, "other-sub", "other@example.com")
		if len(got) != 0 {
			t.Errorf("expected empty, got %v", got)
		}
	})
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestAuthorizeProfile: 許可 → profileDef 返却 / 不明 profile と権限なしは判別可能な sentinel error
func TestAuthorizeProfile(t *testing.T) {
	profilesJSON := `{"dev":{"role_arn":"arn:aws:iam::111111111111:role/McpDev","account_id":"111111111111"}}`
	usersJSON := `{"a@heptagon.co.jp":["dev"]}`
	cfg := mustProfileConfig(t, profilesJSON, usersJSON, "")

	t.Run("許可 → profileDef 返却", func(t *testing.T) {
		def, err := authorizeProfile(cfg, "", "a@heptagon.co.jp", "dev")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if def.AccountID != "111111111111" {
			t.Fatalf("unexpected profileDef: %+v", def)
		}
	})

	t.Run("不明 profile → errUnknownProfile", func(t *testing.T) {
		_, err := authorizeProfile(cfg, "", "a@heptagon.co.jp", "nonexistent")
		if !errors.Is(err, errUnknownProfile) {
			t.Fatalf("expected errUnknownProfile, got %v", err)
		}
	})

	t.Run("権限なし → errProfileForbidden", func(t *testing.T) {
		_, err := authorizeProfile(cfg, "", "other@example.com", "dev")
		if !errors.Is(err, errProfileForbidden) {
			t.Fatalf("expected errProfileForbidden, got %v", err)
		}
	})
}

// TestParseMCPRequest: method 判定、tool 名と params.arguments.aws_profile の抽出
func TestParseMCPRequest(t *testing.T) {
	cases := []struct {
		name           string
		body           string
		wantVerdict    mcpVerdict
		wantTool       string
		wantProfile    string
		wantHasProfile bool
	}{
		{
			name:        "tools/list",
			body:        `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			wantVerdict: verdictToolsList,
		},
		{
			name:           "tools/call with aws_profile",
			body:           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws","arguments":{"aws_profile":"dev","other":"x"}}}`,
			wantVerdict:    verdictToolsCall,
			wantTool:       "call_aws",
			wantProfile:    "dev",
			wantHasProfile: true,
		},
		{
			name:           "tools/call without aws_profile",
			body:           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws","arguments":{}}}`,
			wantVerdict:    verdictToolsCall,
			wantTool:       "call_aws",
			wantHasProfile: false,
		},
		{
			name:        "tasks/get",
			body:        `{"jsonrpc":"2.0","id":1,"method":"tasks/get"}`,
			wantVerdict: verdictReject,
		},
		{
			name:        "initialize は passthrough",
			body:        `{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
			wantVerdict: verdictPassthrough,
		},
		{
			name:        "notifications は passthrough",
			body:        `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantVerdict: verdictPassthrough,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseMCPRequest([]byte(tc.body), true)
			if got.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %v, want %v", got.Verdict, tc.wantVerdict)
			}
			if got.Tool != tc.wantTool {
				t.Errorf("Tool = %q, want %q", got.Tool, tc.wantTool)
			}
			if got.Profile != tc.wantProfile {
				t.Errorf("Profile = %q, want %q", got.Profile, tc.wantProfile)
			}
			if got.HasProfile != tc.wantHasProfile {
				t.Errorf("HasProfile = %v, want %v", got.HasProfile, tc.wantHasProfile)
			}
		})
	}
}

// TestParseMCPRequest_FailClosed: profiles 有効時の fail-closed 判定 / method 対象外は passthrough
func TestParseMCPRequest_FailClosed(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantVerdict mcpVerdict
	}{
		{"JSON parse 不能", `not a json`, verdictReject},
		{"jsonrpc フィールド欠落", `{"id":1,"method":"tools/call"}`, verdictReject},
		{"arguments が非 object", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":"not-an-object"}}`, verdictReject},
		{"aws_profile が非 string", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"aws_profile":123}}}`, verdictReject},
		{"tools/call・tools/list・tasks/* 以外は passthrough", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, verdictPassthrough},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseMCPRequest([]byte(tc.body), true)
			if got.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %v, want %v (reason=%q)", got.Verdict, tc.wantVerdict, got.Reason)
			}
			if tc.wantVerdict == verdictReject && got.Reason == "" {
				t.Errorf("expected non-empty Reason for reject verdict")
			}
		})
	}

	t.Run("profiles 無効時は常に passthrough（不正 JSON でも）", func(t *testing.T) {
		got := parseMCPRequest([]byte(`not a json`), false)
		if got.Verdict != verdictPassthrough {
			t.Errorf("Verdict = %v, want verdictPassthrough", got.Verdict)
		}
	})
}

// TestStripAWSProfile: arguments から aws_profile キーのみ削除し他キー・_meta を保持 /
// arguments 不在は未指定扱い
func TestStripAWSProfile(t *testing.T) {
	t.Run("aws_profile のみ削除し他キーを保持", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws","arguments":{"aws_profile":"dev","cli_command":"s3 ls"},"_meta":{"AWS_REGION":"us-east-1"}}}`
		got, err := stripAWSProfile([]byte(body))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("result is not valid JSON: %v", err)
		}
		params := parsed["params"].(map[string]any)
		args := params["arguments"].(map[string]any)
		if _, exists := args["aws_profile"]; exists {
			t.Error("aws_profile should have been removed")
		}
		if args["cli_command"] != "s3 ls" {
			t.Errorf("expected cli_command preserved, got %v", args["cli_command"])
		}
		meta := params["_meta"].(map[string]any)
		if meta["AWS_REGION"] != "us-east-1" {
			t.Errorf("expected _meta preserved, got %v", meta)
		}
	})

	t.Run("arguments 不在は未指定扱い（原文返却）", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws"}}`
		got, err := stripAWSProfile([]byte(body))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != body {
			t.Errorf("expected unchanged body, got %s", got)
		}
	})

	t.Run("aws_profile キーが存在しない場合も原文相当", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws","arguments":{"cli_command":"s3 ls"}}}`
		got, err := stripAWSProfile([]byte(body))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("result is not valid JSON: %v", err)
		}
	})
}

// TestInjectMetaAWSRegion 互換: 既存注入と順に適用しても body が壊れないこと
func TestStripAWSProfile_CompatWithMetaInjection(t *testing.T) {
	// stripAWSProfile 後のボディが injectMetaAWSRegion の想定する JSON-RPC 形状を維持することを確認。
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws","arguments":{"aws_profile":"dev","cli_command":"s3 ls"}}}`
	stripped, err := stripAWSProfile([]byte(body))
	if err != nil {
		t.Fatalf("stripAWSProfile failed: %v", err)
	}
	var rpc map[string]json.RawMessage
	if err := json.Unmarshal(stripped, &rpc); err != nil {
		t.Fatalf("stripped body is not valid JSON-RPC: %v", err)
	}
	if _, ok := rpc["params"]; !ok {
		t.Fatal("expected params to survive stripAWSProfile")
	}
}

// TestInjectAWSProfileSchema: aws_profile enum 注入 / allowlist 外 tool は非加工 /
// properties・required 不在でも壊れず追加 / 既存 required 重複防止
func TestInjectAWSProfileSchema(t *testing.T) {
	t.Run("enum 注入と required 追記", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"call_aws","inputSchema":{"type":"object","properties":{"cli_command":{"type":"string"}},"required":["cli_command"]}}]}}`
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev", "prod"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		var parsed map[string]any
		if err := json.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("result is not valid JSON: %v", err)
		}
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		awsProfile := props["aws_profile"].(map[string]any)
		enum := awsProfile["enum"].([]any)
		if len(enum) != 2 || enum[0] != "dev" || enum[1] != "prod" {
			t.Errorf("unexpected enum: %v", enum)
		}
		required := schema["required"].([]any)
		found := false
		for _, r := range required {
			if r == "aws_profile" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected aws_profile in required: %v", required)
		}
		if props["cli_command"] == nil {
			t.Error("expected cli_command property preserved")
		}
	})

	t.Run("allowlist 外 tool は非加工", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"other_tool","inputSchema":{"type":"object"}}]}}`
		toolAllowlist := map[string]bool{"call_aws": true}
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, toolAllowlist)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		var parsed map[string]any
		json.Unmarshal(got, &parsed)
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		if _, ok := schema["properties"]; ok {
			t.Errorf("expected no properties added to non-allowlisted tool")
		}
	})

	t.Run("properties・required 不在でも壊れず追加", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"call_aws","inputSchema":{"type":"object"}}]}}`
		got, _, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("result is not valid JSON: %v", err)
		}
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		if props["aws_profile"] == nil {
			t.Error("expected aws_profile property added")
		}
	})

	t.Run("既存 required 重複防止", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"call_aws","inputSchema":{"type":"object","properties":{},"required":["aws_profile"]}}]}}`
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// aws_profile が properties に無いのでこれは conflict ではない（新規追加パス）。
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		var parsed map[string]any
		json.Unmarshal(got, &parsed)
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		required := schema["required"].([]any)
		count := 0
		for _, r := range required {
			if r == "aws_profile" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("expected aws_profile exactly once in required, got %d: %v", count, required)
		}
	})
}

// TestInjectAWSProfileSchema_Conflict: 既に aws_profile property を持つ tool は注入せず conflict 報告
func TestInjectAWSProfileSchema_Conflict(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"call_aws","inputSchema":{"type":"object","properties":{"aws_profile":{"type":"string","description":"upstream defined"}}}}]}}`
	got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(conflicts) != 1 || conflicts[0] != "call_aws" {
		t.Fatalf("expected conflicts=[call_aws], got %v", conflicts)
	}
	var parsed map[string]any
	json.Unmarshal(got, &parsed)
	result := parsed["result"].(map[string]any)
	tools := result["tools"].([]any)
	tool := tools[0].(map[string]any)
	schema := tool["inputSchema"].(map[string]any)
	props := schema["properties"].(map[string]any)
	awsProfile := props["aws_profile"].(map[string]any)
	if awsProfile["description"] != "upstream defined" {
		t.Errorf("expected upstream schema preserved unmodified, got %v", awsProfile)
	}
}

// TestInjectAWSProfileSchema_EdgeCases: tools が空 / result が error 応答 / 非 tools/list 形状 →
// 原文のまま / allowed_profiles が空 → enum 空で注入
func TestInjectAWSProfileSchema_EdgeCases(t *testing.T) {
	t.Run("tools が空", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		var parsed map[string]any
		json.Unmarshal(got, &parsed)
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		if len(tools) != 0 {
			t.Errorf("expected empty tools preserved, got %v", tools)
		}
	})

	t.Run("result が error 応答 → 原文のまま", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}`
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		if string(got) != body {
			t.Errorf("expected unchanged body, got %s", got)
		}
	})

	t.Run("非 tools/list 形状（result に tools なし） → 原文のまま", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
		got, conflicts, err := injectAWSProfileSchema([]byte(body), []string{"dev"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %v", conflicts)
		}
		if string(got) != body {
			t.Errorf("expected unchanged body, got %s", got)
		}
	})

	t.Run("allowed_profiles が空 → enum 空で注入", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"call_aws","inputSchema":{"type":"object"}}]}}`
		got, _, err := injectAWSProfileSchema([]byte(body), []string{}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed map[string]any
		json.Unmarshal(got, &parsed)
		result := parsed["result"].(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		awsProfile := props["aws_profile"].(map[string]any)
		enum := awsProfile["enum"].([]any)
		if len(enum) != 0 {
			t.Errorf("expected empty enum, got %v", enum)
		}
	})
}

// TestParseS3URI: s3://<bucket>/<key>[?versionId=...] の受理・拒否を検証する。
func TestParseS3URI(t *testing.T) {
	cases := []struct {
		name          string
		uri           string
		wantBucket    string
		wantKey       string
		wantVersionID string
		wantErr       bool
	}{
		{name: "最小形", uri: "s3://bkt/k", wantBucket: "bkt", wantKey: "k"},
		{
			name:          "ネストした key と versionId",
			uri:           "s3://bkt/dir/k.json?versionId=abc",
			wantBucket:    "bkt",
			wantKey:       "dir/k.json",
			wantVersionID: "abc",
		},
		{name: "versionId 空値は拒否", uri: "s3://bkt/k?versionId=", wantErr: true},
		{name: "未知クエリパラメータは拒否", uri: "s3://bkt/k?foo=bar", wantErr: true},
		{name: "他スキームは拒否", uri: "https://example.com/k", wantErr: true},
		{name: "key 不在は拒否", uri: "s3://bkt", wantErr: true},
		{name: "key 空は拒否", uri: "s3://bkt/", wantErr: true},
		{name: "bucket 名不正は拒否", uri: "s3://B_ad/k", wantErr: true},
		{name: "key の .. セグメントは拒否", uri: "s3://bkt/a/../c", wantErr: true},
		{name: "fragment付きは拒否", uri: "s3://bkt/k#foo", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bucket, key, versionID, err := parseS3URI(tc.uri)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (bucket=%q key=%q versionId=%q)", bucket, key, versionID)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if bucket != tc.wantBucket || key != tc.wantKey || versionID != tc.wantVersionID {
				t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)",
					bucket, key, versionID, tc.wantBucket, tc.wantKey, tc.wantVersionID)
			}
		})
	}
}

// TestLoadProfileConfigFromDocument: 統合 JSON ドキュメントのパース・検証・委譲を検証する。
func TestLoadProfileConfigFromDocument(t *testing.T) {
	t.Run("正常（profiles+users+tools）", func(t *testing.T) {
		doc := []byte(`{
			"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}},
			"users": {"a@example.com": ["dev"]},
			"tools": ["call_aws"]
		}`)
		cfg, err := loadProfileConfigFromDocument(doc)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.Enabled {
			t.Fatal("expected Enabled=true")
		}
		if _, ok := cfg.UserProfiles["a@example.com"]; !ok {
			t.Fatalf("expected user mapping, got: %+v", cfg.UserProfiles)
		}
		if cfg.ToolAllowlist == nil || !cfg.ToolAllowlist["call_aws"] {
			t.Fatalf("expected ToolAllowlist with call_aws, got: %+v", cfg.ToolAllowlist)
		}
	})

	t.Run("users・tools キーなしは空/全 tool", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}}`)
		cfg, err := loadProfileConfigFromDocument(doc)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.UserProfiles) != 0 {
			t.Fatalf("expected empty UserProfiles, got: %+v", cfg.UserProfiles)
		}
		if cfg.ToolAllowlist != nil {
			t.Fatalf("expected nil ToolAllowlist (all tools), got: %+v", cfg.ToolAllowlist)
		}
	})

	t.Run("tools 空配列は拒否（文言一致）", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}, "tools": []}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
		want := `profile config document: "tools" must be omitted (= all tools) or non-empty`
		if err.Error() != want {
			t.Fatalf("error message mismatch:\n got: %q\nwant: %q", err.Error(), want)
		}
	})

	t.Run("tools 空文字列要素は拒否", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}, "tools": [""]}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error for empty tools entry (must not silently become all-tools)")
		}
	})

	t.Run("tools 空白のみ要素は拒否", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}, "tools": ["  "]}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error for whitespace-only tools entry")
		}
	})

	t.Run("tools 要素にカンマを含む場合は拒否", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}, "tools": ["a,b"]}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error for comma-containing tools entry (must not silently split into two tools)")
		}
	})

	t.Run("profiles 空オブジェクトは拒否（文言一致）", func(t *testing.T) {
		doc := []byte(`{"profiles": {}}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
		want := `profile config document: "profiles" is required and must be non-empty`
		if err.Error() != want {
			t.Fatalf("error message mismatch:\n got: %q\nwant: %q", err.Error(), want)
		}
	})

	t.Run("profiles キーなしは拒否", func(t *testing.T) {
		doc := []byte(`{"users": {"a@example.com": ["dev"]}}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("不正 JSON は拒否", func(t *testing.T) {
		_, err := loadProfileConfigFromDocument([]byte(`not a json`))
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("role_arn 不正は新文言で伝播", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:user/McpDev", "account_id": "111111111111"}}}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), `profiles["dev"]`) {
			t.Fatalf("expected env-independent wording, got: %v", err)
		}
	})

	t.Run("account 不一致は新文言で伝播", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "222222222222"}}}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), `profiles["dev"]`) {
			t.Fatalf("expected env-independent wording, got: %v", err)
		}
	})

	t.Run("未知 profile 参照は新文言で伝播", func(t *testing.T) {
		doc := []byte(`{"profiles": {"dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"}}, "users": {"a@example.com": ["nope"]}}`)
		_, err := loadProfileConfigFromDocument(doc)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), `users["a@example.com"]`) {
			t.Fatalf("expected env-independent wording, got: %v", err)
		}
	})
}

// TestParseRoleARN_Wildcard: role path にワイルドカードを含む ARN を拒否する。
func TestParseRoleARN_Wildcard(t *testing.T) {
	t.Run("role/* は拒否", func(t *testing.T) {
		_, err := parseRoleARN("arn:aws:iam::123456789012:role/*")
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "must not contain wildcards") {
			t.Fatalf("expected wildcard error, got: %v", err)
		}
	})

	t.Run("path 中の * は拒否", func(t *testing.T) {
		_, err := parseRoleARN("arn:aws:iam::123456789012:role/path/*name")
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "must not contain wildcards") {
			t.Fatalf("expected wildcard error, got: %v", err)
		}
	})

	t.Run("正常な role path は回帰しない", func(t *testing.T) {
		account, err := parseRoleARN("arn:aws:iam::123456789012:role/path/Name")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if account != "123456789012" {
			t.Fatalf("unexpected account: %q", account)
		}
	})
}
