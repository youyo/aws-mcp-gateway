# aws_profile UX 機能仕様書

## 1. 背景・目的

### 現状の課題

既存のマルチアカウント切替手段は `/mcp/assumerole/accounts/{account_id}/rolename/{role_name}` によるパスベース AssumeRole ルーティングのみであり、以下の制約がある。

- アカウント/ロールの選択は接続（URL）単位に固定され、同一 MCP クライアント接続内で tool call ごとに異なるアカウントへ切り替えられない。
- ユーザー単位の認可（どのユーザーがどのアカウントを使えるか）はゲートウェイの責務外で、`ASSUMEROLE_ALLOWED_ACCOUNTS` / `ASSUMEROLE_ALLOWED_ROLE_NAMES` によるアカウント/ロール名の allowlist のみ（ユーザー識別と紐付いた認可ではない）。

### 目的

- tool call 単位で AWS アカウント/ロールを切り替えられる `aws_profile` 引数方式を追加する。
- profile の実体（role_arn 等）はゲートウェイ設定にのみ存在させ、クライアントには profile 名のみを渡させることで、クライアント側からの ARN 指定を排除する。
- ユーザー（email/sub）単位で使用可能な profile を制御する（deny by default）。
- 既存のパスベース AssumeRole ルーティング・federated/shared モードは無変更のまま維持する。

## 2. 要件

### 2.1 機能要件

- `AWS_PROFILE_CONFIG_S3` が指す S3 上の単一 JSON 設定ドキュメントで、`profiles`（profile 名 → `{role_arn, account_id, external_id?, description?}`）・`users`（どのユーザーがどの profile を使えるか）・`tools`（機能対象の tool。省略時は全 tool 対象）を定義する。
- `tools/list` 応答の対象 tool `inputSchema` に `aws_profile` enum property を注入する（UX 補助）。
- `tools/call` で `arguments.aws_profile` を認可 → AssumeRole → strip → 転送する。
- `AWS_PROFILE_CONFIG_S3` 未設定時は本機能に関する挙動変更が一切発生しない（完全な後方互換）。

### 2.2 非機能要件

- fail-closed: 有効時、リクエスト解釈に失敗した場合は既定 transport へ絶対に流さない。
- 認可失敗時、profile の存在情報をクライアントに漏らさない（不明 profile と権限なしで同一文言）。
- profile 専用の credential キャッシュは既存の assumerole/federated キャッシュと独立させ、挙動を混在させない。
- 監査ログで「認可・AssumeRole を経て転送したこと」と「転送しなかったこと」の両方を追跡できる。

## 3. 既存機能との関係

| 項目 | パスベース AssumeRole ルーティング | aws_profile 方式 |
|---|---|---|
| 切替単位 | 接続（URL パス） | tool call（リクエスト単位） |
| ロール指定 | URL パスの account_id/role_name | サーバー設定の profile 名（クライアントは profile 名のみ指定） |
| ユーザー単位認可 | なし（account/role の allowlist のみ） | あり（設定ドキュメントの `users`） |
| 有効化 | `ASSUMEROLE_ALLOWED_ACCOUNTS` 等の設定 | `AWS_PROFILE_CONFIG_S3` 設定（opt-in） |
| 併存 | 両方式は独立して併存可能。同一デプロイで両方を有効化してよい（対象 tool・パスが異なるため衝突しない）。 | |

`IAM_MODE`（shared/federated）や既存の `ASSUME_ROLE_ARN` とも独立しており、aws_profile の AssumeRole は常にゲートウェイのランタイム credential から実行される（後述の信頼モデル参照）。

## 4. 設定スキーマ

### 4.1 環境変数

| 変数 | 型 | 必須 | 説明 |
|---|---|---|---|
| `AWS_PROFILE_CONFIG_S3` | string | 任意（設定すると機能有効化） | `s3://<bucket>/<key>[?versionId=<id>]` 形式。本機能の唯一の設定入口。未設定時は Enabled=false で完全に無変更（オプトイン）。URI パース失敗・オブジェクト取得失敗・ドキュメント不正はいずれも起動失敗（fail-closed）。 |
| `AWS_PROFILE_CONFIG_S3_REGION` | string | 任意 | S3 取得に使うリージョン。解決順位: このenv → `AWS_REGION`（Lambda 実行リージョン）→ `AWS_MCP_REGION`。 |
| `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` | string | 任意 | 12 桁の AWS アカウント ID。指定時、S3 `GetObject` の `ExpectedBucketOwner` に渡され、誤バケット指定やバケット takeover を防ぐ。12 桁数字でない値は起動失敗。 |

> **履歴注記（v2.0.0 で削除）**: 以前は `AWS_PROFILES` / `AWS_PROFILE_USERS` / `AWS_PROFILE_TOOLS` の 3 環境変数で profiles/users/tools を個別指定していたが、100+ profile 対応と Lambda 環境変数 4KB 制限回避のため v2.0.0 で完全に削除した。設定されていても新バージョンでは黙って無視される（エラーにはならない）。

### 4.2 S3 設定ファイル方式

`AWS_PROFILE_CONFIG_S3` が指す S3 オブジェクトは、`profiles` / `users` / `tools` を1つに統合した JSON ドキュメントである。

| フィールド | 必須 | 説明 |
|---|---|---|
| `profiles` | **必須・非空** | profile 名 → `{"role_arn": string, "account_id": string, "external_id"?: string, "description"?: string}`。`role_arn` は `arn:(aws\|aws-cn\|aws-us-gov):iam::<12桁>:role/<path>` の厳密形式のみ許容（role path 可、非 IAM role ARN は拒否、ワイルドカード `*` を含む場合は拒否）。ARN 内 account と `account_id` は一致必須。欠落または空オブジェクト `{}` は起動失敗。 |
| `users` | 任意（省略時は deny-by-default） | キー → 許可 profile 名リスト。キーは `"sub:<subject>"` / 平文 email（小文字正規化して比較）/ `"*"`。`sub:` キーが email キーより優先。個別指定（sub または email）があるユーザーには `"*"` をマージしない。参照する profile 名は `profiles` に存在必須（存在しない場合は起動失敗）。省略時、またはマッチしないユーザーは許可 profile ゼロ。 |
| `tools` | 任意（省略時は全 tool 対象） | 対象 tool 名の配列。省略時は全 tool が対象。明示的な空配列 `[]` は意図の取り違え防止のため起動失敗として拒否される。 |

取得動作:

- S3 `GetObject` はタイムアウト 10 秒、AWS SDK 標準のリトライ（最大 3 回）に従う。
- オブジェクトサイズ上限は 1 MiB。超過はエラー。
- `AWS_PROFILE_CONFIG_S3` の URI に `?versionId=<id>` を付けることで S3 バージョニングによる pin が可能。
- `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` を指定すると `ExpectedBucketOwner` として渡され、バケット誤指定・バケット takeover を防止する。
- 反映はコールドスタート時（Lambda 実行環境の再作成時）のみ。実行中のコンテナには反映されない。
- 上記のいずれかの検証・取得に失敗した場合、ゲートウェイは起動失敗する（fail-closed）。

### 4.3 設定例

```json
{
  "profiles": {
    "dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"},
    "prod": {"role_arn": "arn:aws:iam::222222222222:role/McpProd", "account_id": "222222222222", "external_id": "shared-secret"}
  },
  "users": {
    "sub:1234567890": ["prod"],
    "alice@example.com": ["dev"],
    "*": []
  },
  "tools": ["call_aws"]
}
```

## 5. 信頼モデル（trust_model）

- profile の AssumeRole は `IAM_MODE`（shared/federated）に関わらず、常にゲートウェイのランタイム credential（Lambda 実行ロール等）から実行する。既存のパスベース AssumeRole ルーティングと同一のモデルであり、クライアントの federated identity から連鎖的に AssumeRole することはしない（federated 連鎖は非対応）。
- Role ARN・external_id は設定ドキュメント（`AWS_PROFILE_CONFIG_S3` が指す S3 JSON の `profiles`）からのみ解決し、クライアント入力（`arguments`）から受け取らない。クライアントが渡せるのは profile 名のみである。
- `tools/list` に注入する `aws_profile` の enum は UX 補助に過ぎず、認可境界ではない。実際の認可は `tools/call` 側で設定ドキュメントの `users` を必ず照合して行う（enum を信用しない）。

## 6. fail-closed 仕様

aws_profile 機能が有効な場合（`AWS_PROFILE_CONFIG_S3` 設定時）、`tools/call` の横取り（`handleProfileRequest`）はリクエストボディを読み取り、以下の順で判定する。

1. POST ボディが JSON-RPC として parse 不能、または `jsonrpc` フィールド欠落 → 既定 transport へ流さない。id が取得できない場合は HTTP 400、id が取得できる場合は JSON-RPC error を返す。
2. method が `tasks/` prefix → 明示的に拒否（後述「非対応事項」参照）。
3. method が `tools/call` で `arguments` が JSON object でない、または `aws_profile` が string でない → 拒否。
4. method が `tools/call`・`tools/list` 以外（`initialize` や notifications 等）→ 従来どおり透過。

aws_profile 機能が無効な場合（`AWS_PROFILE_CONFIG_S3` 未設定時）、`parseMCPRequest` は常に `passthrough` を返し、本機能による挙動変更は一切発生しない。

## 7. tools/call フロー

1. `isProfileTargetTool`: allowlist 外の tool、または `tools/list` 応答加工時に schema conflict と判定された tool（後述）は対象外とし、従来経路（strip も AssumeRole もしない）へ渡す。
2. `aws_profile` が未指定・空文字 → JSON-RPC error `-32602`（呼び出し可能な profile 一覧をメッセージに含める。利用可能 profile の提示は UX のためであり認可情報の漏洩ではない — そのユーザー自身が使える profile のみを提示する）。
3. `authorizeProfile`: profile が存在しない、またはユーザーに許可されていない → 同一文言の JSON-RPC error `-32602`（存在情報を漏らさない）。
4. `getProfileCredentials`: profile 専用 credential キャッシュ（キー = `sub + role_arn + external_id`）をチェックし、なければ STS `AssumeRole` を実行。失敗時は JSON-RPC error `-32000`。
5. `stripAWSProfile`: `arguments.aws_profile` のみを削除し、他の `arguments` キー・`_meta` は保持したまま上流へ転送する。
6. 転送前に `profile_call_accepted` を記録し、上流応答受信後に `profile_call_upstream_status` を記録する（監査ログ、後述）。

## 8. tools/list 応答加工

- 対象 tool の `inputSchema.properties` に `aws_profile: {type: string, enum: [...allowed_profiles], description: ...}` を注入し、`required` に `aws_profile` を追記する。
- 上流 schema が既に `aws_profile` property を持つ tool は conflict として検出し、注入をスキップして warn ログを出す。conflict と判定された tool は以後 `tools/call` 側でも profile 対象外（従来経路）として扱う。
- 上流が `text/event-stream` で `tools/list` を返した場合は無加工パススルー + warn ログとする（schema 注入は UX 補助であり、認可は `tools/call` 側で担保されるため、SSE 応答を無理にバッファ・書き換えしない）。

## 9. 監査ログ

`slog` 属性ベースで以下のイベントを記録する。

| event | タイミング | 主な属性 |
|---|---|---|
| `profile_call_accepted` | 認可・AssumeRole・strip を経て上流へ転送した時点 | `user_email`, `user_sub`, `aws_profile`, `account_id`, `role_arn`, `tool_name`, `jsonrpc_id`, `mcp_session_id`, `role_session_name` |
| `profile_call_denied` | `aws_profile` 未指定 / 不明 profile / 権限なし | `reason`, `tool_name`, `user_sub`, `user_email` |
| `profile_assume_role_failed` | AssumeRole 失敗 | `reason`, `tool_name`, `account_id`, `role_arn`, `user_sub`, `user_email` |
| `profile_call_upstream_status` | 上流応答受信後 | 転送時に確定した属性 + `upstream_status` |

`profile_call_accepted` は「tool 実行に成功した」ことを意味しない。認可・AssumeRole・strip を経て上流へ転送したことのみを表し、実行結果（成功/失敗）は `profile_call_upstream_status` として別途記録する。既存のリクエストログ（認証・ルーティング等）は本機能により変更しない。

## 10. 非対応事項・将来拡張

- **`tasks/*` メソッド非対応**: profile credential と非同期タスク（MCP tasks）の binding は未定義のため、aws_profile 機能が有効な場合は `tasks/*` を明示的に拒否する。将来 tasks 対応が必要になった場合は、tasks の生成時点で profile を紐付ける仕組みを別途設計する。
- **GET SSE ストリームは profile credential を持たない**: `aws_profile` が意味を持つのは POST の `tools/call` リクエスト単位のみであり、Streamable HTTP の GET SSE ストリームは既定経路のまま扱われる（profile 適用対象外）。SSE 経由で AssumeRole 済み credential を使った処理を行いたい場合は本仕様の対象外であり、別途検討が必要。
- **`Mcp-Session-Id` への profile binding は将来拡張**: 現在は profile の適用が POST リクエスト単位で完結し、セッション全体に固定する概念を持たない。同一セッション内で毎回 `aws_profile` を送る運用になる。セッション単位で profile を固定して以後省略可能にする拡張は、将来 `Mcp-Session-Id` をキーにした profile binding として検討し得るが、本バージョンでは実装しない。
- **federated 連鎖は非対応**: クライアントの federated identity から AssumeRole を連鎖させることはせず、常にゲートウェイのランタイム credential から実行する（信頼モデル参照）。

## 11. 認可の前提

- 設定ドキュメントの `users` における email 比較は、ゲートウェイ手前の認証層（IdP/OIDC）が発行・検証済みの email クレームを前提とする。ゲートウェイ自身が email の真正性を再検証するわけではないため、IdP 側で email の検証（verified email）が保証されていることが必須の前提となる。
- 可能な限り `email` キーではなく `sub:<subject>` キーを推奨する。`sub`（subject identifier）は IdP 内で不変かつ一意であるのに対し、email はユーザー側の変更・IdP 間の表記差異・大文字小文字の揺れなどにより不整合が生じやすく、意図しない profile 許可・拒否につながるリスクがあるため。`email` キーは `sub:` を使えない移行期・簡易用途に限定して使うことを推奨する。

## 12. セキュリティ考慮事項

- Role ARN・external_id はゲートウェイ設定（S3 設定ドキュメントの `profiles`）にのみ存在し、クライアントの `arguments` から受け取らない。
- `aws_profile` は上流へ転送する前に必ず `arguments` から削除する（上流 MCP Server に profile 名を渡さない）。
- 不明 profile と権限なしのエラー文言を統一し、profile の存在有無をクライアントに推測させない。
- profile 専用の credential キャッシュ（`profileCredsCache`）は既存の assumerole/federated キャッシュと完全に分離し、キー設計（`sub + role_arn + external_id`）により異なるユーザー・異なる external_id 間で credential が混在しないようにする。

## 13. 後方互換性

- `AWS_PROFILE_CONFIG_S3` を設定しない限り、本機能に関するコード経路は一切実行されず、既存の挙動（パスベース AssumeRole ルーティング・federated/shared モード含む）は完全に維持される。
- `AWS_PROFILE_CONFIG_S3` を設定した場合、設定ドキュメントの `tools`（または省略時は全 tool）の対象 tool は `aws_profile` が必須引数になる。これは管理者による明示的な opt-in であり、既存クライアントが対象 tool を呼ぶ際は事前に `aws_profile` を送るよう更新が必要になる（README に明記）。
- **v2.0.0 Breaking Change**: 旧 3 環境変数方式（`AWS_PROFILES` / `AWS_PROFILE_USERS` / `AWS_PROFILE_TOOLS`）は完全に削除された。設定されていても新バージョンでは黙って無視される（エラーにはならない）。本機能を使うには `AWS_PROFILE_CONFIG_S3` への移行が必要。
