# GitHub Issues 解決計画

## 進捗状態（2026-06-14 更新・再開用）

- ✅ **#21 マージ済み**（PR #32）: ci.yml 追加 + Go 1.26.4 bump で stdlib 脆弱性 12 件解消。main = ci.yml 入り。
- ✅ **#27/#25/#24/#28/#22/#20 実装・push 済み・ローカル全 green**（go vet / go test -race -shuffle / gosec 0 / govulncheck clean）。PR 未作成。
- 🔴 ブロッカー: `gh` の **書き込み（PR作成 POST / マージ PUT）が api.github.com の TLS 傍受で不通**。GET と git push(SSH) は可。ユーザーが api.github.com の sandbox 許可を適用中（確認待ち）。

### push 済みブランチと PR base（スタック）

| ブランチ | issue | PR base | 備考 |
|---|---|---|---|
| `pin-goreleaser-version` | #27 | main | 独立 |
| `transport-explicit-config` | #25 | main | 独立 |
| `content-type-guard` | #24 | main | 独立 |
| `require-env` | #28 | main | main() 編集チェーン先頭 |
| `cache-sweep` | #22 | require-env | #28 を含む。#28 マージで base が main へ自動リターゲット |
| `sse-write-deadline` | #20 | cache-sweep | #28+#22 を含む。先行マージで base 自動リターゲット |

### 再開手順（api.github.com 書き込みが通るようになったら）

1. 6 PR を作成（body は $TMPDIR/pr{27,25,24,28,22,20}.md、上表の base で）。
2. 独立4件（#27/#25/#24/#28）: CI green 後に順次マージ（互いに非競合）。
3. #28 マージ → cache-sweep の base が main へ自動リターゲット → CI green 後 #22 マージ。
4. #22 マージ → sse-write-deadline の base が main へ自動リターゲット → CI green 後 #20 マージ。
5. 各 PR は `Closes #N` で issue 自動クローズ。マージ前に各 PR が最新 main 基準で CI green か確認（再構成テスト）。

## スコープ（ユーザー確認済み 2026-06-14）

- **対応（7件）**: #21, #27, #25, #24, #28, #22, #20
- **保留**: #23, #26（fail-closed への破壊的変更のため今回は対象外）
- **スキップ**: #30（APP_CLIENT_ID secret 登録という管理者操作が必要なため）

## 方式

- **1 issue = 1 PR**、依存順に直列、各 PR を **CI green 確認後に自動マージ**
- **モデル分担**: 設計/方針 = opus（メインスレッド）、実装 = sonnet サブエージェント、要所で opus advisor
- **TDD**: Red → Green → Refactor。各変更にテスト先行
- コミット / PR は日本語、Conventional Commits 形式
- main.go を触る5件（#25/#24/#28/#22/#20）は衝突回避のため直列（各 PR マージ後に最新 main から次を分岐）

## 実行順序と各 issue の設計

### 1. #21 CI パイプライン（高・独立ファイル `.github/workflows/ci.yml` 新規）

- トリガー: `pull_request` + `push`(main)
- ステップ: setup-go(go-version-file: go.mod) → `go vet .` → `go test -race .` → `govulncheck` → `gosec`
- 全 action は **SHA ピン**（pinact 準拠、`.github/workflows/**` PR で pinact が検証）
- govulncheck / gosec は `go install` で導入し action 追加を回避（ピン対象を増やさない）
- パッケージ指定: クリーン CI では `./...` = ルートのみ（examples 配下に Go ファイル無し）。ローカルは node_modules のテンプレートで `go list ./...` が壊れるため検証は `.` を使用
- 検証: ローカルで `go vet`=clean / `gosec`=0 issues 確認済み。govulncheck はサンドボックス TLS 傍受で不可 → CI で実行（red なら当該 PR 内で修正）

### 2. #27 goreleaser version pin（低・独立ファイル `release.yml`）

- goreleaser-action `version: latest` → `version: "~2"`（メジャーピン）

### 3. #25 sigV4HTTPTransport 明示化（中・main.go:139-155）

- `http.DefaultTransport.(*http.Transport).Clone()` → 明示 `&http.Transport{Proxy: http.ProxyFromEnvironment, ...}`
- 既存設定維持: DialContext / MaxIdleConns / IdleConnTimeout / TLSHandshakeTimeout / ResponseHeaderTimeout / ForceAttemptHTTP2=false / TLS NextProtos=http/1.1
- **必須**: `Proxy: http.ProxyFromEnvironment`（元の Clone の目的＝プロキシ env 対応を維持）
- TDD: transport 設定アサーション（Proxy 非 nil / NextProtos / ForceAttemptHTTP2 / 各 timeout）

### 4. #24 injectMetaAWSRegion Content-Type ガード（中・main.go:388）

- 関数先頭に Content-Type が `application/json` 系でなければ early return（`application/json; charset=utf-8` も許容）
- 既存の `ContentLength==0` early return が GET/SSE を既にカバー済み
- TDD: 非 JSON Content-Type は素通り / `application/json; charset=utf-8` は注入される

### 5. #28 mustEnv error 返却化（低・main.go:631）

- `mustEnv` を error を返す形へ。呼び出し元（main() の必須 env 群 + `newStore`:478）を集約ハンドリング
- TDD: error 返却関数の単体テスト（未設定→error / 設定済み→値）

### 6. #22 credentials キャッシュ定期 sweep（高・main.go:160/868）

- `assumeRoleCredsCache`: createdAt 有り → `time.Since(createdAt) > maxTTL` を sweep
- `federatedCredsCache`: createdAt **無し** → エントリを `{creds, createdAt}` 構造体でラップ。`.(*aws.CredentialsCache)` 型アサーション全箇所（:217/:270 等）を修正
- sweep を**純関数**として抽出（ticker/goroutine 無しでテスト可能に）+ main() で `time.Ticker` goroutine 起動
- TDD: sweep 純関数が期限切れエントリのみ削除、新鮮なエントリは保持

### 7. #20 SSE 書き込みタイムアウト（高・main.go:844 + buildProxy）

- server `WriteTimeout` は SSE 切断のため不可。**rolling / idle write deadline** を ResponseWriter ラッパーで実装
- `Write()` ごとに `SetWriteDeadline` をリセット（idle timeout 方式）。ラッパーに **`Unwrap()` 実装**し `http.NewResponseController` が下層 writer に到達（無いと "not supported"）
- buildProxy のレスポンス書き込み経路に適用（idle 期限は env で設定可能、デフォルト妥当値）
- TDD: クライアントがヘッダ受信後に読み取り停止 → idle window 内でハンドラ復帰

## 各 PR のフロー

1. 最新 main から分岐（前 PR マージ後）
2. opus 設計（私）→ sonnet 実装（TDD）→ ローカル検証（`go vet` / `go test -race .` / `gosec`）
3. 複雑な #22 / #20 は実装前後で **advisor** レビュー
4. PR 作成（本文に `Closes #N`）→ CI 監視 → green でマージ → issue 自動クローズ

## リスク・留意

- **govulncheck はローカル検証不可**（サンドボックス TLS）。CI 依存。red なら当該 PR 内で対応
- **gh の TLS が不安定** → MCP github tools（create_pull_request / merge_pull_request / pull_request_read）にフォールバック
- **#20 の SSE テストはタイミング依存** → 短い deadline で決定的にする
- pinact: ci.yml / release.yml 変更時は全 action SHA ピン必須
