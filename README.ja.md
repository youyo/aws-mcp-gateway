[English](README.md) | **日本語**

# aws-mcp-gateway

OIDC 認証付き AWS MCP Server リバースプロキシ。

[idproxy](https://github.com/youyo/idproxy)（OIDC 認証 + OAuth 2.1 AS）と SigV4 署名 `httputil.ReverseProxy` を組み合わせ、AWS MCP Server をセキュアなリモート MCP エンドポイントとして公開します。`mcp-go` やメッセージレベルの解析は不要です。

## アーキテクチャ

```
MCP クライアント（Claude Code、Cursor 等）
    ↓  OAuth 2.1（Bearer Token）
aws-mcp-gateway
  ├── idproxy          — OIDC ブラウザ認証（Entra ID、Google、Cognito 等）
  │                      OAuth 2.1 Authorization Server（Dynamic Client Registration）
  └── ReverseProxy     — SigV4 署名 Streamable HTTP プロキシ
    ↓  HTTPS + SigV4
AWS MCP Server（マネージド、us-east-1 / eu-central-1）
    ↓  call_aws
任意の AWS リソース（任意のリージョン）
```

AWS 認証情報は環境から自動解決されます（Lambda 実行ロール、ECS タスクロール、EC2 インスタンスプロファイル等）。アプリケーションレベルの認証情報設定は不要です。

## 特徴

- **OIDC ブラウザ認証** — Google、Microsoft Entra ID 等の任意の OIDC プロバイダーに対応
- **OAuth 2.1 Authorization Server** — PKCE 必須、Bearer Token 発行、Dynamic Client Registration（RFC 7591）
- **SigV4 署名** — Lambda/ECS/EC2 の IAM ロールから自動解決
- **Streamable HTTP 透過プロキシ** — MCP メッセージをそのまま通過
- **per-user IAM 分離** — OIDC ユーザーごとの一時認証情報（federated モード）
- **マルチアカウント AssumeRole ルーティング** — パスベースルーティング（`/mcp/assumerole/accounts/{account_id}/rolename/{role_name}`）により、ゲートウェイを複数デプロイせずに複数の AWS アカウントへの IAM ロール assume が可能
- **tool call 単位のアカウント切替** — `aws_profile` により、認可されたユーザーが単一の MCP 接続から tool call 単位で AWS プロファイル/アカウントを切替可能（[アカウント切替: `aws_profile`](#アカウント切替-aws_profile推奨) 参照）
- **CloudTrail 監査トレーサビリティ**
- **JSON 構造化ログ** — `log/slog` 経由

## 環境変数

### 必須

| 変数 | 説明 | 例 |
|------|------|------|
| `EXTERNAL_URL` | ゲートウェイの公開 URL | `https://aws-mcp.example.com` |
| `OIDC_ISSUER` | OIDC Issuer URL | `https://login.microsoftonline.com/{tenant-id}/v2.0` |
| `OIDC_CLIENT_ID` | OAuth クライアント ID | `your-client-id` |
| `OIDC_CLIENT_SECRET` | OAuth クライアントシークレット | `your-client-secret` |

### オプション

| 変数 | 説明 | デフォルト |
|------|------|----------|
| `ALLOWED_DOMAINS` | 許可するメールドメイン（カンマ区切り、例: `example.com,corp.example.com`）。未設定の場合は OIDC テナント内の全ユーザーが認証可能 — ログに警告が出るがゲートウェイは起動する。大文字小文字を区別しない。注意: 許可リストはログイン時のみチェックされる。許可リストを変更しても既発行のトークンは有効期限まで有効。 | none |
| `ALLOWED_EMAILS` | 許可するメールアドレス（カンマ区切り）。`ALLOWED_DOMAINS` と OR 条件。大文字小文字を区別しない。 | none |
| `COOKIE_SECRET` | Cookie 暗号化キー（hex エンコード、32 バイト以上） | ランダム生成（再起動でセッション消失） |
| `SIGNING_KEY_HEX` | OAuth 2.1 JWT 署名鍵（PKCS8 DER の hex エンコード）。**Lambda 並行実行・ECS 複数タスクなどのマルチインスタンス環境では必須**。未設定時は ephemeral 鍵を生成し警告を出力。生成: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER -out signing.key && xxd -p -c 0 signing.key` | ランダム生成（インスタンス間でトークン検証が断続的に失敗） |
| `AWS_MCP_ENDPOINT` | AWS MCP Server エンドポイント URL（`AWS_MCP_REGION` より優先） | `AWS_MCP_REGION` から導出 |
| `AWS_MCP_REGION` | AWS MCP Server エンドポイントのリージョン | `us-east-1` |
| `TARGET_AWS_REGION` | AWS API 操作のデフォルトリージョン | `ap-northeast-1` |
| `ASSUME_ROLE_ARN` | MCP リクエスト署名前に assume する IAM ロール ARN。`shared` モードでは全ユーザーがセッション名 `aws-mcp-gateway` を共有。`federated` モードでは `AssumeRoleWithWebIdentity` の後にチェーンされ、セッション名は `gw-<sub>-chain`（per-user CloudTrail 追跡）。ランタイムロール（または federated ロール）に `sts:AssumeRole` 権限とターゲットロールの trust policy が必要。 | none |
| `IAM_MODE` | `shared`（デフォルト）: 全ユーザーがランタイム IAM ロールを共有。`federated`: OIDC 認証ユーザーごとに `AssumeRoleWithWebIdentity` で一時認証情報を取得。`FEDERATED_ROLE_ARN` と OIDC 認証設定（`OIDC_ISSUER`、`OIDC_CLIENT_ID`、`OIDC_CLIENT_SECRET`）が必要。 | `shared` |
| `FEDERATED_ROLE_ARN` | federated モードで `AssumeRoleWithWebIdentity` する IAM ロール ARN。OIDC ID Token が STS に渡される。ターゲットロールの trust policy で OIDC issuer を信頼する必要がある。セッション名はユーザーの OIDC `sub` から `gw-<sub>` 形式で生成（per-user CloudTrail 追跡用）。 | none（`IAM_MODE=federated` 時は必須） |
| `STORE_BACKEND` | セッションストアバックエンド: `memory` または `dynamodb` | `memory` |
| `DYNAMODB_TABLE` | DynamoDB テーブル名（`STORE_BACKEND=dynamodb` 時は必須） | none |
| `DYNAMODB_REGION` | DynamoDB テーブルのリージョン（`STORE_BACKEND=dynamodb` 時は必須） | `ap-northeast-1` |
| `PORT` | Listen ポート | `8080` |
| `ASSUMEROLE_ALLOWED_ACCOUNTS` | AssumeRole を許可する AWS アカウント ID の一覧（カンマ区切り）。未設定の場合、`/mcp/assumerole/` へのすべてのリクエストは 403 を返す。 | none |
| `ASSUMEROLE_ALLOWED_ROLE_NAMES` | AssumeRole を許可する IAM ロール名の一覧（カンマ区切り）。未設定の場合、`/mcp/assumerole/` へのすべてのリクエストは 403 を返す。 | none |
| `ASSUMEROLE_MAX_CACHE_TTL` | AssumeRole クレデンシャルキャッシュの最大 TTL（例: `15m`、`30m`）。デフォルトは `55m`（STS 有効期限 1h - バッファ 5min）。短くするほど IdP revocation への追従が速くなるが STS 呼び出し頻度が増加する。 | `55m` |
| `AWS_PROFILE_CONFIG_S3` | `s3://<bucket>/<key>[?versionId=<id>]`。S3 上の JSON 設定ドキュメントを読み込み、tool call 単位の `aws_profile` アカウント切替を有効化する。[アカウント切替: `aws_profile`](#アカウント切替-aws_profile推奨) 参照。 | none（機能無効） |
| `AWS_PROFILE_CONFIG_S3_REGION` | `AWS_PROFILE_CONFIG_S3` のオブジェクト取得に使うリージョン。[アカウント切替: `aws_profile`](#アカウント切替-aws_profile推奨) 参照。 | `AWS_REGION` → `AWS_MCP_REGION` |
| `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` | S3 取得時に `ExpectedBucketOwner` として渡す 12 桁の AWS アカウント ID（誤バケット指定対策）。[アカウント切替: `aws_profile`](#アカウント切替-aws_profile推奨) 参照。 | none |

> **注:** `AWS_MCP_REGION` は接続する MCP Server エンドポイントのリージョン（`us-east-1` または `eu-central-1`）を制御します。新リージョンが追加されたらこの変数を変更するだけで対応できます。`TARGET_AWS_REGION` は AWS 操作のデフォルトリージョンで、MCP Server のリージョンとは異なっていても構いません。

## プロバイダー設定

| プロバイダー | `OIDC_ISSUER` |
|------------|--------------|
| Microsoft Entra ID | `https://login.microsoftonline.com/{tenant-id}/v2.0` |
| Google | `https://accounts.google.com` |
| Amazon Cognito | `https://cognito-idp.{region}.amazonaws.com/{user-pool-id}` |

ゲートウェイを OIDC クライアントとして登録し、リダイレクト URI を以下に設定してください:

```
{EXTERNAL_URL}/auth/callback
```

Microsoft Entra ID の詳細設定手順は [Lambda デプロイ例](examples/lambda/README.md#microsoft-entra-id-setup) を参照してください。

## IAM パーミッション

ランタイム（Lambda、ECS、EC2）にアタッチされた IAM ロールが、MCP エージェントが実行できる AWS オペレーションを制御します。ユースケースに合ったパターンを選択してください。

### IAM 条件キー

AWS MCP Server はすべてのダウンストリーム AWS API コールに 2 つの条件キーを付与します:

| キー | 説明 | 値の例 |
|------|------|--------|
| `aws:CalledViaAWSMCP` | 呼び出し元の MCP Server サービスプリンシパル | `aws-mcp.amazonaws.com` |
| `aws:ViaAWSMCPService` | マネージド MCP Server 経由リクエストかどうか（Boolean） | `"true"` |

`aws:CalledViaAWSMCP` を使うと特定の MCP Server にのみ権限を限定できます。`aws:ViaAWSMCPService` を使うとすべてのマネージド MCP Server をまとめて許可/拒否できます。

> **参考:** [Understanding IAM for managed AWS MCP servers](https://aws.amazon.com/blogs/security/understanding-iam-for-managed-aws-mcp-servers/)

---

### パターン 1: 読み取り専用

AWS マネージドポリシー `ReadOnlyAccess` をアタッチします。全 AWS サービスをカバーし、新サービス追加時も自動的に更新されます。

> **注意:** AWS マネージドポリシーには IAM 条件を付与できないため、`aws:CalledViaAWSMCP` が適用できません。このロールを持つ任意のプロセスが MCP 経由でなくても直接 AWS リソースを読み取れます。`ReadOnlyAccess` はログ、パラメータ、シークレットメタデータ、IAM 設定等への広範な読み取りアクセスを含みます。環境上許容できるかを評価してください。本番環境で厳格な制御が必要な場合は、代わりに最小権限のカスタムマネージドポリシーを使用してください。

```bash
# ロールの作成（例: ECS タスク用）
aws iam create-role \
  --role-name aws-mcp-gateway-readonly \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "ecs-tasks.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

aws iam attach-role-policy \
  --role-name aws-mcp-gateway-readonly \
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
```

---

### パターン 2: フルアクセス

MCP 経由で全 AWS サービスにフルアクセス。サンドボックスや個人用アカウントでのみ使用してください。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "FullAccessViaMCP",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:CalledViaAWSMCP": "aws-mcp.amazonaws.com"
        }
      }
    }
  ]
}
```

```bash
aws iam create-role \
  --role-name aws-mcp-gateway-full \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "ecs-tasks.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

aws iam put-role-policy \
  --role-name aws-mcp-gateway-full \
  --policy-name mcp-full \
  --policy-document file://policy-full.json
```

---

### パターン 3: 削除禁止

> ⚠️ **重要:** 拒否リストによるアプローチはすべての破壊的な操作を確実には防げません。`iam:PassRole`、`iam:PutRolePolicy`、`lambda:UpdateFunctionCode`、`s3:PutBucketPolicy` 等は明示的な削除権限がなくても重大な影響を引き起こす可能性があります。本番環境で強力な防御が必要な場合は、代わりに AWS Organizations レベルの **SCP（Service Control Policy）** を使用してください。
>
> このパターンは非クリティカルな環境での補完的な制御としてのみ使用してください。

一般的な削除アクションを明示的に拒否した MCP フルアクセスポリシー。Deny には MCP 条件がないため、呼び出し元に関わらず削除をブロックします。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAllViaMCP",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:CalledViaAWSMCP": "aws-mcp.amazonaws.com"
        }
      }
    },
    {
      "Sid": "DenyCommonDeleteActions",
      "Effect": "Deny",
      "Action": [
        "s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjects",
        "ec2:TerminateInstances", "ec2:DeleteVpc", "ec2:DeleteSubnet",
        "ec2:DeleteSecurityGroup", "ec2:DeleteInternetGateway",
        "rds:DeleteDBInstance", "rds:DeleteDBCluster", "rds:DeleteDBSnapshot",
        "dynamodb:DeleteTable",
        "lambda:DeleteFunction",
        "ecs:DeleteCluster", "ecs:DeleteService",
        "eks:DeleteCluster", "eks:DeleteNodegroup",
        "iam:DeleteRole", "iam:DeletePolicy", "iam:DeleteUser",
        "cloudformation:DeleteStack",
        "secretsmanager:DeleteSecret",
        "logs:DeleteLogGroup",
        "ecr:DeleteRepository",
        "sqs:DeleteQueue",
        "sns:DeleteTopic",
        "route53:DeleteHostedZone",
        "events:DeleteRule",
        "elasticloadbalancing:DeleteLoadBalancer",
        "cloudfront:DeleteDistribution"
      ],
      "Resource": "*"
    }
  ]
}
```

```bash
aws iam create-role \
  --role-name aws-mcp-gateway-nodelete \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "ecs-tasks.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

aws iam put-role-policy \
  --role-name aws-mcp-gateway-nodelete \
  --policy-name mcp-nodelete \
  --policy-document file://policy-nodelete.json
```

---

### パターン 4: 運用調査用

`ReadOnlyAccess` にインシデント調査に必要な実行権限を追加したインラインポリシーを組み合わせます。

> ⚠️ **重要: `ReadOnlyAccess` は MCP パスに限定されません。** AWS マネージドポリシーには IAM 条件を付与できないため、`ReadOnlyAccess` の読み取り権限は MCP 経由かどうかに関わらず適用されます。**インラインの実行権限のみ** `aws:CalledViaAWSMCP` でゲートされます。
>
> 実質的にこのロールは: **常時広範な読み取り**（`ReadOnlyAccess` 経由） + **MCP 限定の実行**（インラインポリシー経由）となります。
>
> ⚠️ **インラインポリシーはリモート実行権限を付与します:**
> - `ssm:SendCommand` / `ecs:ExecuteCommand` — リモートシェルアクセスと同等。シークレット、認証情報、ファイルシステムデータが漏洩する可能性があります。
> - `lambda:InvokeFunction` — 副作用を伴うビジネスロジックを実行します。
>
> **例の `Resource: "*"` は簡略化されています。** 本番環境では特定の ARN、タグ、または SSM ドキュメントにスコープを絞ってください。
>
> **必須の監査ログ設定**（CloudTrail だけでは不十分）:
> - SSM Session Manager: S3/CloudWatch Logs へのセッションログを有効化
> - ECS Exec: タスク定義で `execute-command` ログを有効化
> - Lambda: 関数レベルの CloudWatch Logs を有効化

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OperationalAccessViaMCP",
      "Effect": "Allow",
      "Action": [
        "lambda:InvokeFunction",
        "ssm:SendCommand",
        "ssm:GetCommandInvocation",
        "ecs:ExecuteCommand",
        "logs:StartQuery",
        "logs:StopQuery",
        "logs:GetQueryResults",
        "xray:GetTraceSummaries",
        "xray:BatchGetTraces",
        "xray:GetInsightSummaries",
        "cloudtrail:LookupEvents"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:CalledViaAWSMCP": "aws-mcp.amazonaws.com"
        }
      }
    }
  ]
}
```

```bash
aws iam create-role \
  --role-name aws-mcp-gateway-debug \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "ecs-tasks.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

# ReadOnlyAccess は全読み取り操作をカバー（MCP 条件なし — マネージドポリシーには条件付与不可）
aws iam attach-role-policy \
  --role-name aws-mcp-gateway-debug \
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess

# インラインポリシーで実行権限を追加（MCP 条件付き）
aws iam put-role-policy \
  --role-name aws-mcp-gateway-debug \
  --policy-name mcp-debug-exec \
  --policy-document file://policy-debug-exec.json
```

---

### MCP アクセス全拒否（SCP / 緊急ロックアウト）

アカウント内で MCP 経由のすべてのアクションを完全にブロックする Service Control Policy（SCP）として使用します。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllViaMCP",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "Bool": {
          "aws:ViaAWSMCPService": "true"
        }
      }
    }
  ]
}
```

## セキュリティ考慮事項

### Shared IAM ロール

OIDC で認証した全ユーザーが、ゲートウェイランタイムにアタッチされた同一 IAM ロールを共有します。ゲートウェイは per-user の IAM 認可を行いません — OIDC 認証は *誰がゲートウェイにアクセスできるか* を制御し、IAM は *ゲートウェイが何を実行できるか* を制御します。

つまり:
- 認証された全ユーザーがゲートウェイ IAM ロールの全権限を継承します
- ユーザー単位の権限境界が必要な場合は、別々のロールを持つ別々のゲートウェイインスタンスをデプロイするか、idproxy の許可リスト（`ALLOWED_EMAILS`、`ALLOWED_DOMAINS`）で認証可能なユーザーを制限してください

### Federated IAM モード（`IAM_MODE=federated`）

federated モードでは、認証済みユーザーごとに **個別の一時的 AWS 認証情報** が `AssumeRoleWithWebIdentity` で発行されます。ユーザーの OIDC ID Token が STS に渡され、`FEDERATED_ROLE_ARN` に対してセッション固有の認証情報が発行されます。

**メリット:**
- per-user の CloudTrail 追跡: 各ユーザーの API コールが独自セッション（`gw-<oidc_sub>`）で記録される
- ユーザー間での認証情報共有なし
- OIDC ID Token の有効期限（約 1 時間）に連動した自動失効

**セットアップ要件:**
1. IAM に OIDC プロバイダー（Entra ID 等）を Identity Provider として登録
2. `FEDERATED_ROLE_ARN` の trust policy で OIDC プロバイダーと client_id を信頼する設定を追加（呼び出し元 Lambda ロールへの IAM 権限追加は不要）
3. `IAM_MODE=federated` と `FEDERATED_ROLE_ARN` を設定

詳細手順: [Lambda デプロイ例 - Federated IAM Mode Setup](examples/lambda/README.md#federated-iam-mode-setup)

### Federated + クロスアカウントアクセス（`IAM_MODE=federated` + `ASSUME_ROLE_ARN`）

`IAM_MODE=federated` と `ASSUME_ROLE_ARN` を同時に設定すると、**2 段階のロールチェーン**が構成されます。

#### なぜ使うか

| ユースケース | 説明 |
|------------|------|
| **クロスアカウントアクセス** | ゲートウェイが存在するアカウント A のユーザーが、別のアカウント B のリソースにアクセスしたい |
| **権限の分離** | ユーザー認証（FEDERATED_ROLE）と実リソースアクセス（ASSUME_ROLE）を別ロールで管理したい |
| **per-user 追跡を維持しつつ別アカウント** | CloudTrail でユーザー別に追跡しながら、別アカウントへのアクセスも必要な場合 |

#### 認証フロー

```
ユーザー（EntraID/OIDC）
    ↓ IDToken を STS に提示
    AssumeRoleWithWebIdentity
    ↓ セッション名: gw-<oidc_sub>
FEDERATED_ROLE_ARN（アカウント A）  ← ユーザー特定・CloudTrail 追跡の起点
    ↓ STS:AssumeRole
    ↓ セッション名: gw-<oidc_sub>-chain
ASSUME_ROLE_ARN（アカウント B）     ← 実際にリソースアクセスに使う認証情報
    ↓
AWS MCP Server（call_aws で実行される操作）
```

#### 各ロールの責務

| ロール | 目的 | アカウント |
|--------|------|----------|
| `FEDERATED_ROLE_ARN` | OIDC ユーザーと AWS IAM を橋渡しする。**per-user の CloudTrail セッション名**（`gw-<sub>`）を確立する責務を担う | ゲートウェイと同じアカウント（A） |
| `ASSUME_ROLE_ARN` | 実際の AWS リソースへのアクセス権を持つ。クロスアカウントアクセスに使う | 任意（アカウント B 等） |

#### CloudTrail での見え方

ロールチェーン使用時、CloudTrail には **2 種類のイベント**が記録されます：

```bash
# ステップ 1: AssumeRoleWithWebIdentity のイベント
# → "誰が" FEDERATED_ROLE を assume したかが分かる
userIdentity.sessionContext.sessionIssuer.arn: arn:aws:iam::<A>:role/<FEDERATED_ROLE>
requestParameters.roleSessionName: gw-<oidc_sub>

# ステップ 2: AssumeRole のイベント（FEDERATED_ROLE が実行）
# → チェーン元が FEDERATED_ROLE のセッションであることが分かる
userIdentity.arn: arn:aws:sts::<A>:assumed-role/<FEDERATED_ROLE>/gw-<oidc_sub>
requestParameters.roleSessionName: gw-<oidc_sub>-chain

# 実際の AWS API コール（call_aws 等）
# → ASSUME_ROLE のセッションとして記録される
userIdentity.arn: arn:aws:sts::<B>:assumed-role/<ASSUME_ROLE>/gw-<oidc_sub>-chain
```

`gw-<oidc_sub>` という共通のサブストリングで CloudTrail を検索すると、ユーザーのすべての操作を横断的に追跡できます。

#### 必要な IAM 設定の概要

1. **FEDERATED_ROLE_ARN** に `sts:AssumeRole` 権限を追加（ASSUME_ROLE_ARN を対象に）
2. **ASSUME_ROLE_ARN の trust policy** に FEDERATED_ROLE を principal として追加

> **注意**: `AssumeRoleWithWebIdentity` の呼び出しは trust policy で制御されるため、呼び出し元 Lambda ロールへの追加 IAM 権限は不要です。

詳細なセットアップ手順（コマンド付き）: [Lambda デプロイ例 - federated モードとの組み合わせ](examples/lambda/README.md#federated-モードとの組み合わせロールチェーン)

> ⚠️ **AWS ロールチェーン制限**: 各ロールの `MaxSessionDuration` に関わらず、セッションの最大有効期間は **1 時間** に制限されます。OIDC ID Token が期限切れになると、IdP のセッションが継続していれば自動的にトークンが更新されますが、IdP セッションも失効している場合はブラウザ再認証（`/login`）が必要です。

### IAM モード比較

| モード | 認証情報 | CloudTrail 上のセッション名 | クロスアカウント |
|--------|---------|--------------------------|---------------|
| `shared`（デフォルト）| Lambda 実行ロール共有 | `aws-mcp-gateway`（全ユーザー共通） | `ASSUME_ROLE_ARN` で可（全ユーザー共有） |
| `federated` | OIDC トークンでユーザー単位 | `gw-<sub>`（ユーザー単位） | 不可 |
| `federated` + `ASSUME_ROLE_ARN` | ユーザー単位チェーン | `gw-<sub>`（第 1 段）/ `gw-<sub>-chain`（第 2 段） | 可 |

### 監査トレーサビリティ

CloudTrail はダウンストリームの AWS API コールを **ゲートウェイの IAM ロール** のもとに記録します。CloudTrail だけでは特定の AWS API コールがどのユーザーによるものかを区別できません。

標準的な戦略は、**ゲートウェイアクセスログ**（誰がゲートウェイを呼び出したか、OIDC アイデンティティ付き）と **CloudTrail / 実行ログ**（どの AWS アクションが発生したか）をタイムスタンプで相関させることです。

**`IAM_MODE=federated` の場合**、CloudTrail は各ユーザーのコールを直接その assumed-role セッションのもとに記録します:

```
arn:aws:sts::<ACCOUNT_ID>:assumed-role/<FEDERATED_ROLE>/gw-<oidc_sub>
```

タイムスタンプの相関が不要になります — セッション名（`gw-<oidc_sub>`）で CloudTrail をフィルタリングするだけで、どのユーザーがどの AWS アクションを実行したかを正確に追跡できます。

---

#### 1. CloudTrail の有効化（未設定の場合）

```bash
# CloudTrail ログ用 S3 バケットの作成
aws s3 mb s3://my-cloudtrail-logs-$(aws sts get-caller-identity --query Account --output text) \
  --region ap-northeast-1

# 全リージョンで CloudTrail を有効化
aws cloudtrail create-trail \
  --name aws-mcp-gateway-trail \
  --s3-bucket-name my-cloudtrail-logs-$(aws sts get-caller-identity --query Account --output text) \
  --is-multi-region-trail \
  --include-global-service-events

aws cloudtrail start-logging --name aws-mcp-gateway-trail
```

---

#### 2. ゲートウェイアクセスログ（リクエストごとの OIDC アイデンティティ）

`aws-mcp-gateway` はすべてのリクエストで認証済みユーザーのメールアドレスと OIDC `sub` を JSON 形式（`log/slog` 経由）でログに記録します。追加設定は不要です — stdout をログアグリゲータ（CloudWatch Logs エージェント、Fluent Bit 等）にルーティングするだけです。

ログ行の例:
```json
{"time":"2026-01-01T10:00:00Z","level":"INFO","msg":"request","method":"POST","path":"/mcp","user_email":"user@example.com","user_sub":"abc123","remote_addr":"10.0.0.1:12345"}
```

CloudWatch Logs からゲートウェイログを照会する（stdout を CloudWatch Logs に転送している場合）:

```bash
# 特定ユーザーの直近 1 時間のリクエストを検索
START=$(date -u -d '1 hour ago' +%s 2>/dev/null || date -u -v-1H +%s)  # Linux / macOS
END=$(date -u +%s)

QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ecs/aws-mcp-gateway \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, user_email, method, path | filter user_email = "user@example.com" | sort @timestamp desc' \
  --query 'queryId' --output text)

# 完了まで待機
while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

---

#### 3. SSM Run Command — 出力ログの有効化（パターン 4）

> **注意:** `ssm:SendCommand`（Run Command）と `ssm:StartSession`（Session Manager）は別機能で、ログの出力先も異なります。

`ssm:SendCommand` の場合、実行ごとに CloudWatch Logs に出力します:

```bash
aws logs create-log-group --log-group-name /aws/ssm/run-command

# コマンド実行時にログ設定を渡す
aws ssm send-command \
  --instance-ids i-xxxxxxxxxxxxxxxxx \
  --document-name "AWS-RunShellScript" \
  --parameters '{"commands":["your-command"]}' \
  --cloud-watch-output-config '{"CloudWatchOutputEnabled":true,"CloudWatchLogGroupName":"/aws/ssm/run-command"}'
```

---

#### 4. ECS Exec — ログの有効化（パターン 4）

ECS Exec の監査ログはタスク定義ではなく **クラスター** レベルで `executeCommandConfiguration` の設定が必要です:

```bash
aws logs create-log-group --log-group-name /aws/ecs/exec-logs

# クラスターレベルで ECS Exec ログを設定
aws ecs update-cluster \
  --cluster my-cluster \
  --configuration "executeCommandConfiguration={logging=OVERRIDE,logConfiguration={cloudWatchLogGroupName=/aws/ecs/exec-logs,cloudWatchEncryptionEnabled=false}}"

# サービスで execute-command を有効化
aws ecs update-service \
  --cluster my-cluster \
  --service my-service \
  --enable-execute-command
```

---

#### 5. ログ照会 — サンプルコマンド

**ゲートウェイアクセスログからユーザーのアクティビティを検索:**

```bash
START=$(date -u -d '1 hour ago' +%s 2>/dev/null || date -u -v-1H +%s)
END=$(date -u +%s)

QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ecs/aws-mcp-gateway \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, user_email, user_sub, method | sort @timestamp desc | limit 100' \
  --query 'queryId' --output text)

while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

**CloudTrail からゲートウェイロールの AWS API コールを検索:**

> **注意:** ECS/Lambda の assumed-role コールは IAM ロール名ではなく `i-xxxxxxxx` やタスク ID のようなセッション名で記録されます。信頼性の高いフィルタリングには `userIdentity.sessionContext.sessionIssuer.arn` のロール ARN でフィルタしてください。

```bash
# 信頼性の高い方法: CloudTrail の raw JSON からロール ARN でフィルタ
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \
  --start-time 2026-01-01T10:00:00Z \
  --end-time 2026-01-01T10:05:00Z \
  --output json | jq '.Events[].CloudTrailEvent | fromjson |
    select(.userIdentity.sessionContext.sessionIssuer.arn | contains("aws-mcp-gateway")) |
    {time: .eventTime, action: .eventName, resource: .resources}'
```

**SSM Run Command の出力ログを照会:**

```bash
START=$(date -u -d '1 hour ago' +%s 2>/dev/null || date -u -v-1H +%s)
END=$(date -u +%s)

QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ssm/run-command \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, @logStream, @message | sort @timestamp desc | limit 50' \
  --query 'queryId' --output text)

while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

**ECS Exec ログを照会:**

```bash
QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ecs/exec-logs \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, @logStream, @message | sort @timestamp desc | limit 50' \
  --query 'queryId' --output text)

while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

**ゲートウェイのユーザー ID と CloudTrail を相関:**

```bash
# Step 1: ゲートウェイログから対象ユーザーの時間帯を特定（user_email → タイムスタンプ）
# Step 2: その時間帯の CloudTrail をゲートウェイロール ARN でフィルタ
aws cloudtrail lookup-events \
  --start-time 2026-01-01T10:00:00Z \
  --end-time 2026-01-01T10:05:00Z \
  --output json | jq '.Events[].CloudTrailEvent | fromjson |
    select(.userIdentity.sessionContext.sessionIssuer.arn | contains("aws-mcp-gateway")) |
    {time: .eventTime, action: .eventName, ip: .sourceIPAddress}'
```

## クイックスタート

```bash
export EXTERNAL_URL=http://localhost:8080
export OIDC_ISSUER=https://login.microsoftonline.com/{tenant-id}/v2.0
export OIDC_CLIENT_ID=your-client-id
export OIDC_CLIENT_SECRET=your-client-secret
export COOKIE_SECRET=$(openssl rand -hex 32)
export SIGNING_KEY_HEX=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER 2>/dev/null | xxd -p -c 0)

aws-mcp-gateway
```

### MCP クライアント設定（Claude Code）

```json
{
  "mcpServers": {
    "aws-mcp": {
      "type": "http",
      "url": "https://aws-mcp.example.com/mcp"
    }
  }
}
```

## アカウント切替: `aws_profile`（推奨）

単一の MCP クライアント接続から複数の AWS アカウント/ロールを切り替える推奨方式は、`AWS_PROFILE_CONFIG_S3` に S3 上の JSON 設定ドキュメントを指定して有効化する `aws_profile` 引数方式です。下記のパスベース AssumeRole ルーティングと比較して、接続全体を URL パスで単一アカウント/ロールに固定するのではなく、tool call 単位で複数アカウントを呼び分けられ、ゲートウェイ側でユーザー単位の認可を強制できます。

これは **opt-in** 機能です。`AWS_PROFILE_CONFIG_S3` を設定すると、対象 tool（設定ドキュメントの `tools` で指定）の呼び出しで `aws_profile` が **必須**引数になります。未対応のまま呼び出す既存クライアントはエラーになるため、更新してから有効化してください。`AWS_PROFILE_CONFIG_S3` を未設定にしておけば挙動は一切変わりません（完全な後方互換）。

> **BREAKING CHANGE（v2.0.0）**: 以前の 3 環境変数方式（`AWS_PROFILES` / `AWS_PROFILE_USERS` / `AWS_PROFILE_TOOLS`）は、100+ profile 対応と Lambda 環境変数サイズ上限（4KB）回避のため廃止しました。これらの変数は本バージョンでは**エラーにならず黙って無視されます**。本機能は `AWS_PROFILE_CONFIG_S3` で設定してください。

### 動作の仕組み

1. 管理者が `profiles` / `users` / `tools` を1つに統合した JSON 設定ドキュメントを S3 に配置し、`AWS_PROFILE_CONFIG_S3` で指し示す（スキーマは後述）。
2. コールドスタート時にゲートウェイがドキュメントを取得・検証する。欠落・不正な形式・スキーマ違反はいずれもゲートウェイの起動失敗となる（fail-closed）。設定の反映はコールドスタート時（Lambda 実行環境の再作成時）のみで、実行中のインスタンスには反映されない。
3. `tools/list` 応答では、対象 tool の `inputSchema` に `aws_profile` の enum property が注入される（クライアント向けの UX 補助であり、これ自体は認可境界ではない）。
4. `tools/call` では、ゲートウェイが `arguments` から `aws_profile` を取り出し、設定ドキュメントの `users` に基づき呼び出し元を認可し、その profile の `role_arn` に対して STS `AssumeRole` を実行し（`IAM_MODE` に関わらず常にゲートウェイ自身のランタイム認証情報から実行）、`arguments` から `aws_profile` を削除してから、AssumeRole で取得した認証情報で署名して転送する。

### 環境変数

| 変数 | 説明 |
|------|------|
| `AWS_PROFILE_CONFIG_S3` | `s3://<bucket>/<key>[?versionId=<id>]`。本機能の唯一の設定入口。設定すると機能が有効になり、未設定なら機能全体が無効（オプトイン）。URI 不正・取得失敗・ドキュメント不正はいずれもゲートウェイの起動失敗（fail-closed）。 |
| `AWS_PROFILE_CONFIG_S3_REGION` | 設定ドキュメントの取得に使うリージョン。解決順位: このenv → `AWS_REGION`（Lambda 実行リージョン）→ `AWS_MCP_REGION`。 |
| `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` | 12 桁の AWS アカウント ID。指定時、S3 `GetObject` の `ExpectedBucketOwner` に渡され、誤バケット指定やバケット takeover を防ぐ。12 桁数字でない値は起動失敗。 |

### 設定ドキュメントのスキーマ

S3 オブジェクトは以下の単一 JSON ドキュメントです。

```json
{
  "profiles": {
    "dev": {"role_arn": "arn:aws:iam::111111111111:role/McpDev", "account_id": "111111111111"},
    "prod": {"role_arn": "arn:aws:iam::222222222222:role/McpProd", "account_id": "222222222222", "external_id": "shared-secret", "description": "Production account"}
  },
  "users": {
    "sub:1234567890": ["prod"],
    "alice@example.com": ["dev"],
    "*": []
  },
  "tools": ["call_aws"]
}
```

| フィールド | 必須 | 説明 |
|---|---|---|
| `profiles` | **必須**（非空） | profile 名 → `{"role_arn": string, "account_id": string, "external_id"?: string, "description"?: string}`。`role_arn` は厳密な IAM Role ARN（`arn:<partition>:iam::<12桁account>:role/<path>`、ワイルドカード不可）である必要があり、その account が `account_id` と一致しない場合はゲートウェイが起動失敗する。 |
| `users` | 任意（省略時は全ユーザー拒否） | キー → 許可 profile 名リスト。キーは `"sub:<subject>"`、平文 email（大文字小文字を区別せず比較）、または未マッチ時の既定値としての `"*"` のいずれか。`sub:` キーは email キーより優先され、`sub:` または email の個別指定を持つユーザーには `"*"` のリストはマージされない。ここで参照する profile 名は `profiles` に存在しなければならず、存在しない場合はゲートウェイが起動失敗する。`users` を省略した場合、または誰にもマッチしない場合は許可 profile ゼロ（deny by default）。 |
| `tools` | 任意（省略時は全 tool 対象） | 対象 tool 名の配列。この tool のみが `aws_profile` の schema 注入・必須化の対象になる。省略時は全 tool が対象。明示的な空配列 `[]` は意図の取り違え防止のため起動失敗として拒否される。 |

### 取得動作

- S3 `GetObject` はタイムアウト 10 秒、AWS SDK 標準のリトライ（最大 3 回）に従う。
- オブジェクトサイズ上限は 1 MiB。超過時はエラー。
- `AWS_PROFILE_CONFIG_S3` の URI に `?versionId=<id>` を付けることで S3 バージョニングによる pin が可能。
- 設定はコールドスタートごとに 1 回だけ読み込まれる。ドキュメントの新バージョンを公開しても、既に起動しているインスタンスには反映されない。

### セキュリティ推奨事項

- S3 バケットのバージョニングを有効化し、既知の安全な `versionId` への pin・rollback ができるようにする。
- バケットポリシーで、設定ドキュメントへの書き込みを許可する IAM プリンシパルを限定する（例）。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowConfigWriteFromAdminRoleOnly",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111111111111:role/ProfileConfigAdmin"},
      "Action": ["s3:PutObject"],
      "Resource": "arn:aws:s3:::your-config-bucket/profile-config.json"
    },
    {
      "Sid": "DenyAllOtherWrites",
      "Effect": "Deny",
      "NotPrincipal": {"AWS": "arn:aws:iam::111111111111:role/ProfileConfigAdmin"},
      "Action": ["s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::your-config-bucket/profile-config.json"
    }
  ]
}
```

- バケット誤指定やバケット takeover 対策として `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` の設定を推奨する。
- アップロード前に preflight 検証を行う（例）。

```bash
jq empty profile-config.json  # 構文チェック
AWS_PROFILE_CONFIG_S3=s3://your-config-bucket/profile-config.json go run . # ステージング先で起動確認
```

- S3 Object Lock は任意であり必須ではない。

### エラーと動作上の注意

- エラーは HTTP 200 上の JSON-RPC error として返る（profile 未指定・不明・権限なしは `-32602`、AssumeRole 失敗は `-32000`）。不明 profile と権限なしは**同一のエラー文言**を返す（profile の存在情報をクライアントに漏らさないため）。
- `aws_profile` 機能が有効な場合、`tasks/*` メソッドは明示的に拒否される（profile credential と非同期タスクの binding は未対応）。
- GET SSE ストリームは `aws_profile` credential を一切保持しない。対象は POST の `tools/call` 単位のみ。profile を `Mcp-Session-Id` に紐付けてセッション単位で固定する拡張は将来的な検討事項であり、現時点では未実装。
- 認可はゲートウェイ手前の認証層（[セキュリティ考慮事項](#セキュリティ考慮事項)参照）が検証済みの呼び出し元 identity（email/sub）に基づいて判定される。ゲートウェイ自身が identity を再検証するわけではない。
- 監査ログには `profile_call_accepted` / `profile_call_denied` / `profile_assume_role_failed` / `profile_call_upstream_status` の各イベントが記録される（[監査トレーサビリティ](#監査トレーサビリティ)参照）。
- **既知の制約**: 100+ profile 環境では、`tools/list` に注入される `aws_profile` の enum が profile 数に比例して肥大化する。これは別途管理される課題であり、本節で説明した S3 設定読込とは独立した制約である。

信頼モデル・fail-closed 仕様・キャッシュ等の詳細設計は [`docs/specs/aws-profile-ux-spec.md`](docs/specs/aws-profile-ux-spec.md) を参照。

## マルチアカウント AssumeRole ルーティング

パスベースの AssumeRole ルーティングは後方互換のため、また接続単位で URL レベルのアカウント/ロール固定を好むユースケースのために引き続きサポートされます。ゲートウェイはパスベースの AssumeRole による複数 AWS アカウントへのルーティングをサポートします:

```
/mcp/assumerole/accounts/{account_id}/rolename/{role_name}
```

### 動作の仕組み

1. ゲートウェイが URL パスから `account_id` と `role_name` を抽出する
2. 両パラメータを検証する（account_id: 12 桁の数字; role_name: IAM 命名規則）
3. 許可リスト（`ASSUMEROLE_ALLOWED_ACCOUNTS`、`ASSUMEROLE_ALLOWED_ROLE_NAMES`）を確認する
4. STS `AssumeRole` を呼び出して一時認証情報を取得する
5. SigV4 署名付きで AWS MCP Server にリクエストをプロキシする

### 必須環境変数

| 変数 | 説明 |
|------|------|
| `ASSUMEROLE_ALLOWED_ACCOUNTS` | 許可する AWS アカウント ID の一覧（カンマ区切り、各 12 桁） |
| `ASSUMEROLE_ALLOWED_ROLE_NAMES` | 許可する IAM ロール名の一覧（カンマ区切り） |

### IAM 要件

ゲートウェイの実行ロールに各ターゲットロールへの `sts:AssumeRole` 権限が必要です:

```json
{
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::TARGET_ACCOUNT_ID:role/ROLE_NAME"
}
```

各ターゲットロールにはゲートウェイのロールを信頼する trust policy が必要です:

```json
{
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::GATEWAY_ACCOUNT_ID:role/GATEWAY_ROLE"
  },
  "Action": "sts:AssumeRole"
}
```

### MCP クライアント設定例

```json
{
  "mcpServers": {
    "aws-account-a": {
      "url": "https://your-gateway.example.com/mcp/assumerole/accounts/123456789012/rolename/AwsMcpGatewayRole"
    },
    "aws-account-b": {
      "url": "https://your-gateway.example.com/mcp/assumerole/accounts/210987654321/rolename/AwsMcpGatewayRole"
    }
  }
}
```

### セキュリティ注意事項

- `deny by default`: 許可リストに含まれないアカウント/ロールへのリクエストは 403 を返す
- クレデンシャルは `(account_id, role_name, user_subject)` の組み合わせごとにキャッシュされ、TTL は設定可能
- OIDC ユーザーの `sub` が STS セッション名に埋め込まれ、CloudTrail での監査追跡が可能

### IAM_MODE と ASSUME_ROLE_ARN との関係

`/mcp/assumerole/` エンドポイントは `IAM_MODE` の設定に関わらず、**常にゲートウェイのランタイムクレデンシャル**（Lambda 実行ロール、ECS タスクロール、EC2 インスタンスプロファイル等）を使って `sts:AssumeRole` を呼び出します。

- **`IAM_MODE=federated`**: 既存の `/mcp` エンドポイントはユーザーごとの OIDC ID Token を使って `AssumeRoleWithWebIdentity` を行いますが、`/mcp/assumerole/` エンドポイントは ID Token を使いません。ゲートウェイへのアクセス制御（OIDC 認証）は引き続き必須ですが、AWS 認証情報の分離は許可リストとランタイムロールの `sts:AssumeRole` 権限で行います。
- **`ASSUME_ROLE_ARN`**: この変数は `/mcp` エンドポイントの中継ロール設定のみに影響します。`/mcp/assumerole/` エンドポイントは `ASSUME_ROLE_ARN` を無視し、ランタイムロールから対象ロールへ直接 AssumeRole します。

## アカウント分離

AWS アカウントごとに 1 インスタンスをデプロイし、それぞれ専用の IAM ロールを割り当てます:

```
aws-mcp-gateway-prod    → 本番アカウント用 IAM ロール
aws-mcp-gateway-staging → ステージングアカウント用 IAM ロール
aws-mcp-gateway-sandbox → サンドボックスアカウント用 IAM ロール
```

## ライセンス

MIT
