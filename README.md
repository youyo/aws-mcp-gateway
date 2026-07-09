# aws-mcp-gateway

**English** | [日本語](README.ja.md)

OIDC-authenticated reverse proxy for [AWS MCP Server](https://docs.aws.amazon.com/aws-mcp/latest/userguide/getting-started-aws-mcp-server.html).

Combines [idproxy](https://github.com/youyo/idproxy) (OIDC auth + OAuth 2.1 AS) with a SigV4-signed `httputil.ReverseProxy` to expose AWS MCP Server as a protected remote MCP endpoint — no `mcp-go` or message-level parsing required.

## Architecture

```
MCP Client (Claude Code, Cursor, etc.)
    ↓  OAuth 2.1 (Bearer Token)
aws-mcp-gateway
  ├── idproxy          — OIDC browser auth (EntraID, Google, Cognito, …)
  │                      OAuth 2.1 Authorization Server (Dynamic Client Registration)
  └── ReverseProxy     — SigV4-signed Streamable HTTP proxy
    ↓  HTTPS + SigV4
AWS MCP Server (managed, us-east-1 / eu-central-1)
    ↓  call_aws
Any AWS resource (any region)
```

AWS credentials are resolved automatically from the environment (Lambda execution role, ECS task role, EC2 instance profile, etc.). No credential configuration needed at the application level.

## Features

- **OIDC authentication** via any OIDC provider (Microsoft Entra ID, Google, Amazon Cognito, …)
- **OAuth 2.1 Authorization Server** with Dynamic Client Registration (RFC 7591)
- **SigV4 signing** — automatic credential resolution from IAM roles
- **Streamable HTTP transparent proxy** — MCP messages pass through unchanged
- **Per-AWS-account isolation** — deploy one instance per account with its own IAM role
- **Multi-account AssumeRole routing** — path-based routing (`/mcp/assumerole/accounts/{account_id}/rolename/{role_name}`) to assume IAM roles across multiple AWS accounts without deploying separate gateways
- **Per-tool-call account switching** via `aws_profile` — authorized users can switch AWS profile/account per tool call from a single MCP connection (see [Account Switching: `aws_profile`](#account-switching-aws_profile-recommended))
- **JSON structured logging** via `log/slog`

## Environment Variables

### Required

| Variable | Description | Example |
|----------|-------------|---------|
| `EXTERNAL_URL` | Public URL of this gateway | `https://aws-mcp.example.com` |
| `OIDC_ISSUER` | OIDC Issuer URL | `https://login.microsoftonline.com/{tenant-id}/v2.0` |
| `OIDC_CLIENT_ID` | OAuth Client ID | `your-client-id` |
| `OIDC_CLIENT_SECRET` | OAuth Client Secret | `your-client-secret` |

### Optional

| Variable | Description | Default |
|----------|-------------|---------|
| `ALLOWED_DOMAINS` | Comma-separated allowed email domains (e.g. `example.com,corp.example.com`). If both are unset, **any user in the OIDC tenant can authenticate** — a warning is logged but the gateway still starts. Case-insensitive. Note: the allowlist is only checked at login time; issued tokens remain valid until expiry even if the allowlist is tightened. | none |
| `ALLOWED_EMAILS` | Comma-separated allowed email addresses. Combined with `ALLOWED_DOMAINS` (OR logic). Case-insensitive. | none |
| `COOKIE_SECRET` | Cookie encryption key (hex-encoded, 32+ bytes) | Random (sessions lost on restart) |
| `SIGNING_KEY_HEX` | OAuth 2.1 JWT signing key (hex-encoded PKCS8 DER). **Required for multi-instance deployments** (Lambda concurrent executions, multiple ECS tasks). Without it, each instance generates an ephemeral key and tokens issued by one instance fail verification on another. Generate: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER -out signing.key && xxd -p -c 0 signing.key` | Random (intermittent token verification failures across instances) |
| `AWS_MCP_ENDPOINT` | AWS MCP Server endpoint URL (overrides `AWS_MCP_REGION`) | derived from `AWS_MCP_REGION` |
| `AWS_MCP_REGION` | Region of the AWS MCP Server endpoint | `us-east-1` |
| `TARGET_AWS_REGION` | Default AWS region for API operations | `ap-northeast-1` |
| `ASSUME_ROLE_ARN` | IAM role ARN to assume before signing MCP requests. In `shared` mode: all users share session name `aws-mcp-gateway`. In `federated` mode: chained after `AssumeRoleWithWebIdentity`; session name is `gw-<sub>-chain` for per-user CloudTrail attribution. Requires `sts:AssumeRole` on the runtime role (or federated role) and a trust policy on the target role. | none (use runtime role) |
| `IAM_MODE` | `shared` (default): all users share the runtime IAM role. `federated`: each OIDC-authenticated user gets per-user temporary credentials via `AssumeRoleWithWebIdentity` using their ID Token. Requires `FEDERATED_ROLE_ARN` and OIDC authentication (`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`). | `shared` |
| `FEDERATED_ROLE_ARN` | IAM role ARN to assume via `AssumeRoleWithWebIdentity` in federated mode. The OIDC ID Token is passed to STS; the target role must trust the OIDC issuer. The session name is derived from the user's OIDC `sub` for per-user CloudTrail auditability. | none (required when `IAM_MODE=federated`) |
| `STORE_BACKEND` | Session store backend: `memory` or `dynamodb` | `memory` |
| `DYNAMODB_TABLE` | DynamoDB table name (required when `STORE_BACKEND=dynamodb`) | none |
| `DYNAMODB_REGION` | DynamoDB table region (required when `STORE_BACKEND=dynamodb`) | `ap-northeast-1` |
| `PORT` | Listen port | `8080` |
| `ASSUMEROLE_ALLOWED_ACCOUNTS` | Comma-separated list of allowed AWS account IDs (12 digits each) for AssumeRole path routing. If unset, all requests to `/mcp/assumerole/` return 403. | none |
| `ASSUMEROLE_ALLOWED_ROLE_NAMES` | Comma-separated list of allowed IAM role names for AssumeRole path routing. If unset, all requests to `/mcp/assumerole/` return 403. | none |
| `ASSUMEROLE_MAX_CACHE_TTL` | Maximum TTL for AssumeRole credential cache (e.g. `15m`, `30m`). Default is `55m` (STS 1h expiry minus 5min buffer). Shorter values improve IdP revocation responsiveness at the cost of more frequent STS calls. | `55m` |
| `AWS_PROFILE_CONFIG_S3` | `s3://<bucket>/<key>[?versionId=<id>]`. Enables per-tool-call `aws_profile` account switching by loading a JSON config document from S3. See [Account Switching: `aws_profile`](#account-switching-aws_profile-recommended). | none (feature disabled) |
| `AWS_PROFILE_CONFIG_S3_REGION` | Region used to fetch the `AWS_PROFILE_CONFIG_S3` object. See [Account Switching: `aws_profile`](#account-switching-aws_profile-recommended). | `AWS_REGION`, then `AWS_MCP_REGION` |
| `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` | 12-digit AWS account ID passed as `ExpectedBucketOwner` on the S3 fetch, to guard against a misconfigured bucket. See [Account Switching: `aws_profile`](#account-switching-aws_profile-recommended). | none |

> **Note:** `AWS_MCP_REGION` controls which MCP server endpoint to connect to (`us-east-1` or `eu-central-1`). When a new region becomes available, just change this variable. `TARGET_AWS_REGION` sets the default region for AWS operations — these can be different.

## Provider Setup

| Provider | `OIDC_ISSUER` |
|----------|--------------|
| Microsoft Entra ID | `https://login.microsoftonline.com/{tenant-id}/v2.0` |
| Google | `https://accounts.google.com` |
| Amazon Cognito | `https://cognito-idp.{region}.amazonaws.com/{user-pool-id}` |

Register the gateway as an OIDC client and set the redirect URI to:

```
{EXTERNAL_URL}/auth/callback
```

## IAM Permissions

The IAM role attached to the runtime (Lambda, ECS, EC2) controls what AWS operations the MCP agent can perform. Choose a pattern that fits your use case.

### IAM Condition Keys

AWS MCP Server injects two condition keys into every downstream AWS API call:

| Key | Description | Example value |
|-----|-------------|---------------|
| `aws:CalledViaAWSMCP` | Service principal of the MCP server making the call | `aws-mcp.amazonaws.com` |
| `aws:ViaAWSMCPService` | Boolean — `"true"` when called via any managed MCP server | `"true"` |

Use `aws:CalledViaAWSMCP` to restrict permissions to a specific MCP server. Use `aws:ViaAWSMCPService` to allow/deny all managed MCP servers at once.

> **Reference:** [Understanding IAM for managed AWS MCP servers](https://aws.amazon.com/blogs/security/understanding-iam-for-managed-aws-mcp-servers/)

---

### Pattern 1: Read-Only

Attach the AWS-managed `ReadOnlyAccess` policy. Covers all AWS services and is automatically updated as new services are added.

> **Note:** AWS managed policies cannot carry IAM conditions, so `aws:CalledViaAWSMCP` cannot be applied. Any process running with this role can read AWS resources directly, not only via MCP. `ReadOnlyAccess` includes broad read access (logs, parameters, secrets metadata, IAM configurations) — evaluate whether this is acceptable for your environment. For production with strict controls, use a customer-managed least-privilege read policy instead.

```bash
# Create role (example: for ECS task)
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

### Pattern 2: Full Access

Full access to all AWS services via MCP. Use only in sandbox or personal accounts.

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

### Pattern 3: No Delete

> ⚠️ **Important:** A deny-list approach cannot reliably prevent all destructive actions. Actions like `iam:PassRole`, `iam:PutRolePolicy`, `lambda:UpdateFunctionCode`, and `s3:PutBucketPolicy` can cause significant impact even without explicit delete permissions. For strong prevention in production, use an **SCP (Service Control Policy)** at the AWS Organizations level instead.
>
> Use this pattern only as a supplementary control in non-critical environments.

Full MCP access with common delete actions explicitly denied. The Deny has no MCP condition — it blocks deletion regardless of call origin.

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

### Pattern 4: Operational Investigation

`ReadOnlyAccess` plus an inline policy that grants execution permissions needed for incident investigation.

> ⚠️ **Important: `ReadOnlyAccess` is NOT restricted to MCP paths.** Because AWS managed policies cannot carry IAM conditions, the read permissions from `ReadOnlyAccess` apply regardless of whether the call comes through MCP or directly. Only the **inline execution permissions** are gated by `aws:CalledViaAWSMCP`.
>
> In practice this role has: **always-on broad read** (via `ReadOnlyAccess`) + **MCP-only execution** (via inline policy).
>
> ⚠️ **The inline policy grants remote execution permissions:**
> - `ssm:SendCommand` / `ecs:ExecuteCommand` — equivalent to remote shell access. Can expose secrets, credentials, and filesystem data.
> - `lambda:InvokeFunction` — executes business logic with potential side effects.
>
> **`Resource: "*"` in the example is simplified.** In production, scope to specific ARNs, tags, or SSM documents.
>
> **Required audit logging** (CloudTrail alone is insufficient):
> - SSM Session Manager: enable session logging to S3/CloudWatch Logs
> - ECS Exec: enable `execute-command` logging in task definition
> - Lambda: enable function-level CloudWatch Logs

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

# ReadOnlyAccess covers all read operations (no MCP condition — managed policies cannot carry conditions)
aws iam attach-role-policy \
  --role-name aws-mcp-gateway-debug \
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess

# Inline policy adds execution permissions (with MCP condition)
aws iam put-role-policy \
  --role-name aws-mcp-gateway-debug \
  --policy-name mcp-debug-exec \
  --policy-document file://policy-debug-exec.json
```

---

### Deny All MCP Access (SCP / Emergency Lockout)

Use this as a Service Control Policy (SCP) to completely block all MCP-originated actions across an account.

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

## Security Considerations

### Shared IAM Role

All users who authenticate via OIDC share the same IAM role attached to the gateway runtime. The gateway does not perform per-user IAM authorization — OIDC authentication determines *who can access the gateway*, but IAM controls *what the gateway can do on their behalf*.

This means:
- Every authenticated user inherits the full permissions of the gateway's IAM role
- If you need per-user permission boundaries, deploy separate gateway instances with separate roles, or restrict who can authenticate via OIDC (`ALLOWED_EMAILS`, `ALLOWED_DOMAINS` in idproxy)

### Federated IAM Mode (`IAM_MODE=federated`)

In federated mode, each authenticated user gets **individual temporary AWS credentials** via `AssumeRoleWithWebIdentity`. The user's OIDC ID Token is passed to STS, which issues session-specific credentials for the `FEDERATED_ROLE_ARN`.

**Benefits:**
- Per-user CloudTrail attribution: each user's API calls appear under their own session (`gw-<oidc_sub>`)
- No credential sharing between users
- Automatic expiry tied to OIDC ID Token lifetime (~1 hour)

**Setup requirements:**
1. Register the OIDC provider (e.g., Entra ID) as an IAM Identity Provider
2. Create `FEDERATED_ROLE_ARN` with a trust policy allowing `sts:AssumeRoleWithWebIdentity`
3. Set `IAM_MODE=federated` and `FEDERATED_ROLE_ARN`

See [Lambda Deployment Example](examples/lambda/README.md#federated-iam-mode-setup) for step-by-step instructions.

### Federated + Cross-Account Access (`IAM_MODE=federated` + `ASSUME_ROLE_ARN`)

Combine federated mode with `ASSUME_ROLE_ARN` for role chaining:

```
OIDC User → FEDERATED_ROLE_ARN (account A, per-user session) → ASSUME_ROLE_ARN (account B)
```

This allows per-user CloudTrail attribution while accessing resources in a different AWS account.

**Credential chain:**
| Step | Operation | Result |
|------|-----------|--------|
| 1 | OIDC ID Token → `AssumeRoleWithWebIdentity` | Federated credentials (session: `gw-<sub>`) |
| 2 | Federated credentials → `AssumeRole` | Target role credentials (session: `gw-<sub>-chain`) |

> ⚠️ **AWS role chaining limit**: Maximum session duration is capped at **1 hour**, regardless of the individual role's `MaxSessionDuration` setting.

### IAM Mode Comparison

| Mode | Credentials | CloudTrail Attribution | Cross-Account |
|------|------------|----------------------|---------------|
| `shared` (default) | Shared Lambda execution role | Gateway role only | Via `ASSUME_ROLE_ARN` (all users share) |
| `federated` | Per-user via OIDC token | Per-user (`gw-<sub>`) | No |
| `federated` + `ASSUME_ROLE_ARN` | Per-user chain | Per-user (`gw-<sub>`) | Yes |

### Audit Traceability

CloudTrail records downstream AWS API calls under the **gateway's IAM role**, not the individual user. You cannot distinguish *which user* triggered a specific AWS API call from CloudTrail alone.

The strategy is to correlate **gateway access logs** (who called the gateway, with OIDC identity) against **CloudTrail / execution logs** (what AWS actions happened) by timestamp.

**With `IAM_MODE=federated`**, CloudTrail records each user's calls directly under their own assumed-role session:

```
arn:aws:sts::<ACCOUNT_ID>:assumed-role/<FEDERATED_ROLE>/gw-<oidc_sub>
```

No timestamp correlation is needed — you can filter CloudTrail by session name (`gw-<oidc_sub>`) to see exactly which user performed which AWS actions.

---

#### 1. Enable CloudTrail (if not already active)

```bash
# Create an S3 bucket for CloudTrail logs
aws s3 mb s3://my-cloudtrail-logs-$(aws sts get-caller-identity --query Account --output text) \
  --region ap-northeast-1

# Enable CloudTrail in all regions
aws cloudtrail create-trail \
  --name aws-mcp-gateway-trail \
  --s3-bucket-name my-cloudtrail-logs-$(aws sts get-caller-identity --query Account --output text) \
  --is-multi-region-trail \
  --include-global-service-events

aws cloudtrail start-logging --name aws-mcp-gateway-trail
```

---

#### 2. Gateway Access Logging (OIDC Identity per Request)

`aws-mcp-gateway` logs the authenticated user's email and OIDC `sub` on every request in JSON format (via `log/slog`). No additional setup is required — just route stdout to your log aggregator (CloudWatch Logs agent, Fluent Bit, etc.).

Example log line:
```json
{"time":"2026-01-01T10:00:00Z","level":"INFO","msg":"request","method":"POST","path":"/mcp","user_email":"user@example.com","user_sub":"abc123","remote_addr":"10.0.0.1:12345"}
```

To query gateway logs from CloudWatch Logs (assuming stdout → CloudWatch Logs):

```bash
# Find all requests from a specific user in the last hour
START=$(date -u -d '1 hour ago' +%s 2>/dev/null || date -u -v-1H +%s)  # Linux / macOS
END=$(date -u +%s)

QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ecs/aws-mcp-gateway \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, user_email, method, path | filter user_email = "user@example.com" | sort @timestamp desc' \
  --query 'queryId' --output text)

# Poll until complete
while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

---

#### 3. SSM Run Command — Enable Output Logging (Pattern 4)

> **Note:** `ssm:SendCommand` (Run Command) and `ssm:StartSession` (Session Manager) are different features with separate log destinations.

For `ssm:SendCommand`, direct output to CloudWatch Logs per invocation:

```bash
aws logs create-log-group --log-group-name /aws/ssm/run-command

# Pass log configuration when running a command
aws ssm send-command \
  --instance-ids i-xxxxxxxxxxxxxxxxx \
  --document-name "AWS-RunShellScript" \
  --parameters '{"commands":["your-command"]}' \
  --cloud-watch-output-config '{"CloudWatchOutputEnabled":true,"CloudWatchLogGroupName":"/aws/ssm/run-command"}'
```

---

#### 4. ECS Exec — Enable Logging (Pattern 4)

ECS Exec audit logs require `executeCommandConfiguration` at the **cluster** level, not the task definition:

```bash
aws logs create-log-group --log-group-name /aws/ecs/exec-logs

# Configure ECS Exec logging at cluster level
aws ecs update-cluster \
  --cluster my-cluster \
  --configuration "executeCommandConfiguration={logging=OVERRIDE,logConfiguration={cloudWatchLogGroupName=/aws/ecs/exec-logs,cloudWatchEncryptionEnabled=false}}"

# Enable execute-command on the service
aws ecs update-service \
  --cluster my-cluster \
  --service my-service \
  --enable-execute-command
```

---

#### 5. Query Logs — Sample Commands

**Query gateway access logs to find a user's activity:**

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

**Find AWS API calls from the gateway role in CloudTrail:**

> **Note:** ECS/Lambda assumed-role calls are recorded with a session name like `i-xxxxxxxx` or a task ID, not the IAM role name. Filter by the role ARN in `userIdentity.sessionContext.sessionIssuer.arn` for reliable results.

```bash
# Reliable: filter by role ARN from raw CloudTrail JSON
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \
  --start-time 2026-01-01T10:00:00Z \
  --end-time 2026-01-01T10:05:00Z \
  --output json | jq '.Events[].CloudTrailEvent | fromjson |
    select(.userIdentity.sessionContext.sessionIssuer.arn | contains("aws-mcp-gateway")) |
    {time: .eventTime, action: .eventName, resource: .resources}'
```

**Query SSM Run Command output logs:**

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

**Query ECS Exec logs:**

```bash
QUERY_ID=$(aws logs start-query \
  --log-group-name /aws/ecs/exec-logs \
  --start-time $START --end-time $END \
  --query-string 'fields @timestamp, @logStream, @message | sort @timestamp desc | limit 50' \
  --query 'queryId' --output text)

while [ "$(aws logs get-query-results --query-id $QUERY_ID --query 'status' --output text)" = "Running" ]; do sleep 2; done
aws logs get-query-results --query-id $QUERY_ID --output json
```

**Correlate gateway user identity with CloudTrail:**

```bash
# Step 1: Find the time window from gateway logs (user_email → timestamp)
# Step 2: Query CloudTrail for that window filtered by gateway role ARN
aws cloudtrail lookup-events \
  --start-time 2026-01-01T10:00:00Z \
  --end-time 2026-01-01T10:05:00Z \
  --output json | jq '.Events[].CloudTrailEvent | fromjson |
    select(.userIdentity.sessionContext.sessionIssuer.arn | contains("aws-mcp-gateway")) |
    {time: .eventTime, action: .eventName, ip: .sourceIPAddress}'
```

## Quick Start

```bash
export EXTERNAL_URL=http://localhost:8080
export OIDC_ISSUER=https://login.microsoftonline.com/{tenant-id}/v2.0
export OIDC_CLIENT_ID=your-client-id
export OIDC_CLIENT_SECRET=your-client-secret
export COOKIE_SECRET=$(openssl rand -hex 32)
export SIGNING_KEY_HEX=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER 2>/dev/null | xxd -p -c 0)

aws-mcp-gateway
```

### MCP Client Configuration (Claude Code)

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

## Account Switching: `aws_profile` (Recommended)

The recommended way to let a single MCP client switch between AWS accounts/roles is the `aws_profile` argument, enabled by pointing `AWS_PROFILE_CONFIG_S3` at a JSON configuration document in S3. Compared to path-based AssumeRole routing below, it lets one client connection call multiple accounts per-tool-call instead of pinning the whole connection to one account/role via the URL path, and it enforces per-user authorization on the gateway side.

This is an **opt-in** feature: setting `AWS_PROFILE_CONFIG_S3` makes `aws_profile` a **required** argument on every tool it applies to (see `tools` in the config document below) — existing clients that don't send it will start getting an error until updated. Leave `AWS_PROFILE_CONFIG_S3` unset and nothing changes (full backward compatibility).

> **BREAKING CHANGE (v2.0.0):** The previous three-environment-variable configuration (`AWS_PROFILES`, `AWS_PROFILE_USERS`, `AWS_PROFILE_TOOLS`) has been removed to support 100+ profiles without hitting the Lambda environment variable size limit (4KB). These variables are now silently ignored — no error is raised — on this version. Configure the feature via `AWS_PROFILE_CONFIG_S3` instead.

### How it works

1. Admin publishes a single JSON configuration document (`profiles` + `users` + `tools`, see schema below) to S3 and points `AWS_PROFILE_CONFIG_S3` at it.
2. On cold start, the gateway fetches and validates the document. A missing, malformed, or invalid document causes the gateway to fail to start (fail-closed). Config changes only take effect on the next cold start (e.g. Lambda execution environment recreation) — an already-running instance keeps its loaded config.
3. `tools/list` responses get an `aws_profile` enum property injected into the `inputSchema` of the tools it applies to, as a UX hint for the client (not itself an authorization boundary).
4. On `tools/call`, the gateway extracts `aws_profile` from `arguments`, authorizes the caller against the document's `users` map, calls STS `AssumeRole` with the profile's `role_arn` (always from the gateway's own runtime credentials, regardless of `IAM_MODE`), strips `aws_profile` from `arguments`, and forwards the request signed with the assumed role's credentials.

### Environment variables

| Variable | Description |
|----------|-------------|
| `AWS_PROFILE_CONFIG_S3` | `s3://<bucket>/<key>[?versionId=<id>]`. The sole entry point for this feature. Setting it enables `aws_profile`; leaving it unset disables the feature entirely (opt-in). A malformed URI, a fetch failure, or an invalid document causes the gateway to fail to start (fail-closed). |
| `AWS_PROFILE_CONFIG_S3_REGION` | Region used to fetch the config object. Resolution order: this variable → `AWS_REGION` (Lambda execution region) → `AWS_MCP_REGION`. |
| `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` | 12-digit AWS account ID. If set, passed as `ExpectedBucketOwner` on the S3 `GetObject` call to guard against pointing at the wrong bucket or a bucket takeover. An invalid (non-12-digit) value causes the gateway to fail to start. |

### Configuration document schema

The S3 object is a single JSON document:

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

| Field | Required | Description |
|---|---|---|
| `profiles` | **Yes** (non-empty) | Profile name → `{"role_arn": string, "account_id": string, "external_id"?: string, "description"?: string}`. `role_arn` must be a strict IAM role ARN (`arn:<partition>:iam::<12-digit-account>:role/<path>`, no wildcards); its account must match `account_id`, or the gateway fails to start. |
| `users` | No (defaults to deny-all) | Key → allowed profile name list. Keys are either `"sub:<subject>"`, a plain email (matched case-insensitively), or `"*"` as the default for unmatched users. `sub:` keys take priority over email keys; a user with either an explicit `sub:` or email entry does **not** also get the `"*"` list merged in. Any profile name referenced here must exist in `profiles`, or the gateway fails to start. Omitting `users` (or matching no key) means zero profiles for everyone (deny by default). |
| `tools` | No (defaults to all tools) | Array of tool names that get the `aws_profile` schema injection and required-argument enforcement. Omit to target all tools; an explicit empty array (`[]`) is rejected as a startup error. |

### Fetch behavior

- `GetObject` uses a 10-second timeout and the AWS SDK's standard retry policy (up to 3 attempts).
- The object is capped at 1 MiB; larger objects are rejected.
- Pin to a specific S3 object version with `?versionId=<id>` in `AWS_PROFILE_CONFIG_S3`.
- Config is loaded once per cold start — publishing a new version of the document has no effect on already-running instances.

### Security recommendations

- Enable versioning on the S3 bucket so you can pin to or roll back to a known-good `versionId`.
- Restrict which IAM principals can write to the config object with a bucket policy, e.g.:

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

- Set `AWS_PROFILE_CONFIG_S3_BUCKET_OWNER` to guard against a misconfigured bucket name or a bucket takeover.
- Preflight-validate the document before uploading, e.g.:

```bash
jq empty profile-config.json  # syntax check
AWS_PROFILE_CONFIG_S3=s3://your-config-bucket/profile-config.json go run . # verify the gateway starts against a staged copy
```

- S3 Object Lock is optional, not required.

### Errors and behavior notes

- Errors are returned as JSON-RPC errors on HTTP 200 (`-32602` for missing/unknown/forbidden profile, `-32000` for AssumeRole failure). An unknown profile and a profile the user isn't authorized for return the **same error message** — the gateway does not reveal which profiles exist.
- If `aws_profile` is enabled, `tasks/*` methods are rejected outright (no async-task binding for profile credentials yet).
- The GET SSE stream never carries `aws_profile` credentials — only per-request `tools/call` over POST is covered. Binding a profile to an `Mcp-Session-Id` for the life of a session is a possible future extension, not implemented today.
- Authorization is keyed by the caller's identity from your IdP (email/sub) as verified by the auth layer in front of the gateway (see [Security Considerations](#security-considerations)); it does not re-verify identity itself.
- Audit logs record `profile_call_accepted` / `profile_call_denied` / `profile_assume_role_failed` / `profile_call_upstream_status` events (see [Audit Traceability](#audit-traceability)).
- **Known limitation:** with 100+ profiles, the injected `aws_profile` enum on `tools/list` grows proportionally to the number of profiles. This is tracked separately and is independent of the S3-based config loading described here.

See [`docs/specs/aws-profile-ux-spec.md`](docs/specs/aws-profile-ux-spec.md) for the full design (trust model, fail-closed rules, caching, etc).

## Multi-Account AssumeRole Routing

Path-based AssumeRole routing remains supported for backward compatibility and for use cases where a URL-level account/role binding per connection is preferred. The gateway supports routing requests to multiple AWS accounts via path-based AssumeRole:

```
/mcp/assumerole/accounts/{account_id}/rolename/{role_name}
```

### How it works

1. The gateway extracts `account_id` and `role_name` from the URL path
2. Validates both parameters (account_id: 12 digits; role_name: IAM naming rules)
3. Checks against the allowlist (`ASSUMEROLE_ALLOWED_ACCOUNTS`, `ASSUMEROLE_ALLOWED_ROLE_NAMES`)
4. Calls STS `AssumeRole` to get temporary credentials
5. Proxies the request to AWS MCP Server with SigV4 signing

### Required environment variables

| Variable | Description |
|----------|-------------|
| `ASSUMEROLE_ALLOWED_ACCOUNTS` | Comma-separated list of allowed AWS account IDs (12 digits each) |
| `ASSUMEROLE_ALLOWED_ROLE_NAMES` | Comma-separated list of allowed IAM role names |

### IAM requirements

The gateway's execution role needs `sts:AssumeRole` permission on each target role:

```json
{
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::TARGET_ACCOUNT_ID:role/ROLE_NAME"
}
```

Each target role needs a trust policy allowing the gateway's role:

```json
{
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::GATEWAY_ACCOUNT_ID:role/GATEWAY_ROLE"
  },
  "Action": "sts:AssumeRole"
}
```

### MCP client configuration example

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

### Security notes

- `deny by default`: requests to unlisted accounts/roles return 403
- Credentials are cached per `(account_id, role_name, user_subject)` with configurable TTL
- The OIDC user's `sub` is embedded in the STS session name for CloudTrail auditability

### Interaction with IAM_MODE and ASSUME_ROLE_ARN

The `/mcp/assumerole/` endpoint **always uses the gateway's runtime credentials** (Lambda execution role, ECS task role, EC2 instance profile, etc.) to call `sts:AssumeRole`, regardless of `IAM_MODE`.

- **`IAM_MODE=federated`**: The existing `/mcp` endpoint uses per-user OIDC ID Tokens for `AssumeRoleWithWebIdentity`. The `/mcp/assumerole/` endpoint does **not** use the ID Token — it calls `AssumeRole` from the runtime role. OIDC authentication (gateway login) is still required, but AWS credential isolation is handled by the allowlist and the runtime role's `sts:AssumeRole` permissions, not by per-user OIDC credentials.
- **`ASSUME_ROLE_ARN`**: This variable configures an intermediate role for the `/mcp` endpoint only. The `/mcp/assumerole/` endpoint ignores `ASSUME_ROLE_ARN` and assumes the target role directly from the runtime role.

## Per-Account Isolation

Deploy one instance per AWS account, each with its own IAM role:

```
aws-mcp-gateway-prod    → IAM role for production account
aws-mcp-gateway-staging → IAM role for staging account
aws-mcp-gateway-sandbox → IAM role for sandbox account
```

## License

MIT
