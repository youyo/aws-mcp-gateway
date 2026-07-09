// s3fetch.go: AWS_PROFILE_CONFIG_S3 が指す S3 オブジェクトを取得する層。
// リトライは呼び出し側の SDK config（WithRetryMaxAttempts）に委ねる。
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// maxProfileConfigBytes は設定ドキュメントの最大許容サイズ（1 MiB）。
const maxProfileConfigBytes = 1 << 20

// profileConfigFetchTimeout は S3 GetObject 呼び出しのタイムアウト。
const profileConfigFetchTimeout = 10 * time.Second

// s3ObjectGetter は s3.Client のうち fetchProfileConfigFromS3 が必要とする最小インターフェース。
type s3ObjectGetter interface {
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// s3FetchSpec は取得対象の S3 オブジェクトを指定する。
// VersionID/ExpectedBucketOwner は空文字列なら GetObjectInput に反映しない。
type s3FetchSpec struct {
	Bucket, Key, VersionID, ExpectedBucketOwner string
}

// fetchProfileConfigFromS3 は spec が指す S3 オブジェクトを取得し、そのバイト列を返す。
// maxProfileConfigBytes を超えるオブジェクトはエラーとする。
func fetchProfileConfigFromS3(ctx context.Context, client s3ObjectGetter, spec s3FetchSpec) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, profileConfigFetchTimeout)
	defer cancel()

	input := &s3.GetObjectInput{
		Bucket: aws.String(spec.Bucket),
		Key:    aws.String(spec.Key),
	}
	if spec.VersionID != "" {
		input.VersionId = aws.String(spec.VersionID)
	}
	if spec.ExpectedBucketOwner != "" {
		input.ExpectedBucketOwner = aws.String(spec.ExpectedBucketOwner)
	}

	output, err := client.GetObject(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch profile config from s3://%s/%s: %w", spec.Bucket, spec.Key, err)
	}
	defer output.Body.Close()

	body, err := io.ReadAll(io.LimitReader(output.Body, maxProfileConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read profile config from s3://%s/%s: %w", spec.Bucket, spec.Key, err)
	}
	if len(body) > maxProfileConfigBytes {
		return nil, fmt.Errorf("profile config s3://%s/%s exceeds size limit (%d bytes)", spec.Bucket, spec.Key, maxProfileConfigBytes)
	}
	return body, nil
}

// bucketOwnerPattern は AWS_PROFILE_CONFIG_S3_BUCKET_OWNER（12 桁の AWS アカウント ID）を検証する。
var bucketOwnerPattern = regexp.MustCompile(`^\d{12}$`)

// resolveProfileConfig は起動時に aws_profile 機能の設定を解決する。
// 唯一の入力は AWS_PROFILE_CONFIG_S3（s3://<bucket>/<key>[?versionId=...]）。
// 未設定なら Enabled=false の空 profileConfig を返し、S3 クライアントは生成しない（オプトイン）。
// 旧方式の 3 つの環境変数（profiles/users/tools を個別指定していたもの）は完全に廃止されており一切参照しない。
// 設定に不備がある場合はエラーを返し、呼び出し側で起動失敗（fail-closed）にする。
func resolveProfileConfig(
	ctx context.Context,
	getenv func(string) string,
	newClient func(ctx context.Context, region string) (s3ObjectGetter, error),
	mcpRegion string,
) (profileConfig, error) {
	s3URI := strings.TrimSpace(getenv("AWS_PROFILE_CONFIG_S3"))
	if s3URI == "" {
		return profileConfig{}, nil
	}

	bucket, key, versionID, err := parseS3URI(s3URI)
	if err != nil {
		return profileConfig{}, err
	}

	region := strings.TrimSpace(getenv("AWS_PROFILE_CONFIG_S3_REGION"))
	if region == "" {
		region = strings.TrimSpace(getenv("AWS_REGION"))
	}
	if region == "" {
		region = mcpRegion
	}

	ownerVal := strings.TrimSpace(getenv("AWS_PROFILE_CONFIG_S3_BUCKET_OWNER"))
	if ownerVal != "" && !bucketOwnerPattern.MatchString(ownerVal) {
		return profileConfig{}, fmt.Errorf("invalid AWS_PROFILE_CONFIG_S3_BUCKET_OWNER (must be 12-digit AWS account id): %q", ownerVal)
	}

	client, err := newClient(ctx, region)
	if err != nil {
		return profileConfig{}, err
	}

	doc, err := fetchProfileConfigFromS3(ctx, client, s3FetchSpec{
		Bucket:              bucket,
		Key:                 key,
		VersionID:           versionID,
		ExpectedBucketOwner: ownerVal,
	})
	if err != nil {
		return profileConfig{}, err
	}

	cfg, err := loadProfileConfigFromDocument(doc)
	if err != nil {
		return profileConfig{}, err
	}
	slog.Info("aws_profile config loaded from S3", "uri", s3URI)
	return cfg, nil
}

// newS3ProfileConfigClient は resolveProfileConfig 本番用の S3 クライアントファクトリ。
func newS3ProfileConfigClient(ctx context.Context, region string) (s3ObjectGetter, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region), config.WithRetryMaxAttempts(3))
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg), nil
}
