package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// mockS3Getter は s3ObjectGetter のテスト用モック。
type mockS3Getter struct {
	gotInput *s3.GetObjectInput
	gotCtx   context.Context
	output   *s3.GetObjectOutput
	err      error
}

func (m *mockS3Getter) GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	m.gotCtx = ctx
	m.gotInput = params
	if m.err != nil {
		return nil, m.err
	}
	return m.output, nil
}

func TestFetchProfileConfigFromS3(t *testing.T) {
	t.Run("正常取得", func(t *testing.T) {
		body := []byte(`{"profiles":{}}`)
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))},
		}
		got, err := fetchProfileConfigFromS3(context.Background(), mock, s3FetchSpec{Bucket: "bkt", Key: "k"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != string(body) {
			t.Fatalf("got %q, want %q", got, body)
		}
	})

	t.Run("VersionID/ExpectedBucketOwner が設定される", func(t *testing.T) {
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(nil))},
		}
		spec := s3FetchSpec{Bucket: "bkt", Key: "k", VersionID: "v1", ExpectedBucketOwner: "111111111111"}
		if _, err := fetchProfileConfigFromS3(context.Background(), mock, spec); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mock.gotInput.VersionId == nil || *mock.gotInput.VersionId != "v1" {
			t.Fatalf("VersionId = %v, want %q", mock.gotInput.VersionId, "v1")
		}
		if mock.gotInput.ExpectedBucketOwner == nil || *mock.gotInput.ExpectedBucketOwner != "111111111111" {
			t.Fatalf("ExpectedBucketOwner = %v, want %q", mock.gotInput.ExpectedBucketOwner, "111111111111")
		}
		if mock.gotInput.Bucket == nil || *mock.gotInput.Bucket != "bkt" {
			t.Fatalf("Bucket = %v, want %q", mock.gotInput.Bucket, "bkt")
		}
		if mock.gotInput.Key == nil || *mock.gotInput.Key != "k" {
			t.Fatalf("Key = %v, want %q", mock.gotInput.Key, "k")
		}
	})

	t.Run("VersionID/ExpectedBucketOwner 未設定は nil", func(t *testing.T) {
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(nil))},
		}
		spec := s3FetchSpec{Bucket: "bkt", Key: "k"}
		if _, err := fetchProfileConfigFromS3(context.Background(), mock, spec); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mock.gotInput.VersionId != nil {
			t.Fatalf("VersionId = %v, want nil", *mock.gotInput.VersionId)
		}
		if mock.gotInput.ExpectedBucketOwner != nil {
			t.Fatalf("ExpectedBucketOwner = %v, want nil", *mock.gotInput.ExpectedBucketOwner)
		}
	})

	t.Run("GetObject エラーは wrap される", func(t *testing.T) {
		mock := &mockS3Getter{err: errors.New("boom")}
		_, err := fetchProfileConfigFromS3(context.Background(), mock, s3FetchSpec{Bucket: "bkt", Key: "k"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "s3://bkt/k") || !errors.Is(err, mock.err) {
			t.Fatalf("error = %v, want wrapped error containing s3://bkt/k", err)
		}
	})

	t.Run("ちょうど1MiBは成功", func(t *testing.T) {
		body := bytes.Repeat([]byte("a"), maxProfileConfigBytes)
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))},
		}
		got, err := fetchProfileConfigFromS3(context.Background(), mock, s3FetchSpec{Bucket: "bkt", Key: "k"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != maxProfileConfigBytes {
			t.Fatalf("len(got) = %d, want %d", len(got), maxProfileConfigBytes)
		}
	})

	t.Run("1MiB+1バイトはサイズ超過エラー", func(t *testing.T) {
		body := bytes.Repeat([]byte("a"), maxProfileConfigBytes+1)
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))},
		}
		_, err := fetchProfileConfigFromS3(context.Background(), mock, s3FetchSpec{Bucket: "bkt", Key: "k"})
		if err == nil {
			t.Fatal("expected size limit error, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds size limit") {
			t.Fatalf("error = %v, want size limit error", err)
		}
	})

	t.Run("ctx にタイムアウト Deadline が設定される", func(t *testing.T) {
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(nil))},
		}
		if _, err := fetchProfileConfigFromS3(context.Background(), mock, s3FetchSpec{Bucket: "bkt", Key: "k"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := mock.gotCtx.Deadline(); !ok {
			t.Fatal("expected ctx to have a deadline set")
		}
	})
}

// resolveClientRec は resolveProfileConfig 用フェイク newClient の呼び出し記録。
type resolveClientRec struct {
	called    int
	gotRegion string
	mock      *mockS3Getter
}

// newFakeClientFactory は resolveProfileConfig に渡す newClient のフェイクを生成する。
// clientErr が非 nil なら生成失敗を、getObjErr が非 nil なら GetObject 失敗を模倣する。
func newFakeClientFactory(rec *resolveClientRec, body []byte, clientErr, getObjErr error) func(context.Context, string) (s3ObjectGetter, error) {
	return func(_ context.Context, region string) (s3ObjectGetter, error) {
		rec.called++
		rec.gotRegion = region
		if clientErr != nil {
			return nil, clientErr
		}
		mock := &mockS3Getter{
			output: &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))},
			err:    getObjErr,
		}
		rec.mock = mock
		return mock, nil
	}
}

func fakeGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveProfileConfig(t *testing.T) {
	const validDoc = `{"profiles":{"prod":{"role_arn":"arn:aws:iam::111111111111:role/app","account_id":"111111111111"}}}`

	// 旧 3 env（廃止済み）を模した値。resolveProfileConfig はこれらを一切参照しないことを検証する。
	legacyEnv := map[string]string{
		"AWS_PROFILES":      validDoc,
		"AWS_PROFILE_USERS": `{"*":["prod"]}`,
		"AWS_PROFILE_TOOLS": "foo,bar",
	}

	t.Run("全env空でEnabled=false・newClient未呼出", func(t *testing.T) {
		var rec resolveClientRec
		cfg, err := resolveProfileConfig(context.Background(), fakeGetenv(map[string]string{}), newFakeClientFactory(&rec, nil, nil, nil), "us-east-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Enabled {
			t.Fatal("Enabled = true, want false")
		}
		if rec.called != 0 {
			t.Fatalf("newClient called %d times, want 0", rec.called)
		}
	})

	t.Run("旧envのみ設定でも無視されEnabled=false・newClient未呼出", func(t *testing.T) {
		var rec resolveClientRec
		cfg, err := resolveProfileConfig(context.Background(), fakeGetenv(legacyEnv), newFakeClientFactory(&rec, nil, nil, nil), "us-east-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Enabled {
			t.Fatal("legacy env must be ignored: Enabled = true, want false")
		}
		if rec.called != 0 {
			t.Fatalf("newClient called %d times, want 0 (legacy env must not trigger S3)", rec.called)
		}
	})

	t.Run("AWS_PROFILE_CONFIG_S3設定でEnabled=true", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json"}
		cfg, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.Enabled {
			t.Fatal("Enabled = false, want true")
		}
		if len(cfg.Profiles) != 1 {
			t.Fatalf("len(Profiles) = %d, want 1", len(cfg.Profiles))
		}
		if rec.called != 1 {
			t.Fatalf("newClient called %d times, want 1", rec.called)
		}
	})

	t.Run("BUCKET_OWNER設定時ExpectedBucketOwnerがfetchに渡る", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{
			"AWS_PROFILE_CONFIG_S3":              "s3://bkt/config.json",
			"AWS_PROFILE_CONFIG_S3_BUCKET_OWNER": "222222222222",
		}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rec.mock == nil || rec.mock.gotInput == nil {
			t.Fatal("expected GetObject to be called")
		}
		if rec.mock.gotInput.ExpectedBucketOwner == nil || *rec.mock.gotInput.ExpectedBucketOwner != "222222222222" {
			t.Fatalf("ExpectedBucketOwner = %v, want 222222222222", rec.mock.gotInput.ExpectedBucketOwner)
		}
	})

	t.Run("URI不正でerr", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://invalid"}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, nil, nil, nil), "us-east-1"); err == nil {
			t.Fatal("expected error for invalid URI, got nil")
		}
		if rec.called != 0 {
			t.Fatalf("newClient called %d times, want 0 (parse must fail first)", rec.called)
		}
	})

	t.Run("newClientエラーでerr", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json"}
		clientErr := errors.New("client boom")
		_, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, nil, clientErr, nil), "us-east-1")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, clientErr) {
			t.Fatalf("error = %v, want wrapping %v", err, clientErr)
		}
	})

	t.Run("fetchエラーでerr", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json"}
		getObjErr := errors.New("get boom")
		_, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, nil, nil, getObjErr), "us-east-1")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, getObjErr) {
			t.Fatalf("error = %v, want wrapping %v", err, getObjErr)
		}
	})

	t.Run("doc不正でerr", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json"}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte("not json"), nil, nil), "us-east-1"); err == nil {
			t.Fatal("expected error for malformed doc, got nil")
		}
	})

	t.Run("BUCKET_OWNER不正(11桁)でerr・newClient未呼出", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{
			"AWS_PROFILE_CONFIG_S3":              "s3://bkt/config.json",
			"AWS_PROFILE_CONFIG_S3_BUCKET_OWNER": "11111111111",
		}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1"); err == nil {
			t.Fatal("expected error for 11-digit bucket owner, got nil")
		}
		if rec.called != 0 {
			t.Fatalf("newClient called %d times, want 0 (owner validated before newClient)", rec.called)
		}
	})

	t.Run("region解決: AWS_PROFILE_CONFIG_S3_REGION優先", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{
			"AWS_PROFILE_CONFIG_S3":        "s3://bkt/config.json",
			"AWS_PROFILE_CONFIG_S3_REGION": "eu-west-1",
			"AWS_REGION":                   "ap-northeast-1",
		}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rec.gotRegion != "eu-west-1" {
			t.Fatalf("region = %q, want eu-west-1", rec.gotRegion)
		}
	})

	t.Run("region解決: AWS_REGIONへフォールバック", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{
			"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json",
			"AWS_REGION":            "ap-northeast-1",
		}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rec.gotRegion != "ap-northeast-1" {
			t.Fatalf("region = %q, want ap-northeast-1", rec.gotRegion)
		}
	})

	t.Run("region解決: mcpRegionへフォールバック", func(t *testing.T) {
		var rec resolveClientRec
		env := map[string]string{"AWS_PROFILE_CONFIG_S3": "s3://bkt/config.json"}
		if _, err := resolveProfileConfig(context.Background(), fakeGetenv(env), newFakeClientFactory(&rec, []byte(validDoc), nil, nil), "us-east-1"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rec.gotRegion != "us-east-1" {
			t.Fatalf("region = %q, want us-east-1 (mcpRegion)", rec.gotRegion)
		}
	})
}
