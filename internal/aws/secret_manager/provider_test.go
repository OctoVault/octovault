package awssm

import (
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/extsrc/ttlcache"

	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	dto "github.com/prometheus/client_model/go"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/aws/awstest"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// ---- 테스트용 HTTP 클라이언트 ----

type getSecretReq struct {
	SecretId *string `json:"SecretId"`
}

type fakeHTTPClient struct {
	// 호출 카운터(캐시 동작 검증용)
	calls int32
	// name -> 응답 생성자
	handlers map[string]func(secretID string) *http.Response
	// 기본 핸들러 (매치 안 될 때)
	defaultHandler func(secretID string) *http.Response
}

func (f *fakeHTTPClient) Do(req *http.Request) (*http.Response, error) {
	atomic.AddInt32(&f.calls, 1)

	// AWS Secrets Manager는 X-Amz-Target으로 API를 구분합니다.
	if req.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" {
		return httpResponse(400, map[string]string{
			"x-amzn-errortype": "InvalidRequestException",
		}, map[string]any{
			"__type":  "InvalidRequestException",
			"message": "unsupported target",
		}), nil
	}

	// 요청 body에서 SecretId 추출
	body, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	var in getSecretReq
	_ = json.Unmarshal(body, &in)
	secretID := ""
	if in.SecretId != nil {
		secretID = *in.SecretId
	}

	// name별 핸들러 선택
	if h, ok := f.handlers[secretID]; ok {
		return h(secretID), nil
	}
	if f.defaultHandler != nil {
		return f.defaultHandler(secretID), nil
	}
	return httpResponse(404, map[string]string{
		"x-amzn-errortype": "ResourceNotFoundException",
	}, map[string]any{
		"__type":  "ResourceNotFoundException",
		"message": fmt.Sprintf("secret %q not found", secretID),
	}), nil
}

func httpResponse(status int, headers map[string]string, body any) *http.Response {
	var b []byte
	switch v := body.(type) {
	case []byte:
		b = v
	default:
		b, _ = json.Marshal(v)
	}
	resp := &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
	for k, v := range headers {
		resp.Header.Set(k, v)
	}
	// smithy는 대소문자 무시하지만 안전하게 둘 다 셋업
	if _, ok := headers["x-amzn-ErrorType"]; ok {
		resp.Header.Set("x-amzn-errortype", headers["x-amzn-ErrorType"])
	}
	if _, ok := headers["x-amzn-errortype"]; ok {
		resp.Header.Set("x-amzn-ErrorType", headers["x-amzn-errortype"])
	}
	return resp
}

// 테스트용 Provider 생성 (실제 AWS 통신 없음). 운영과 같은 New 로 만든다.
func newTestProvider(t *testing.T, fh *fakeHTTPClient, cache ttlcache.Config) *Provider {
	t.Helper()

	cfg := aws.Config{
		Region: "us-east-1",
		// 익명 자격증명 (네트워크 호출 안 함)
		Credentials: aws.AnonymousCredentials{},
		// 우리가 만든 가짜 HTTP 클라이언트 주입
		HTTPClient: fh,
		// 엔드포인트도 임의로 고정
		BaseEndpoint: aws.String("https://example.com"),
	}

	return New(cfg, cache)
}

// ---- 테스트들 ----

func TestGetSecret_String_CacheAndMeta(t *testing.T) {
	fh := &fakeHTTPClient{
		handlers: map[string]func(string) *http.Response{
			"my/secret": func(_ string) *http.Response {
				return httpResponse(200, nil, map[string]any{
					"ARN":           "arn:aws:secretsmanager:us-east-1:123456789012:secret:my/secret",
					"Name":          "my/secret",
					"SecretString":  `{"hello":"world","foo":{"bar":"hierarchy"}}`,
					"VersionId":     "v-123",
					"VersionStages": []string{"AWSCURRENT"},
				})
			},
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	// 첫 호출: 네트워크(가짜) 사용
	val, meta, err := p.GetSecret(context.Background(), "my/secret")
	if err != nil {
		t.Fatalf("GetSecret failed: %v", err)
	}
	if got, want := string(val), `{"hello":"world","foo":{"bar":"hierarchy"}}`; got != want {
		t.Fatalf("value mismatch: got %s want %s", got, want)
	}
	if meta.VersionID != "v-123" {
		t.Fatalf("VersionID got %s", meta.VersionID)
	}
	if len(meta.VersionStages) != 1 || meta.VersionStages[0] != "AWSCURRENT" {
		t.Fatalf("VersionStages got %v", meta.VersionStages)
	}

	// 두 번째 호출: 캐시 적중 → HTTP 호출은 1회여야 함
	_, _, err = p.GetSecret(context.Background(), "my/secret")
	if err != nil {
		t.Fatalf("GetSecret(2) failed: %v", err)
	}
	if calls := atomic.LoadInt32(&fh.calls); calls != 1 {
		t.Fatalf("expected 1 http call, got %d", calls)
	}
}

// 캐시가 가진 VersionStages 를 호출자가 고쳐도 다음 호출자에게 보이지 않는다.
func TestGetSecret_ReturnsCopies(t *testing.T) {
	fh := &fakeHTTPClient{
		handlers: map[string]func(string) *http.Response{
			"s": func(_ string) *http.Response {
				return httpResponse(200, nil, map[string]any{
					"Name": "s", "SecretString": "v", "VersionId": "v1", "VersionStages": []string{"AWSCURRENT"},
				})
			},
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	val, meta, err := p.GetSecret(context.Background(), "s")
	require.NoError(t, err)
	val[0] = 'X'
	meta.VersionStages[0] = "CHANGED"

	val, meta, err = p.GetSecret(context.Background(), "s")
	require.NoError(t, err)
	require.Equal(t, "v", string(val))
	require.Equal(t, []string{"AWSCURRENT"}, meta.VersionStages)
	require.EqualValues(t, 1, atomic.LoadInt32(&fh.calls))
}

func TestGetSecret_Binary(t *testing.T) {
	// SecretBinary는 JSON 내 base64로 전달되며 SDK가 []byte로 디코딩해준다.
	raw := []byte{0x00, 0x01, 0xFE, 0xFF, 'X', 'Y'}
	fh := &fakeHTTPClient{
		handlers: map[string]func(string) *http.Response{
			"bin/secret": func(_ string) *http.Response {
				return httpResponse(200, nil, map[string]any{
					"Name":          "bin/secret",
					"SecretBinary":  base64.StdEncoding.EncodeToString(raw),
					"VersionId":     "v-bin",
					"VersionStages": []string{"AWSPREVIOUS"},
				})
			},
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	val, meta, err := p.GetSecret(context.Background(), "bin/secret")
	if err != nil {
		t.Fatalf("GetSecret failed: %v", err)
	}
	if !bytes.Equal(val, raw) {
		t.Fatalf("binary mismatch: got %v want %v", val, raw)
	}
	if meta.VersionID != "v-bin" {
		t.Fatalf("meta.VersionID got %s", meta.VersionID)
	}
}

func TestGetSecret_NotFound(t *testing.T) {
	fh := &fakeHTTPClient{
		defaultHandler: func(secretID string) *http.Response {
			return httpResponse(400, map[string]string{
				// AWS는 4xx에 x-amzn-ErrorType 헤더로 에러 타입을 전달
				"x-amzn-errortype": "ResourceNotFoundException",
				"x-amzn-RequestId": "req-not-found",
			}, map[string]any{
				"__type":  "ResourceNotFoundException",
				"message": "not found",
			})
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	_, _, err := p.GetSecret(context.Background(), "no/such/secret")
	if err == nil || !contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}

	// status 에는 바뀌지 않는 요약만 가고, SDK 에러(RequestID 포함)는 로그용으로 체인에 남는다.
	require.NotContains(t, err.Error(), "req-not-found")
	require.ErrorAs(t, err, new(*types.ResourceNotFoundException))
	require.Contains(t, apierr.Detail(err), "req-not-found")
	require.False(t, apierr.IsTemporary(err))
}

func TestGetSecret_GenericServerError(t *testing.T) {
	fh := &fakeHTTPClient{
		handlers: map[string]func(string) *http.Response{
			"oops": func(_ string) *http.Response {
				return httpResponse(500, nil, map[string]any{
					"message": "internal error",
				})
			},
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	_, _, err := p.GetSecret(context.Background(), "oops")
	if err == nil || !contains(err.Error(), "get secret value") {
		t.Fatalf("expected wrapped generic error, got %v", err)
	}
}

func TestCacheExpiry(t *testing.T) {
	// TTL이 짧을 때 만료 후 재호출되는지 확인
	fh := &fakeHTTPClient{
		handlers: map[string]func(string) *http.Response{
			"ttl/secret": func(_ string) *http.Response {
				return httpResponse(200, nil, map[string]any{
					"Name":         "ttl/secret",
					"SecretString": `"v"`,
					"VersionId":    "v-ttl",
				})
			},
		},
	}
	var clock atomic.Int64
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute, Now: func() time.Time { return time.Unix(0, clock.Load()) }})

	// 1회 호출 → 네트워크
	if _, _, err := p.GetSecret(context.Background(), "ttl/secret"); err != nil {
		t.Fatalf("GetSecret failed: %v", err)
	}
	// 캐시 적중
	if _, _, err := p.GetSecret(context.Background(), "ttl/secret"); err != nil {
		t.Fatalf("GetSecret(2) failed: %v", err)
	}
	if calls := atomic.LoadInt32(&fh.calls); calls != 1 {
		t.Fatalf("expected 1 http call before expiry, got %d", calls)
	}

	// TTL 지나면 다시 호출
	clock.Add(int64(time.Minute))
	if _, _, err := p.GetSecret(context.Background(), "ttl/secret"); err != nil {
		t.Fatalf("GetSecret after expiry failed: %v", err)
	}
	if calls := atomic.LoadInt32(&fh.calls); calls != 2 {
		t.Fatalf("expected 2 http calls after expiry, got %d", calls)
	}
}

// MaxEntries 를 넘으면 밀려나고, 그 수가 이 provider 라벨로 지표에 나가야 한다.
// 이전 AWS 지표에 함께 기록되는지는 metrics.CacheEvictHook 의 책임이라 metrics 패키지에서 검증한다.
func TestCacheSizeIsConfigurableAndEvictionsAreCounted(t *testing.T) {

	fh := &fakeHTTPClient{
		defaultHandler: func(secretID string) *http.Response {
			return httpResponse(200, nil, map[string]any{
				"Name":         secretID,
				"SecretString": "v",
				"VersionId":    "v-1",
			})
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute, MaxEntries: 2})

	value := func(c interface{ Write(*dto.Metric) error }) float64 {

		var m dto.Metric
		if err := c.Write(&m); err != nil {

			t.Fatalf("write metric: %v", err)
		}

		return m.GetCounter().GetValue()
	}
	external := ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderAwsSecretsManager)
	beforeExternal := value(external)

	for _, name := range []string{"a", "b", "c", "d"} {
		if _, _, err := p.GetSecret(context.Background(), name); err != nil {

			t.Fatalf("GetSecret(%s) failed: %v", name, err)
		}
	}

	if got := p.cache.Len(); got != 2 {

		t.Fatalf("cache len got %d want 2", got)
	}
	if got := value(external) - beforeExternal; got != 2 {

		t.Fatalf("external evictions +%v, want +2", got)
	}
}

// ---- helpers ----

func contains(s, sub string) bool { return bytes.Contains([]byte(s), []byte(sub)) }

// 돌려준 값을 호출자가 고쳐도 캐시한 값은 그대로여야 한다.
func TestGetSecret_ReturnedValueIsACopy(t *testing.T) {

	fh := &fakeHTTPClient{
		defaultHandler: func(secretID string) *http.Response {
			return httpResponse(200, nil, map[string]any{"Name": secretID, "SecretString": "v", "VersionId": "v1"})
		},
	}
	p := newTestProvider(t, fh, ttlcache.Config{TTL: time.Minute})

	v1, _, err := p.GetSecret(context.Background(), "s")
	if err != nil {

		t.Fatalf("GetSecret failed: %v", err)
	}
	v1[0] = 'X'

	v2, _, err := p.GetSecret(context.Background(), "s")
	if err != nil {

		t.Fatalf("GetSecret(2) failed: %v", err)
	}
	if string(v2) != "v" {

		t.Fatalf("cached value changed through a returned slice: %q", v2)
	}
}

// IRSA 도 Pod Identity 도 없고 노드의 IMDS 에도 닿지 않으면 요청을 보내지 못한 영구 실패다. SDK 가 감싼 IMDS 의
// 접속 거부를 네트워크 오류(일시적)로 보면 설정을 고칠 때까지 Ready=Unknown 이 이어진다.
func TestGetSecret_NoCredentialsIsNotSent(t *testing.T) {

	p := New(awstest.LoadDefaultConfig(t, config.WithRegion("us-east-1")), ttlcache.Config{TTL: time.Minute})

	_, _, err := p.GetSecret(context.Background(), "s")
	require.ErrorContains(t, err, awserr.ErrNotSent)
	require.False(t, apierr.IsTemporary(err))
	require.Contains(t, apierr.Detail(err), "EC2 IMDS", "the cause stays available for logs")
}
