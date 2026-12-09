package awsps

import (
	"github.com/octovault/octovault/internal/ttlcache"

	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/aws/awssource"
	"github.com/octovault/octovault/internal/aws/awstest"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/stretchr/testify/require"
)

// --- HTTP RoundTripper Stub ---------------------------------------------------

type rtFunc func(req *http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func jsonResp(status int, v any, hdr http.Header) *http.Response {
	if hdr == nil {
		hdr = make(http.Header)
	}
	// AWS JSON 1.1
	hdr.Set("Content-Type", "application/x-amz-json-1.1")
	var buf bytes.Buffer
	if v != nil {
		_ = json.NewEncoder(&buf).Encode(v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     hdr,
		Body:       io.NopCloser(bytes.NewReader(buf.Bytes())),
	}
}

// --- Helpers ------------------------------------------------------------------

func newProviderWithHTTP(t *testing.T, handler rtFunc, ttl time.Duration) *awssource.Source {
	t.Helper()

	return newProviderWithCache(t, handler, ttlcache.Config{TTL: ttl})
}

func newProviderWithCache(t *testing.T, handler rtFunc, cache ttlcache.Config) *awssource.Source {
	t.Helper()
	cli := &http.Client{Transport: handler}
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("AKID", "SECRET", "")),
		config.WithHTTPClient(cli),
	)
	require.NoError(t, err)
	return New(cfg, cache)
}

func readJSONBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	_ = r.Body.Close()
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

// --- Tests --------------------------------------------------------------------

const ssmTargetGetParameter = "AmazonSSM.GetParameter"

func TestProvider_Fetch_Success_AndCache(t *testing.T) {
	callCount := 0
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == ssmTargetGetParameter {
			callCount++
			m := readJSONBody(t, r)
			require.Equal(t, "/my/param", m["Name"])
			require.Equal(t, true, m["WithDecryption"])

			// 성공 응답 (AWS JSON 1.1, 날짜는 epoch sec로 내려오는 경우가 일반적이나 테스트에선 생략)
			return jsonResp(200, map[string]any{
				"Parameter": map[string]any{
					"Name":    "/my/param",
					"Type":    "SecureString",
					"Value":   "hello-secret",
					"Version": 3,
					"ARN":     "arn:aws:ssm:us-east-1:123456789012:parameter/my/param",
				},
			}, nil), nil
		}
		return jsonResp(404, map[string]string{"message": "no match"}, nil), nil
	})

	p := newProviderWithHTTP(t, handler, 5*time.Minute)

	// 첫 호출: HTTP 1회
	v1, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/my/param", WithDecryption: true})
	require.NoError(t, err)
	require.Equal(t, []byte("hello-secret"), v1.Data)
	require.Equal(t, "3", v1.VersionID)
	require.Equal(t, 1, callCount)

	// 두 번째 호출: 캐시 적중 → HTTP 호출 증가 없음
	v2, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/my/param", WithDecryption: true})
	require.NoError(t, err)
	require.Equal(t, v1, v2)
	require.Equal(t, 1, callCount)
}

// Secrets Manager 참조의 버전은 SourceResult 의 VersionId 다. Parameter.Version(늘 0)을 쓰면 시크릿을 교체해도
// 버전이 그대로다. SourceResult 를 읽지 못하면 파라미터 버전을 쓴다.
func TestProvider_Fetch_SecretsManagerReferenceVersion(t *testing.T) {
	const name = "/aws/reference/secretsmanager/team-a/db"
	for _, tc := range []struct {
		name, sourceResult, want string
	}{
		{"version id", `{"Name":"team-a/db","SecretString":"s3cr3t","VersionId":"a1b2c3","VersionStages":["AWSCURRENT"]}`,
			"a1b2c3"},
		{"unreadable source result", `{"SecretString":"s3cr3t"`, "0"},
		{"no source result", "", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := rtFunc(func(r *http.Request) (*http.Response, error) {
				param := map[string]any{"Name": name, "Type": "SecureString", "Value": "s3cr3t", "Version": 0}
				if tc.sourceResult != "" {
					param["SourceResult"] = tc.sourceResult
				}

				return jsonResp(200, map[string]any{"Parameter": param}, nil), nil
			})
			p := newProviderWithHTTP(t, handler, time.Minute)

			v, err := p.Fetch(context.Background(), extsrc.Ref{Name: name, WithDecryption: true})
			require.NoError(t, err)
			require.Equal(t, []byte("s3cr3t"), v.Data)
			require.Equal(t, tc.want, v.VersionID)
		})
	}
}

func TestProvider_Fetch_CacheIsPerDecryptionMode(t *testing.T) {
	// 같은 이름이라도 복호화 여부가 다르면 다른 값이므로 캐시를 공유하면 안 된다.
	var seen []any
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == ssmTargetGetParameter {
			m := readJSONBody(t, r)
			seen = append(seen, m["WithDecryption"])

			value := "ciphertext"
			if m["WithDecryption"] == true {
				value = "plaintext"
			}

			return jsonResp(200, map[string]any{
				"Parameter": map[string]any{"Name": "/my/param", "Type": "SecureString", "Value": value, "Version": 1},
			}, nil), nil
		}
		return jsonResp(404, nil, nil), nil
	})

	p := newProviderWithHTTP(t, handler, 5*time.Minute)

	dec, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/my/param", WithDecryption: true})
	require.NoError(t, err)
	enc, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/my/param"})
	require.NoError(t, err)

	require.Equal(t, []byte("plaintext"), dec.Data)
	require.Equal(t, []byte("ciphertext"), enc.Data)
	require.Equal(t, []any{true, false}, seen)
}

func TestProvider_Fetch_NotFound(t *testing.T) {
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == ssmTargetGetParameter {
			// AWS 오류 매핑: x-amzn-errortype 헤더로 에러 타입 전달
			h := make(http.Header)
			h.Set("x-amzn-errortype", "ParameterNotFound")
			h.Set("x-amzn-RequestId", "req-not-found")
			return jsonResp(400, map[string]any{
				"message": "Parameter not found",
			}, h), nil
		}
		return jsonResp(404, nil, nil), nil
	})

	p := newProviderWithHTTP(t, handler, time.Minute)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/not/exist"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `aws ssm: parameter "/not/exist" not found`)

	// status 에는 바뀌지 않는 요약만 가고, SDK 에러(RequestID 포함)는 로그용으로 체인에 남는다.
	require.NotContains(t, err.Error(), "req-not-found")
	require.ErrorAs(t, err, new(*ssmtypes.ParameterNotFound))
	require.Contains(t, apierr.Detail(err), "req-not-found")
	require.False(t, apierr.IsTemporary(err))
}

func TestProvider_Fetch_InvalidKMSKey(t *testing.T) {
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == ssmTargetGetParameter {
			h := make(http.Header)
			h.Set("x-amzn-errortype", "InvalidKeyId")
			return jsonResp(400, map[string]any{
				"message": "Invalid KMS key",
			}, h), nil
		}
		return jsonResp(404, nil, nil), nil
	})

	p := newProviderWithHTTP(t, handler, time.Minute)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/secure", WithDecryption: true})
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid kms key")
}

func TestProvider_Fetch_NoValue(t *testing.T) {
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == ssmTargetGetParameter {
			// Value가 없을 때
			return jsonResp(200, map[string]any{
				"Parameter": map[string]any{
					"Name":    "/weird",
					"Type":    "String",
					"Version": 1,
					"ARN":     "arn:aws:ssm:us-east-1:123:parameter/weird",
					// "Value": 누락
				},
			}, nil), nil
		}
		return jsonResp(404, nil, nil), nil
	})

	p := newProviderWithHTTP(t, handler, time.Minute)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/weird"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `has no value`)
}

func TestProvider_Cache_Expires(t *testing.T) {
	call := 0
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Target") == "AmazonSSM.GetParameter" {
			call++
			return jsonResp(200, map[string]any{
				"Parameter": map[string]any{
					"Name":    "/ttl",
					"Type":    "String",
					"Value":   "v",
					"Version": call, // 매 호출 버전 증가시키면 캐시 효과 확인 가능
					"ARN":     "arn:aws:ssm:us-east-1:123:parameter/ttl",
				},
			}, nil), nil
		}
		return jsonResp(404, nil, nil), nil
	})
	var clock atomic.Int64
	p := newProviderWithCache(t, handler,
		ttlcache.Config{TTL: time.Minute, Now: func() time.Time { return time.Unix(0, clock.Load()) }})

	// 1st
	meta1, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/ttl"})
	require.NoError(t, err)
	require.Equal(t, "1", meta1.VersionID)
	require.Equal(t, 1, call)

	// 캐시 유지 구간
	meta2, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/ttl"})
	require.NoError(t, err)
	require.Equal(t, "1", meta2.VersionID)
	require.Equal(t, 1, call)

	// 만료
	clock.Add(int64(time.Minute))

	// 캐시 만료 후 재호출 → call 증가 및 버전 변화
	meta3, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/ttl"})
	require.NoError(t, err)
	require.Equal(t, "2", meta3.VersionID)
	require.Equal(t, 2, call)
}

// MaxEntries 를 넘으면 밀려나고, 그 수가 이 provider 라벨로 지표에 나가야 한다.
// 이전 AWS 지표에 함께 기록되는지는 metrics.CacheEvictHook 의 책임이라 metrics 패키지에서 검증한다.
func TestProvider_CacheSizeIsConfigurableAndEvictionsAreCounted(t *testing.T) {
	var calls atomic.Int32
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		m := readJSONBody(t, r)

		return jsonResp(200, map[string]any{
			"Parameter": map[string]any{"Name": m["Name"], "Type": "String", "Value": "v", "Version": 1},
		}, nil), nil
	})

	p := newProviderWithCache(t, handler, ttlcache.Config{TTL: time.Minute, MaxEntries: 2})

	value := func(c prometheus.Counter) float64 {

		var m dto.Metric
		require.NoError(t, c.Write(&m))

		return m.GetCounter().GetValue()
	}
	external := ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderAwsParameterStore)
	beforeExternal := value(external)

	for _, name := range []string{"/a", "/b", "/c", "/d"} {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: name})
		require.NoError(t, err)
	}
	require.Equal(t, beforeExternal+2, value(external))

	// 마지막 두 항목만 남는다: 다시 읽어도 요청이 없고, 밀려난 항목은 다시 요청한다.
	for _, name := range []string{"/c", "/d"} {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: name})
		require.NoError(t, err)
	}
	require.EqualValues(t, 4, calls.Load())
	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/a"})
	require.NoError(t, err)
	require.EqualValues(t, 5, calls.Load())
}

// 돌려준 값을 호출자가 고쳐도 캐시한 값은 그대로여야 한다.
func TestProvider_ReturnedValueIsACopy(t *testing.T) {
	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, map[string]any{
			"Parameter": map[string]any{"Name": "/p", "Type": "String", "Value": "v", "Version": 1},
		}, nil), nil
	})
	p := newProviderWithHTTP(t, handler, time.Minute)

	v1, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/p"})
	require.NoError(t, err)
	v1.Data[0] = 'X'

	v2, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/p"})
	require.NoError(t, err)
	require.Equal(t, []byte("v"), v2.Data)
}

// IRSA 도 Pod Identity 도 없고 노드의 IMDS 에도 닿지 않으면 요청을 보내지 못한 영구 실패다. SDK 가 감싼 IMDS 의
// 접속 거부를 네트워크 오류(일시적)로 보면 설정을 고칠 때까지 Ready=Unknown 이 이어진다.
func TestProvider_NoCredentialsIsNotSent(t *testing.T) {
	p := New(awstest.LoadDefaultConfig(t, config.WithRegion("us-east-1")), ttlcache.Config{TTL: time.Minute})

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "/p"})
	require.ErrorContains(t, err, awserr.ErrNotSent)
	require.False(t, apierr.IsTemporary(err))
	require.Contains(t, apierr.Detail(err), "EC2 IMDS", "the cause stays available for logs")
}
