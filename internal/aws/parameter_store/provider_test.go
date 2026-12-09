package awsps

import (
	"github.com/octovault/octovault/internal/ttlcache"

	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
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

// 밀려난 항목 수는 이 provider 의 라벨로 지표에 나간다. 캐시 설정(TTL, 크기 한도)과 eviction 동작은 awssource 가
// 검증한다.
func TestProvider_EvictionsAreCountedUnderTheProviderName(t *testing.T) {

	handler := rtFunc(func(r *http.Request) (*http.Response, error) {
		m := readJSONBody(t, r)

		return jsonResp(200, map[string]any{
			"Parameter": map[string]any{"Name": m["Name"], "Type": "String", "Value": "v", "Version": 1},
		}, nil), nil
	})
	p := newProviderWithCache(t, handler, ttlcache.Config{TTL: time.Minute, MaxEntries: 1})

	value := func(c prometheus.Counter) float64 {

		var m dto.Metric
		require.NoError(t, c.Write(&m))

		return m.GetCounter().GetValue()
	}
	external := ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderAwsParameterStore)
	before := value(external)

	for _, name := range []string{"/a", "/b"} {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: name})
		require.NoError(t, err)
	}
	require.Equal(t, before+1, value(external))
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
