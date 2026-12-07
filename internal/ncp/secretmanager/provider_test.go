package ncpsm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ncp/signer"
)

const (
	testAK = "AKTEST"
	testSK = "SKTEST"

	// testSecretID 실측한 ID 와 같은 모양(64자 hex).
	testSecretID = "82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420"

	// testSecretValue 실측한 응답과 같은 모양의 값.
	testSecretValue = `{"test-key":"test-value"}`
)

// staticKeys Invalidate 로 받은 키를 기록한다.
type staticKeys struct {
	key         signer.Key
	err         error
	invalidated *[]signer.Key
}

func (s staticKeys) Key(context.Context) (signer.Key, error) { return s.key, s.err }

func (s staticKeys) Invalidate(k signer.Key) {
	if s.invalidated != nil {

		*s.invalidated = append(*s.invalidated, k)
	}
}

// testUpdateDate 상세 응답의 updateDate 기본값(2025-07-22T04:37:01.411Z, 문서 예시와 같은 값).
const testUpdateDate int64 = 1753159021411

type fakeNCP struct {
	calls atomic.Int32
	// handle 서명 검사를 통과한 요청에 대한 응답. nil 이면 serveSecret 이 응답한다.
	handle func(w http.ResponseWriter, r *http.Request)
	chain  map[string]any
	// detail 상세 응답의 data. nil 이면 updateDate 만 testUpdateDate 로 준다.
	detail map[string]any
	// list 목록 API 가 줄 시크릿(secretId, secretName). 한 페이지 20개로 나눠 준다.
	list []map[string]any
	// beforeList 목록 페이지를 주기 전에 불린다(읽는 사이 목록이 바뀌는 상황을 만든다).
	beforeList func(page int)
	// omitTotals 목록 응답에서 totalCount, totalPageNo 를 뺀다.
	omitTotals bool

	mu    sync.Mutex
	paths []string
}

// ServeHTTP 실제 게이트웨이처럼 경로 접두사를 포함한 RequestURI 로 서명을 검사한다.
func (f *fakeNCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {

	f.calls.Add(1)

	key := signer.Key{AccessKey: testAK, SecretKey: testSK}
	want := key.Signature(r.Method, r.URL.RequestURI(), r.Header.Get(signer.HeaderTimestamp))
	if r.Header.Get(signer.HeaderAccessKey) != testAK || r.Header.Get(signer.HeaderSignature) != want {

		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{"errorCode": "200", "message": "Authentication Failed"}})
		return
	}

	f.mu.Lock()
	f.paths = append(f.paths, r.URL.RequestURI())
	f.mu.Unlock()

	if f.handle != nil {

		f.handle(w, r)
		return
	}

	f.serveSecret(w, r)
}

// serveSecret 상세(/secrets/{id})와 값(/secrets/{id}/values) 응답.
func (f *fakeNCP) serveSecret(w http.ResponseWriter, r *http.Request) {

	if strings.TrimSuffix(r.URL.Path, "/") == "/secretmanager/api/v1/secrets" {

		f.serveList(w, r)
		return
	}

	rest, ok := strings.CutPrefix(r.URL.Path, "/secretmanager/api/v1/secrets/")
	switch {
	case ok && strings.HasSuffix(rest, "/values"):
		writeJSON(w, http.StatusOK, map[string]any{
			"code": "SUCCESS",
			"data": map[string]any{"decryptedSecretChain": f.chain, "rotationTargets": []string{}},
		})
	case ok && rest != "" && !strings.Contains(rest, "/"):
		detail := f.detail
		if detail == nil {

			detail = map[string]any{"secretId": rest, "updateDate": testUpdateDate}
		}
		writeJSON(w, http.StatusOK, map[string]any{"code": "SUCCESS", "data": detail})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"errorCode": "300", "message": "Not Found Exception"}})
	}
}

// serveList 실제 API 처럼 pageNo(1부터) 쪽의 20개를 준다.
func (f *fakeNCP) serveList(w http.ResponseWriter, r *http.Request) {

	const perPage = 20
	page, err := strconv.Atoi(r.URL.Query().Get("pageNo"))
	if err != nil || page < 1 {

		page = 1
	}

	if f.beforeList != nil {

		f.beforeList(page)
	}

	total := (len(f.list) + perPage - 1) / perPage
	start := min((page-1)*perPage, len(f.list))
	end := min(start+perPage, len(f.list))
	data := map[string]any{"totalPageNo": total, "currentPageNo": page, "totalCount": len(f.list), "secretList": f.list[start:end]}
	if f.omitTotals {

		delete(data, "totalPageNo")
		delete(data, "totalCount")
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "SUCCESS", "data": data})
}

// onValues 상세는 정상으로 주고 값 요청에만 fn 으로 응답한다.
func (f *fakeNCP) onValues(fn func(w http.ResponseWriter, r *http.Request)) {
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/values") {

			fn(w, r)
			return
		}

		f.serveSecret(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTestProvider(t *testing.T, f *fakeNCP, opts ...Option) *Provider {

	t.Helper()

	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)

	base := []Option{WithHTTPClient(srv.Client())}
	p, err := New(srv.URL+"/secretmanager", staticKeys{key: signer.Key{AccessKey: testAK, SecretKey: testSK}}, append(base, opts...)...)
	require.NoError(t, err)

	return p
}

func TestGetSecret_ActiveValueAndCache(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": testSecretValue}}
	p := newTestProvider(t, f)

	v, meta, err := p.GetSecret(context.Background(), testSecretID, "")
	require.NoError(t, err)
	require.Equal(t, testSecretValue, string(v))
	require.Equal(t, "ACTIVE", meta.Stage)
	require.Equal(t, "2025-07-22T04:37:01.411Z", meta.VersionID)

	// 상세를 먼저, 값을 나중에 읽는다(fetch 의 주석 참고).
	require.Equal(t, []string{
		"/secretmanager/api/v1/secrets/" + testSecretID,
		"/secretmanager/api/v1/secrets/" + testSecretID + "/values",
	}, f.paths)

	// 같은 시크릿은 스테이지가 달라도 캐시된 체인을 쓴다.
	_, _, err = p.GetSecret(context.Background(), testSecretID, "ACTIVE")
	require.NoError(t, err)
	require.EqualValues(t, 2, f.calls.Load())
}

// NCP 는 값 버전 ID 가 없으므로 상세의 updateDate 를 버전으로 쓴다. 한 번도 바뀌지 않아 updateDate 가
// 없으면 registerDate, 둘 다 없으면 교체를 알아챌 수 없으므로 에러다.
func TestGetSecret_VersionFromDetail(t *testing.T) {

	cases := []struct {
		name    string
		detail  map[string]any
		want    string
		wantErr string
	}{
		{name: "updateDate", detail: map[string]any{"updateDate": 1753159021411, "registerDate": 1753065580243}, want: "2025-07-22T04:37:01.411Z"},
		{name: "registerDate when never updated", detail: map[string]any{"registerDate": 1753065580243}, want: "2025-07-21T02:39:40.243Z"},
		{name: "neither", detail: map[string]any{"secretId": "x"}, wantErr: "neither updateDate nor registerDate"},
	}
	for _, tc := range cases {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, detail: tc.detail}
		p := newTestProvider(t, f)

		_, meta, err := p.GetSecret(context.Background(), testSecretID, "")
		if tc.wantErr != "" {

			require.ErrorContains(t, err, tc.wantErr, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, meta.VersionID, tc.name)
	}
}

// 상세는 받았지만 값 요청이 실패해도 같은 방식으로 분류하고, 인증 실패면 키를 버린다.
func TestGetSecret_ValuesErrorAfterDetail(t *testing.T) {

	f := &fakeNCP{}
	f.onValues(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{"errorCode": "200"}})
	})

	srv := httptest.NewTLSServer(f)
	defer srv.Close()

	var got []signer.Key
	key := signer.Key{AccessKey: testAK, SecretKey: testSK}
	p, err := New(srv.URL+"/secretmanager", staticKeys{key: key, invalidated: &got}, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, _, err = p.GetSecret(context.Background(), testSecretID, "")
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	require.True(t, apiErr.AuthenticationFailed())
	require.Equal(t, []signer.Key{key}, got)
	require.EqualValues(t, 2, f.calls.Load())
}

func TestGetSecret_Stages(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "new", "previous": "old", "pending": nil}}
	p := newTestProvider(t, f)

	v, meta, err := p.GetSecret(context.Background(), testSecretID, "previous")
	require.NoError(t, err)
	require.Equal(t, "old", string(v))
	require.Equal(t, "PREVIOUS", meta.Stage)

	// 스테이지가 없거나 null 이면 빈 값을 쓰지 않고 에러를 낸다.
	_, _, err = p.GetSecret(context.Background(), testSecretID, "pending")
	require.ErrorContains(t, err, "has no pending stage value")

	_, _, err = p.GetSecret(context.Background(), testSecretID, "latest")
	require.ErrorContains(t, err, "unsupported stage")
}

// 빈 문자열도 값이 없는 것으로 본다. NCP 값은 1~100 쌍의 JSON key-value 라서 빈 문자열은 정상 값이 아니고,
// 받아들이면 빈 Secret 을 조용히 만든다.
func TestGetSecret_EmptyStringIsNotAValue(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": ""}}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), testSecretID, "")
	require.ErrorContains(t, err, "has no active stage value")
}

// 경로에 넣는 값이므로 영문자와 숫자가 아니면 요청을 보내지 않는다.
func TestGetSecret_RejectsUnsafeIDsWithoutCalling(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	p := newTestProvider(t, f)

	for _, id := range []string{"", "ab", "1abc", "prod-db-password", "../x", "a/b", "a?b", "a%2Fb", "abc/def/ghij/klmn", strings.Repeat("a", 129)} {
		_, _, err := p.GetSecret(context.Background(), id, "")
		require.ErrorContains(t, err, "neither a secret name nor a secret id", id)
	}
	require.Zero(t, f.calls.Load())
}

func TestGetSecret_ErrorClassification(t *testing.T) {

	cases := []struct {
		name      string
		status    int
		code      string
		hint      string
		temporary bool
	}{
		{"gateway auth", 401, "200", "authentication failed", false},
		{"gateway no route", 404, "300", "no such API path", false},
		{"service not found", 404, "501001", "region-isolated KMS key", false},
		{"service permission is not reported as auth failure", 401, "501000", "View/getSecretValue", false},
		{"gateway permission is not reported as auth failure", 401, "210", "View/getSecretValue", false},
		{"redirect", 302, "", "redirects are not followed", false},
		{"service forbidden", 403, "501006", "View/getSecretValue", false},
		{"bad request", 400, "", "one possible cause: the secret is encrypted with a global KMS key", false},
		{"secret scheduled for deletion", 400, "501007", "scheduled for deletion", false},
		{"throttled", 429, "", "temporary", true},
		{"server error", 503, "", "temporary", true},
	}
	for _, tc := range cases {
		f := &fakeNCP{handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, tc.status, map[string]any{"error": map[string]any{"errorCode": tc.code, "message": "m"}})
		}}
		p := newTestProvider(t, f)

		_, _, err := p.GetSecret(context.Background(), testSecretID, "")
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr), tc.name)
		require.Equal(t, tc.status, apiErr.HTTPStatus, tc.name)
		require.Equal(t, tc.code, apiErr.Code, tc.name)
		require.Contains(t, err.Error(), tc.hint, tc.name)
		require.Equal(t, tc.temporary, apiErr.Temporary(), tc.name)
	}
}

// 응답 본문에는 평문 시크릿이 있으므로 어떤 에러에도 들어가면 안 된다.
func TestGetSecret_ErrorsNeverContainResponseBody(t *testing.T) {

	bodies := []struct {
		name   string
		status int
		body   string
	}{
		{"unexpected code", 200, `{"code":"FAIL","data":{"decryptedSecretChain":{"active":"` + "SECRET-PLAINTEXT" + `"}}}`},
		{"not json", 200, "SECRET-PLAINTEXT"},
		{"error with extra fields", 500, `{"error":{"errorCode":"500000","message":"x"},"debug":"SECRET-PLAINTEXT"}`},
	}
	for _, tc := range bodies {
		// 상세 요청에서 실패하는 경우와, 상세는 받고 값 요청에서 실패하는 경우 둘 다 본다.
		for _, valuesOnly := range []bool{false, true} {
			respond := func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}
			f := &fakeNCP{handle: respond}
			if valuesOnly {

				f.onValues(respond)
			}
			p := newTestProvider(t, f)

			_, _, err := p.GetSecret(context.Background(), testSecretID, "")
			require.Error(t, err, tc.name)
			require.NotContains(t, err.Error(), "SECRET-PLAINTEXT", tc.name)
		}
	}
}

func TestGetSecret_RejectsOversizedResponse(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": strings.Repeat("x", MaxResponseBytes)}}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), testSecretID, "")
	require.ErrorContains(t, err, "exceeds")
}

func TestGetSecret_KeySourceError(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()

	p, err := New(srv.URL, staticKeys{err: errors.New("no key")}, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, _, err = p.GetSecret(context.Background(), testSecretID, "")
	require.ErrorContains(t, err, "no key")
	require.Zero(t, f.calls.Load())
}

// 실패는 캐시하지 않는다. 다음 poll 에서 다시 시도해야 한다.
func TestGetSecret_FailuresAreNotCached(t *testing.T) {

	var fail atomic.Bool
	fail.Store(true)
	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {

			writeJSON(w, 503, map[string]any{"error": map[string]any{"errorCode": "500000"}})
			return
		}

		f.serveSecret(w, r)
	}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), testSecretID, "")
	require.Error(t, err)

	fail.Store(false)
	v, _, err := p.GetSecret(context.Background(), testSecretID, "")
	require.NoError(t, err)
	require.Equal(t, "v", string(v))
}

func TestCacheEvictionsAreCounted(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	p := newTestProvider(t, f, WithCache(CacheOptions{TTL: time.Minute, MaxEntries: 2}))

	counter := ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderNcpSecretManager)
	value := func() float64 {

		var m dto.Metric
		require.NoError(t, counter.Write(&m))

		return m.GetCounter().GetValue()
	}
	before := value()

	for _, id := range []string{testSecretID[:20] + "a1", testSecretID[:20] + "b2", testSecretID[:20] + "c3", testSecretID[:20] + "d4"} {
		_, _, err := p.GetSecret(context.Background(), id, "")
		require.NoError(t, err)
	}

	require.Equal(t, 2, p.cache.Len())
	require.Equal(t, before+2, value())
}

func TestNew_RejectsUnsafeEndpoints(t *testing.T) {

	keys := staticKeys{key: signer.Key{AccessKey: "a", SecretKey: "s"}}
	for _, ep := range []string{"http://ocapi-kr.ncloud.com/secretmanager", "ocapi-kr.ncloud.com", "https://h/p?x=1", "https://u:p@h/p", ""} {
		_, err := New(ep, keys)
		require.Error(t, err, ep)
	}

	p, err := New(Endpoint+"/", keys)
	require.NoError(t, err)
	require.Equal(t, "/secretmanager", p.endpoint.Path)
}

func TestExtractJSONKey(t *testing.T) {

	p := &Provider{}

	cases := []struct {
		name, value, key, want string
	}{
		{"flat key with dash (실측 형태)", testSecretValue, "test-key", "test-value"},
		{"flat key containing a dot wins over path", `{"db.password":"flat","db":{"password":"nested"}}`, "db.password", "flat"},
		{"dot path fallback", `{"db":{"password":"nested"}}`, "db.password", "nested"},
		{"non-string value is JSON", `{"n":{"a":1}}`, "n", `{"a":1}`},
		{"number keeps notation", `{"port":5432}`, "port", "5432"},
	}
	for _, tc := range cases {
		got, err := p.ExtractJSONKey([]byte(tc.value), tc.key)
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, string(got), tc.name)
	}

	_, err := p.ExtractJSONKey([]byte(testSecretValue), "missing")
	require.Error(t, err)

	// 빈 jsonKey 는 최상위 "" 키와 매칭하지 않고 거부한다(다른 provider 와 같은 동작).
	for _, k := range []string{"", "  "} {
		_, err = p.ExtractJSONKey([]byte(`{"":"x","a":"b"}`), k)
		require.ErrorContains(t, err, "jsonKey required")
	}
}

// 게이트웨이가 키를 거절하면(인증 실패) 그 키를 버리게 하고, 권한 없음은 키를 바꿔도 같으므로 버리지 않는다.
func TestFetch_InvalidatesKeyOnlyOnAuthenticationFailure(t *testing.T) {

	cases := []struct {
		name   string
		status int
		code   string
		want   bool
	}{
		{"gateway auth failed", 401, "200", true},
		{"401 without code", 401, "", true},
		{"gateway permission denied", 401, "210", false},
		{"service permission denied", 401, "501000", false},
		{"service forbidden", 403, "501006", false},
		{"not found", 404, "501001", false},
		{"server error", 500, "", false},
	}
	for _, tc := range cases {
		f := &fakeNCP{handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, tc.status, map[string]any{"error": map[string]any{"errorCode": tc.code}})
		}}
		srv := httptest.NewTLSServer(f)

		var got []signer.Key
		key := signer.Key{AccessKey: testAK, SecretKey: testSK}
		p, err := New(srv.URL, staticKeys{key: key, invalidated: &got}, WithHTTPClient(srv.Client()))
		require.NoError(t, err)

		_, _, err = p.GetSecret(context.Background(), testSecretID, "")
		require.Error(t, err, tc.name)
		if tc.want {

			require.Equal(t, []signer.Key{key}, got, tc.name)
		} else {

			require.Empty(t, got, tc.name)
		}
		srv.Close()
	}
}

// 리다이렉트를 따라가면 서명 헤더가 다른 호스트로 나간다. 외부에서 준 클라이언트도 따라가지 않아야 한다.
func TestFetch_DoesNotFollowRedirects(t *testing.T) {

	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(signer.HeaderSignature) != "" {

			leaked.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	f := &fakeNCP{handle: func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), testSecretID, "")
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	require.Equal(t, http.StatusFound, apiErr.HTTPStatus)
	require.Zero(t, leaked.Load())
}

// 큰 오류 응답(예: 게이트웨이의 HTML 오류 페이지)도 APIError 로 분류돼야 Temporary 판단이 된다.
func TestFetch_LargeErrorBodyIsStillAPIError(t *testing.T) {

	f := &fakeNCP{handle: func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(strings.Repeat("<html>", MaxResponseBytes)))
	}}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), testSecretID, "")
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	require.True(t, apiErr.Temporary())
}
