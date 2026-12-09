package ncpsm

import (
	"github.com/octovault/octovault/internal/ttlcache"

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

	"github.com/octovault/octovault/internal/apierr"
)

const (
	testAK = "AKTEST"
	testSK = "SKTEST"

	// testSecretID 실측한 ID 와 같은 모양(64자 hex).
	testSecretID = "82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420"

	// testSecretValue 실측한 응답과 같은 모양의 값.
	testSecretValue = `{"test-key":"test-value"}`
)

// staticKeys Invalidate, Accepted 로 받은 키를 기록한다.
type staticKeys struct {
	key         signer.Key
	err         error
	invalidated *[]signer.Key
	accepted    *[]signer.Key
}

func (s staticKeys) Key(context.Context) (signer.Key, error) { return s.key, s.err }

// Invalidate 키가 하나뿐이라 버려도 다음 키는 같다.
func (s staticKeys) Invalidate(k signer.Key) bool {
	if s.invalidated != nil {

		*s.invalidated = append(*s.invalidated, k)
	}

	return false
}

func (s staticKeys) Accepted(k signer.Key) {
	if s.accepted != nil {

		*s.accepted = append(*s.accepted, k)
	}
}

// rotatingKeys 거절된 키를 버리면 다음 키를 준다(교체된 임시 키, 바뀐 키 파일). 마지막 키는 바꿀 키가 없다.
type rotatingKeys struct {
	mu   sync.Mutex
	keys []signer.Key
}

func (r *rotatingKeys) Key(context.Context) (signer.Key, error) {

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.keys[0], nil
}

func (r *rotatingKeys) Invalidate(k signer.Key) bool {

	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.keys) > 1 && r.keys[0] == k {

		r.keys = r.keys[1:]
		return true
	}

	return false
}

func (r *rotatingKeys) Accepted(signer.Key) {}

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

		writeJSON(w, http.StatusUnauthorized,
			map[string]any{"error": map[string]any{"errorCode": "200", "message": "Authentication Failed"}})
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
		writeJSON(w, http.StatusNotFound,
			map[string]any{"error": map[string]any{"errorCode": "300", "message": "Not Found Exception"}})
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
	data := map[string]any{"totalPageNo": total, "currentPageNo": page, "totalCount": len(f.list),
		"secretList": f.list[start:end]}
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
	p, err := New(srv.URL+"/secretmanager", staticKeys{key: signer.Key{AccessKey: testAK, SecretKey: testSK}},
		append(base, opts...)...)
	require.NoError(t, err)

	return p
}

func TestFetch_ActiveValueAndCache(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": testSecretValue}}
	p := newTestProvider(t, f)

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.NoError(t, err)
	require.Equal(t, testSecretValue, string(v.Data))
	require.Equal(t, []string{"ACTIVE"}, v.VersionStages)
	require.Equal(t, "2025-07-22T04:37:01.411Z", v.VersionID)

	// 상세를 먼저, 값을 나중에 읽는다(fetch 의 주석 참고).
	require.Equal(t, []string{
		"/secretmanager/api/v1/secrets/" + testSecretID,
		"/secretmanager/api/v1/secrets/" + testSecretID + "/values",
	}, f.paths)

	// 같은 시크릿은 스테이지가 달라도 캐시된 체인을 쓴다.
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID, Stage: "ACTIVE"})
	require.NoError(t, err)
	require.EqualValues(t, 2, f.calls.Load())
}

// 캐시에서 꺼낸 체인을 고쳐도 캐시한 체인은 그대로다. 체인은 맵이라 복사하지 않고 넘기면 캐시와 그 결과를 함께
// 받은 다른 호출자에게 보인다(ttlcache.WithClone).
func TestFetch_CachedChainIsCopiedOnRead(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": testSecretValue}}
	p := newTestProvider(t, f)

	entry, _, err := p.load(context.Background(), testSecretID)
	require.NoError(t, err)
	entry.chain[StageActive] = "changed"

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.NoError(t, err)
	require.Equal(t, testSecretValue, string(v.Data))
	require.EqualValues(t, 2, f.calls.Load(), "served from the cache")
}

// NCP 는 값 버전 ID 가 없으므로 상세의 updateDate 를 버전으로 쓴다. 한 번도 바뀌지 않아 updateDate 가
// 없으면 registerDate, 둘 다 없으면 교체를 알아챌 수 없으므로 에러다.
func TestFetch_VersionFromDetail(t *testing.T) {

	cases := []struct {
		name    string
		detail  map[string]any
		want    string
		wantErr string
	}{
		{name: "updateDate", detail: map[string]any{"updateDate": 1753159021411, "registerDate": 1753065580243},
			want: "2025-07-22T04:37:01.411Z"},
		{name: "registerDate when never updated", detail: map[string]any{"registerDate": 1753065580243},
			want: "2025-07-21T02:39:40.243Z"},
		{name: "neither", detail: map[string]any{"secretId": "x"}, wantErr: "neither updateDate nor registerDate"},
	}
	for _, tc := range cases {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, detail: tc.detail}
		p := newTestProvider(t, f)

		meta, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
		if tc.wantErr != "" {

			require.ErrorContains(t, err, tc.wantErr, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, meta.VersionID, tc.name)
	}
}

// 상세는 받았지만 값 요청이 실패해도 같은 방식으로 분류하고, 인증 실패면 키를 버린다.
func TestFetch_ValuesErrorAfterDetail(t *testing.T) {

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

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	apiErr, ok := errors.AsType[*APIError](err)
	require.True(t, ok)
	require.True(t, apiErr.AuthenticationFailed())
	require.Equal(t, []signer.Key{key}, got)
	require.EqualValues(t, 2, f.calls.Load())
}

func TestFetch_Stages(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "new", "previous": "old", "pending": nil}}
	p := newTestProvider(t, f)

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID, Stage: "previous"})
	require.NoError(t, err)
	require.Equal(t, "old", string(v.Data))
	require.Equal(t, []string{"PREVIOUS"}, v.VersionStages)

	// 스테이지가 없거나 null 이면 빈 값을 쓰지 않고 에러를 낸다.
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID, Stage: "pending"})
	require.ErrorContains(t, err, "has no pending stage value")

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID, Stage: "latest"})
	require.ErrorContains(t, err, "unsupported stage")
}

// 빈 문자열도 값이 없는 것으로 본다. NCP 값은 1~100 쌍의 JSON key-value 라서 빈 문자열은 정상 값이 아니고,
// 받아들이면 빈 Secret 을 조용히 만든다.
func TestFetch_EmptyStringIsNotAValue(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": ""}}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.ErrorContains(t, err, "has no active stage value")
}

// 경로에 넣는 값이므로 영문자와 숫자가 아니면 요청을 보내지 않는다.
func TestFetch_RejectsUnsafeIDsWithoutCalling(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	p := newTestProvider(t, f)

	for _, id := range []string{"", "ab", "1abc", "prod-db-password", "../x", "a/b", "a?b", "a%2Fb",
		"abc/def/ghij/klmn", strings.Repeat("a", 129)} {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: id})
		require.ErrorContains(t, err, "neither a secret name nor a secret id", id)
	}
	require.Zero(t, f.calls.Load())
}

func TestFetch_ErrorClassification(t *testing.T) {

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
		{"request timeout", 408, "", "", true},
	}
	for _, tc := range cases {
		f := &fakeNCP{handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, tc.status, map[string]any{"error": map[string]any{"errorCode": tc.code, "message": "server-message"}})
		}}
		p := newTestProvider(t, f)

		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
		apiErr, ok := errors.AsType[*APIError](err)
		require.True(t, ok, tc.name)
		require.Equal(t, tc.status, apiErr.HTTPStatus, tc.name)
		require.Equal(t, tc.code, apiErr.Code, tc.name)
		require.Contains(t, err.Error(), tc.hint, tc.name)
		// 일시적인지는 컨트롤러가 읽는 apierr 로 본다. 서버의 message 는 status 요약에 넣지 않고 로그(Detail)에만 남긴다.
		require.Equal(t, tc.temporary, apierr.IsTemporary(err), tc.name)
		require.NotContains(t, err.Error(), "server-message", tc.name)
		require.Contains(t, apierr.Detail(err), "server-message", tc.name)
	}
}

// 응답 본문에는 평문 시크릿이 있으므로 어떤 에러에도 들어가면 안 된다.
func TestFetch_ErrorsNeverContainResponseBody(t *testing.T) {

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

			_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
			require.Error(t, err, tc.name)
			require.NotContains(t, err.Error(), "SECRET-PLAINTEXT", tc.name)
		}
	}
}

func TestFetch_RejectsOversizedResponse(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": strings.Repeat("x", MaxResponseBytes)}}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.ErrorContains(t, err, "exceeds")
}

func TestFetch_KeySourceError(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()

	p, err := New(srv.URL, staticKeys{err: errors.New("no key")}, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.ErrorContains(t, err, "no key")
	require.True(t, apierr.IsNotSent(err), "not counted as a request to NCP")
	require.Zero(t, f.calls.Load())
}

// 실패는 캐시하지 않는다. 다음 poll 에서 다시 시도해야 한다.
func TestFetch_FailuresAreNotCached(t *testing.T) {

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

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.Error(t, err)

	fail.Store(false)
	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.NoError(t, err)
	require.Equal(t, "v", string(v.Data))
}

func TestCacheEvictionsAreCounted(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Minute, MaxEntries: 2}))

	counter := ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderNcpSecretManager)
	value := func() float64 {

		var m dto.Metric
		require.NoError(t, counter.Write(&m))

		return m.GetCounter().GetValue()
	}
	before := value()

	for _, id := range []string{testSecretID[:20] + "a1", testSecretID[:20] + "b2", testSecretID[:20] + "c3",
		testSecretID[:20] + "d4"} {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: id})
		require.NoError(t, err)
	}

	require.Equal(t, 2, p.cache.Len())
	require.Equal(t, before+2, value())
}

func TestNew_RejectsUnsafeEndpoints(t *testing.T) {

	keys := staticKeys{key: signer.Key{AccessKey: "a", SecretKey: "s"}}
	for _, ep := range []string{"http://ocapi-kr.ncloud.com/secretmanager", "ocapi-kr.ncloud.com", "https://h/p?x=1",
		"https://u:p@h/p", ""} {
		_, err := New(ep, keys)
		require.Error(t, err, ep)
	}

	p, err := New(Endpoint+"/", keys)
	require.NoError(t, err)
	require.Equal(t, "/secretmanager", p.endpoint.Path)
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

		_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
		require.Error(t, err, tc.name)
		if tc.want {

			require.Equal(t, []signer.Key{key}, got, tc.name)
		} else {

			require.Empty(t, got, tc.name)
		}
		srv.Close()
	}
}

// 200 응답만 키가 받아들여졌다는 증거로 알린다(KeySource.Accepted). 다른 상태 코드는 게이트웨이가 인증 전에 줄
// 수도 있다. 성공한 Fetch 는 상세와 값, 두 요청이다.
func TestFetch_ReportsAcceptedKeyOnlyOn200(t *testing.T) {

	cases := []struct {
		name   string
		handle func(w http.ResponseWriter, r *http.Request)
		want   int
	}{
		{name: "success", want: 2},
		{name: "gateway auth failed", handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "200"}})
		}},
		{name: "gateway permission denied", handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "210"}})
		}},
		{name: "not found", handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"errorCode": "300"}})
		}},
		{name: "server error", handle: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 500, map[string]any{})
		}},
	}
	for _, tc := range cases {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, handle: tc.handle}
		srv := httptest.NewTLSServer(f)

		var got []signer.Key
		key := signer.Key{AccessKey: testAK, SecretKey: testSK}
		p, err := New(srv.URL+"/secretmanager", staticKeys{key: key, accepted: &got}, WithHTTPClient(srv.Client()))
		require.NoError(t, err)

		_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
		if tc.want == 0 {

			require.Error(t, err, tc.name)
			require.Empty(t, got, tc.name)
		} else {

			require.NoError(t, err, tc.name)
			require.Len(t, got, tc.want, tc.name)
			require.Equal(t, key, got[0], tc.name)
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

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	apiErr, ok := errors.AsType[*APIError](err)
	require.True(t, ok)
	require.Equal(t, http.StatusFound, apiErr.HTTPStatus)
	require.Zero(t, leaked.Load())
}

// 큰 오류 응답(예: 게이트웨이의 HTML 오류 페이지)도 APIError 로 분류돼야 일시적인지 판단된다.
func TestFetch_LargeErrorBodyIsStillAPIError(t *testing.T) {

	f := &fakeNCP{handle: func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(strings.Repeat("<html>", MaxResponseBytes)))
	}}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	_, ok := errors.AsType[*APIError](err)
	require.True(t, ok)
	require.True(t, apierr.IsTemporary(err))
}

// 키를 버리면 다음 요청이 다른 키를 쓰는 401(교체된 임시 키, 바뀐 키 파일)은 일시적이다. 영구 실패로 보면
// 다음 poll 까지 Ready=False 로 남는다. 다른 키도 거절되면 키를 바꿔서 풀리는 실패가 아니므로 영구 실패다.
// 요청 안에서 다시 시도하지 않는다.
func TestFetch_RejectedKeyIsTemporaryOnlyWhenTheNextKeyDiffers(t *testing.T) {

	good := signer.Key{AccessKey: testAK, SecretKey: testSK}
	old := signer.Key{AccessKey: "OLD", SecretKey: "OLD"}
	wrong := signer.Key{AccessKey: "WRONG", SecretKey: "WRONG"}

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()

	p, err := New(srv.URL+"/secretmanager", &rotatingKeys{keys: []signer.Key{old, good}}, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.ErrorContains(t, err, "authentication failed")
	require.True(t, apierr.IsTemporary(err))
	require.EqualValues(t, 1, f.calls.Load(), "no hidden retry inside the request")

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.NoError(t, err)
	require.Equal(t, "v", string(v.Data))

	p, err = New(srv.URL+"/secretmanager", &rotatingKeys{keys: []signer.Key{old, wrong}}, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.True(t, apierr.IsTemporary(err))
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: testSecretID})
	require.ErrorContains(t, err, "authentication failed")
	require.False(t, apierr.IsTemporary(err), "the next key was rejected too")
}

// 경로에 넣는 ID 는 한 번만 이스케이프한다. 이스케이프한 값을 URL.Path(풀린 형태)에 넣으면 보낼 때 다시
// 이스케이프해 다른 경로(% 가 %25)로 나간다. 지금은 ID 규칙(영문자와 숫자)이 막지만, 경로를 만드는 곳이 규칙에
// 기대지 않게 한다.
func TestFetch_EscapesThePathOnce(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.EscapedPath(), "/values") {

			writeJSON(w, http.StatusOK,
				map[string]any{"code": "SUCCESS", "data": map[string]any{"decryptedSecretChain": f.chain}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"code": "SUCCESS", "data": map[string]any{"updateDate": testUpdateDate}})
	}
	p := newTestProvider(t, f)

	_, err := p.fetch(context.Background(), "a b%/c")
	require.NoError(t, err)
	require.Equal(t, []string{
		"/secretmanager/api/v1/secrets/a%20b%25%2Fc",
		"/secretmanager/api/v1/secrets/a%20b%25%2Fc/values",
	}, f.paths)
}

// 값 캐시와 이름 맵도 서명, 목록 실패를 캐시해 두는 시간, 다시 읽기 간격(relistAfter)과 같은 시계로 만료를
// 판단한다. 시계가 갈라지면 테스트가 캐시 만료와 backoff 를 함께 옮길 수 없다.
func TestCachesUseTheProviderClock(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{chain: map[string]any{"active": "v"},
		list: []map[string]any{{"secretId": testSecretID, "secretName": "db-pass", "secretStatus": statusEnabled}}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Minute}), WithClock(func() time.Time { return now }))

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.EqualValues(t, 3, f.calls.Load(), "list, detail, values")

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.EqualValues(t, 3, f.calls.Load(), "cached")

	now = now.Add(time.Minute)
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.EqualValues(t, 6, f.calls.Load(), "both caches expired on the provider's clock")
}

// WithCache 의 Config.Now 와 WithClock 을 함께 주면 WithClock 이 모든 곳의 시계다. 캐시만 다른 시계를 쓰면 캐시 만료와
// 서명, backoff 가 서로 다른 시간을 본다.
func TestWithClockWinsOverCacheNow(t *testing.T) {

	start := time.Unix(1_800_000_000, 0)
	now := start
	f := &fakeNCP{chain: map[string]any{"active": "v"},
		list: []map[string]any{{"secretId": testSecretID, "secretName": "db-pass", "secretStatus": statusEnabled}}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Minute, Now: func() time.Time { return start }}),
		WithClock(func() time.Time { return now }))

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.EqualValues(t, 3, f.calls.Load(), "list, detail, values")

	now = now.Add(time.Minute)
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.EqualValues(t, 6, f.calls.Load(), "the caches expired on the WithClock clock, not on Config.Now")
}
