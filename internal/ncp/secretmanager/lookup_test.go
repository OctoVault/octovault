package ncpsm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/ncp/signer"
)

func secretsNamed(n int) []map[string]any {

	out := make([]map[string]any, 0, n)
	for i := range n {
		out = append(out, secret(i+1, fmt.Sprintf("s-%d", i+1)))
	}

	return out
}

func (f *fakeNCP) countPaths(prefix string) int {

	f.mu.Lock()
	defer f.mu.Unlock()

	n := 0
	for _, p := range f.paths {
		if strings.HasPrefix(p, prefix) {

			n++
		}
	}

	return n
}

const listPath = "/secretmanager/api/v1/secrets?"

// 이름은 목록을 끝까지 읽어 ID 로 바꾼다. 목록 요청의 쿼리(pageNo)도 서명에 들어가야 통과한다.
func TestGetSecret_ByNameAcrossPages(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(45)}
	p := newTestProvider(t, f)

	v, _, err := p.GetSecret(context.Background(), "s-44", "")
	require.NoError(t, err)
	require.Equal(t, "v", string(v))
	require.Equal(t, 3, f.countPaths(listPath))
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+fmt.Sprintf("%064x", 44)+"/values"))

	// 이름 맵도 캐시한다. 다른 이름을 찾아도 목록을 다시 읽지 않는다.
	_, _, err = p.GetSecret(context.Background(), "s-1", "")
	require.NoError(t, err)
	require.Equal(t, 3, f.countPaths(listPath))
}

func TestGetSecret_ByNameErrors(t *testing.T) {

	dup := append(secretsNamed(2), map[string]any{"secretId": testSecretID, "secretName": "s-1", "secretStatus": statusEnabled})
	cases := []struct {
		name    string
		list    []map[string]any
		secret  string
		wantErr string
	}{
		{name: "not found", list: secretsNamed(3), secret: "nope", wantErr: `no secret named "nope"`},
		{name: "names are case-sensitive", list: secretsNamed(3), secret: "S-1", wantErr: "no secret named"},
		{name: "duplicate name", list: dup, secret: "s-1", wantErr: "more than one secret"},
		{name: "unique name next to a duplicate", list: dup, secret: "s-2"},
		{name: "too many pages", list: secretsNamed(MaxListPages*20 + 1), secret: "s-1", wantErr: "refer to secrets by id"},
	}
	for _, tc := range cases {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, list: tc.list}
		p := newTestProvider(t, f)

		_, _, err := p.GetSecret(context.Background(), tc.secret, "")
		if tc.wantErr == "" {

			require.NoError(t, err, tc.name)
			continue
		}
		require.ErrorContains(t, err, tc.wantErr, tc.name)
	}
}

// 목록 조회 오류도 APIError 로 분류하고, 시크릿 ID 대신 "list secrets" 로 알린다.
func TestGetSecret_ByNameListError(t *testing.T) {

	f := &fakeNCP{}
	f.handle = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "210"}})
	}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), "db-pass", "")
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	require.Contains(t, err.Error(), "list secrets")
	require.Contains(t, err.Error(), "View/getSecretList")
}

func newTestRouter(t *testing.T, cfg RouterConfig) (*Router, map[string]*fakeNCP) {

	t.Helper()

	fakes := map[string]*fakeNCP{}
	urls := map[string]string{}
	var client *httptest.Server
	for _, n := range EndpointNames() {
		f := &fakeNCP{chain: map[string]any{"active": "from-" + n}}
		srv := httptest.NewTLSServer(f)
		t.Cleanup(srv.Close)
		fakes[n], urls[n], client = f, srv.URL+"/secretmanager", srv
	}

	// httptest 서버의 인증서는 서버마다 다르므로 검증을 끈 클라이언트를 쓴다(테스트 전용).
	hc := client.Client()
	hc.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

	r, err := newRouter(cfg, urls, staticKeys{key: signer.Key{AccessKey: testAK, SecretKey: testSK}}, WithHTTPClient(hc))
	require.NoError(t, err)

	return r, fakes
}

func TestRouter(t *testing.T) {

	ctx := context.Background()
	r, _ := newTestRouter(t, RouterConfig{Default: "KR", Allowed: []string{"kr-global"}})
	require.Equal(t, EndpointKR, r.Default())
	require.Equal(t, []string{EndpointKR, EndpointKRGlobal}, r.Endpoints())

	v, _, err := r.GetSecret(ctx, SecretRef{Secret: testSecretID})
	require.NoError(t, err)
	require.Equal(t, "from-kr", string(v))

	v, _, err = r.GetSecret(ctx, SecretRef{Endpoint: " Kr-Global ", Secret: testSecretID})
	require.NoError(t, err)
	require.Equal(t, "from-kr-global", string(v))

	for _, e := range []string{"https://evil.example", "jp"} {
		_, _, err = r.GetSecret(ctx, SecretRef{Endpoint: e, Secret: testSecretID})
		require.ErrorContains(t, err, "unknown NCP endpoint", e)
	}
}

// 허용하지 않은 엔드포인트로는 요청을 보내지 않는다.
func TestRouter_EndpointNotAllowed(t *testing.T) {

	r, fakes := newTestRouter(t, RouterConfig{Default: EndpointKR})
	require.Equal(t, []string{EndpointKR}, r.Endpoints())

	_, _, err := r.GetSecret(context.Background(), SecretRef{Endpoint: EndpointKRGlobal, Secret: testSecretID})
	require.ErrorIs(t, err, ErrEndpointNotAllowed)
	require.Zero(t, fakes[EndpointKRGlobal].calls.Load())
}

func TestNewRouter_RejectsUnknownEndpoints(t *testing.T) {

	keys := staticKeys{key: signer.Key{AccessKey: testAK, SecretKey: testSK}}

	_, err := NewRouter(RouterConfig{Default: "us"}, keys)
	require.ErrorContains(t, err, "unknown NCP endpoint")

	_, err = NewRouter(RouterConfig{Allowed: []string{"kr", "https://ocapi-kr.ncloud.com/secretmanager"}}, keys)
	require.ErrorContains(t, err, "unknown NCP endpoint")

	r, err := NewRouter(RouterConfig{}, keys)
	require.NoError(t, err)
	require.Equal(t, []string{EndpointKR}, r.Endpoints())
}

// secret 실제 목록 응답처럼 secretStatus 를 넣는다(기본 ENABLE).
func secret(id int, name string, status ...string) map[string]any {

	st := statusEnabled
	if len(status) > 0 {

		st = status[0]
	}

	return map[string]any{"secretId": fmt.Sprintf("%064x", id), "secretName": name, "secretStatus": st}
}

// 읽는 사이 목록이 바뀌면(오프셋 페이지가 밀림) 처음부터 다시 읽는다. 밀린 결과를 쓰면 하나뿐인 이름을
// 중복으로 보거나(같은 항목을 두 번 봄) 있는 이름을 없다고(건너뜀) TTL 동안 답한다.
func TestGetSecret_ByNameRetriesWhenListChanges(t *testing.T) {

	cases := []struct {
		name   string
		change func(f *fakeNCP)
	}{
		// 앞에 하나가 생기면 1쪽의 마지막 항목(s-20)이 2쪽에서 다시 보인다.
		{name: "created", change: func(f *fakeNCP) { f.list = append([]map[string]any{secret(999, "new-one")}, f.list...) }},
		// 앞에서 하나가 지워지면 2쪽의 첫 항목(s-22)이 1쪽으로 올라가 건너뛰어진다.
		{name: "deleted", change: func(f *fakeNCP) { f.list = f.list[1:] }},
		// 생성과 삭제가 함께 일어나 전체 개수는 그대로지만 하나를 건너뛴다.
		{name: "created and deleted", change: func(f *fakeNCP) {
			f.list = append([]map[string]any{secret(999, "new-one")}, f.list[:len(f.list)-1]...)
		}},
	}
	for _, tc := range cases {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(30)}
		changed := false
		f.beforeList = func(page int) {
			if page == 2 && !changed {

				changed = true
				tc.change(f)
			}
		}
		p := newTestProvider(t, f)

		for _, name := range []string{"s-20", "s-22"} {
			_, _, err := p.GetSecret(context.Background(), name, "")
			require.NoError(t, err, tc.name+" "+name)
		}
		// 첫 시도 2쪽 + 다시 읽은 2쪽.
		require.Equal(t, 4, f.countPaths(listPath), tc.name)
	}
}

func TestGetSecret_ByNameGivesUpWhenListKeepsChanging(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(30)}
	n := 1000
	f.beforeList = func(page int) {
		if page == 2 {

			n++
			f.list = append([]map[string]any{secret(n, fmt.Sprintf("new-%d", n))}, f.list...)
		}
	}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), "s-1", "")
	require.ErrorContains(t, err, "kept changing")
	require.Equal(t, 2*listAttempts, f.countPaths(listPath))
}

// totalPageNo 가 없는 응답이면 빈 페이지가 나올 때까지 읽는다.
func TestGetSecret_ByNameWithoutTotals(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(25), omitTotals: true}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), "s-25", "")
	require.NoError(t, err)
	require.Equal(t, 3, f.countPaths(listPath))
}

// 목록의 ID 도 경로에 들어가므로 같은 규칙으로 확인하고, 이상한 ID 로는 요청하지 않는다.
func TestGetSecret_ByNameRejectsInvalidListIDs(t *testing.T) {

	for _, id := range []string{"..", "a/b", "", "short"} {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{{"secretId": id, "secretName": "evil"}}}
		p := newTestProvider(t, f)

		_, _, err := p.GetSecret(context.Background(), "evil", "")
		require.ErrorContains(t, err, "invalid secret id", id)
		require.Equal(t, 1, len(f.paths), id)
	}
}

// 목록 조회가 실패하면 잠시 다시 요청하지 않는다. 실패는 캐시되지 않으므로, 막지 않으면 이름을 쓰는
// OctoVault 마다 reconcile 할 때마다 목록을 다시 읽는다.
func TestGetSecret_ByNameListFailureIsNotRetriedImmediately(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{}
	f.handle = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "210"}})
	}
	p := newTestProvider(t, f, WithClock(func() time.Time { return now }))

	// 호출자의 ctx 가 이미 끝나서 난 실패는 기억하지 않는다.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := p.GetSecret(canceled, "db-pass", "")
	require.ErrorIs(t, err, context.Canceled)

	_, _, err = p.GetSecret(context.Background(), "db-pass", "")
	require.ErrorContains(t, err, "View/getSecretList")
	require.EqualValues(t, 1, f.calls.Load())

	_, _, err = p.GetSecret(context.Background(), "other", "")
	require.ErrorContains(t, err, "not retried until")
	require.EqualValues(t, 1, f.calls.Load())

	now = now.Add(listRetryAfter + time.Second)
	_, _, err = p.GetSecret(context.Background(), "db-pass", "")
	require.Error(t, err)
	require.EqualValues(t, 2, f.calls.Load())
}

// 같은 이름으로 지우고 다시 만들면 ID 가 바뀐다. 캐시한 ID 가 없다고 나오면 이름을 한 번 다시 찾는다.
func TestGetSecret_ByNameFollowsRecreatedSecret(t *testing.T) {

	oldID, newID := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	p := newTestProvider(t, f, WithCache(CacheOptions{TTL: time.Hour}))

	_, _, err := p.GetSecret(context.Background(), "db-pass", "")
	require.NoError(t, err)

	// 값 캐시를 비워 다음 조회가 NCP 로 가게 하고, 옛 ID 는 501001 로 답하게 한다.
	p.cache.Delete(oldID)
	f.list = []map[string]any{secret(2, "db-pass")}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, oldID) {

			writeJSON(w, 404, map[string]any{"error": map[string]any{"errorCode": "501001"}})
			return
		}

		f.serveSecret(w, r)
	}

	_, _, err = p.GetSecret(context.Background(), "db-pass", "")
	require.NoError(t, err)
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+newID+"/values"))
	require.Equal(t, 2, f.countPaths(listPath))

	// ID 로 직접 가리킨 시크릿이 없으면 이름을 다시 찾지 않는다.
	_, _, err = p.GetSecret(context.Background(), oldID, "")
	require.ErrorContains(t, err, "501001")
	require.Equal(t, 2, f.countPaths(listPath))
}

// 삭제를 예약한(REVOKE) 시크릿은 목록에 남지만 이름 맵에는 넣지 않는다. 같은 이름으로 다시 만든 시크릿과
// 겹쳐 "이름 중복"이 되지 않아야 한다.
func TestGetSecret_ByNameIgnoresRevokedSecrets(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass", statusRevoked), secret(2, "db-pass")}}
	p := newTestProvider(t, f)

	_, _, err := p.GetSecret(context.Background(), "db-pass", "")
	require.NoError(t, err)
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+fmt.Sprintf("%064x", 2)+"/values"))

	// 삭제 예약만 남은 이름은 없는 이름이다.
	f2 := &fakeNCP{list: []map[string]any{secret(1, "gone", statusRevoked)}}
	_, _, err = newTestProvider(t, f2).GetSecret(context.Background(), "gone", "")
	require.ErrorContains(t, err, "no secret named")
}

// 캐시한 맵이 ENABLE 이라던 시크릿이 삭제 예약되어 501007 이 오면, 맵을 버리고 다시 찾아 새 시크릿을 쓴다.
func TestGetSecret_ByNameFollowsRevokedAndRecreatedSecret(t *testing.T) {

	oldID := fmt.Sprintf("%064x", 1)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	p := newTestProvider(t, f, WithCache(CacheOptions{TTL: time.Hour}))

	_, _, err := p.GetSecret(context.Background(), "db-pass", "")
	require.NoError(t, err)

	p.cache.Delete(oldID)
	f.list = []map[string]any{secret(1, "db-pass", statusRevoked), secret(2, "db-pass")}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, oldID) {

			writeJSON(w, 400, map[string]any{"error": map[string]any{"errorCode": "501007"}})
			return
		}

		f.serveSecret(w, r)
	}

	_, _, err = p.GetSecret(context.Background(), "db-pass", "")
	require.NoError(t, err)
	require.Equal(t, 2, f.countPaths(listPath))
}

// 맵이 이미 읽을 수 없는 상태(DISABLE)라고 알고 있으면 501007 이 와도 목록을 다시 읽지 않는다. 다시 읽으면
// 비활성 시크릿을 이름으로 가리키는 항목이 reconcile 할 때마다 목록 전체를 읽는다.
func TestGetSecret_ByNameDisabledSecretDoesNotRelist(t *testing.T) {

	f := &fakeNCP{list: []map[string]any{secret(1, "db-pass", "DISABLE")}}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/values") || strings.Contains(r.URL.Path, fmt.Sprintf("%064x", 1)) {

			writeJSON(w, 400, map[string]any{"error": map[string]any{"errorCode": "501007"}})
			return
		}

		f.serveSecret(w, r)
	}
	p := newTestProvider(t, f)

	for range 3 {
		_, _, err := p.GetSecret(context.Background(), "db-pass", "")
		require.ErrorContains(t, err, "501007")
	}
	require.Equal(t, 1, f.countPaths(listPath))
}
