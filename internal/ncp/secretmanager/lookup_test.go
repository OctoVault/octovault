package ncpsm

import (
	"github.com/octovault/octovault/internal/ttlcache"

	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ncp/signer"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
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
func TestFetch_ByNameAcrossPages(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(45)}
	p := newTestProvider(t, f)

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: "s-44"})
	require.NoError(t, err)
	require.Equal(t, "v", string(v.Data))
	require.Equal(t, 3, f.countPaths(listPath))
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+fmt.Sprintf("%064x", 44)+"/values"))

	// 이름 맵도 캐시한다. 다른 이름을 찾아도 목록을 다시 읽지 않는다.
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "s-1"})
	require.NoError(t, err)
	require.Equal(t, 3, f.countPaths(listPath))
}

// 요청 지표는 NCP 에 간 호출을 operation 별로 센다. 이름 맵(목록 전체, 여러 페이지)을 읽는 것이 list 요청 하나,
// 값(상세와 값)을 읽는 것이 get 요청 하나다. 캐시가 답한 조회는 세지 않는다.
func TestFetch_CountsListAndValueRequests(t *testing.T) {

	count := func(operation string) (float64, uint64) {

		var c, h dto.Metric
		require.NoError(t, ovmetrics.ExternalRequestsTotal.WithLabelValues(
			extsrc.ProviderNcpSecretManager, operation, ovmetrics.ResultOK).Write(&c))
		require.NoError(t, ovmetrics.ExternalRequestDuration.WithLabelValues(
			extsrc.ProviderNcpSecretManager, operation).(prometheus.Metric).Write(&h))

		return c.GetCounter().GetValue(), h.GetHistogram().GetSampleCount()
	}
	listBefore, listSamplesBefore := count(ovmetrics.OperationList)
	getBefore, getSamplesBefore := count(ovmetrics.OperationGet)
	requireCounts := func(lists, gets int, msg string) {

		list, listSamples := count(ovmetrics.OperationList)
		get, getSamples := count(ovmetrics.OperationGet)
		require.Equal(t, listBefore+float64(lists), list, msg)
		require.Equal(t, listSamplesBefore+uint64(lists), listSamples, msg)
		require.Equal(t, getBefore+float64(gets), get, msg)
		require.Equal(t, getSamplesBefore+uint64(gets), getSamples, msg)
	}

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(45)}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "s-44"})
	require.NoError(t, err)
	requireCounts(1, 1, "the name list (two pages, one list request) and the value")

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "s-1"})
	require.NoError(t, err)
	requireCounts(1, 2, "the name map is cached; only the value is read")

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "s-44", Stage: StagePrevious})
	require.Error(t, err, "no previous stage")
	requireCounts(1, 2, "served from the cache: no request")
}

func TestFetch_ByNameErrors(t *testing.T) {

	dup := append(secretsNamed(2),
		map[string]any{"secretId": testSecretID, "secretName": "s-1", "secretStatus": statusEnabled})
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

		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: tc.secret})
		if tc.wantErr == "" {

			require.NoError(t, err, tc.name)
			continue
		}
		require.ErrorContains(t, err, tc.wantErr, tc.name)
	}
}

// 목록 조회 오류도 APIError 로 분류하고, 시크릿 ID 대신 "list secrets" 로 알린다.
func TestFetch_ByNameListError(t *testing.T) {

	f := &fakeNCP{}
	f.handle = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "210"}})
	}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	require.Contains(t, err.Error(), "list secrets")
	require.Contains(t, err.Error(), "View/getSecretList")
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
func TestFetch_ByNameRetriesWhenListChanges(t *testing.T) {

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
			_, err := p.Fetch(context.Background(), extsrc.Ref{Name: name})
			require.NoError(t, err, tc.name+" "+name)
		}
		// 첫 시도 2쪽 + 다시 읽은 2쪽.
		require.Equal(t, 4, f.countPaths(listPath), tc.name)
	}
}

func TestFetch_ByNameGivesUpWhenListKeepsChanging(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(30)}
	n := 1000
	f.beforeList = func(page int) {
		if page == 2 {

			n++
			f.list = append([]map[string]any{secret(n, fmt.Sprintf("new-%d", n))}, f.list...)
		}
	}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "s-1"})
	require.ErrorContains(t, err, "kept changing")
	require.Equal(t, 2*listAttempts, f.countPaths(listPath))
}

// totalPageNo 가 없는 응답이면 빈 페이지가 나올 때까지 읽는다.
func TestFetch_ByNameWithoutTotals(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: secretsNamed(25), omitTotals: true}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "s-25"})
	require.NoError(t, err)
	require.Equal(t, 3, f.countPaths(listPath))
}

// 목록의 ID 도 경로에 들어가므로 같은 규칙으로 확인하고, 이상한 ID 로는 요청하지 않는다.
func TestFetch_ByNameRejectsInvalidListIDs(t *testing.T) {

	for _, id := range []string{"..", "a/b", "", "short"} {
		f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{{"secretId": id, "secretName": "evil"}}}
		p := newTestProvider(t, f)

		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "evil"})
		require.ErrorContains(t, err, "invalid secret id", id)
		require.Equal(t, 1, len(f.paths), id)
	}
}

// 목록 조회가 실패하면 잠시 다시 요청하지 않는다. 실패는 캐시되지 않으므로, 막지 않으면 이름을 쓰는
// OctoVault 마다 reconcile 할 때마다 목록을 다시 읽는다.
func TestFetch_ByNameListFailureIsNotRetriedImmediately(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{}
	f.handle = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 401, map[string]any{"error": map[string]any{"errorCode": "210"}})
	}
	p := newTestProvider(t, f, WithClock(func() time.Time { return now }))

	// 호출자의 ctx 가 이미 끝나서 난 실패는 기억하지 않는다.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Fetch(canceled, extsrc.Ref{Name: "db-pass"})
	require.ErrorIs(t, err, context.Canceled)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "View/getSecretList")
	require.EqualValues(t, 1, f.calls.Load())

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "other"})
	require.ErrorContains(t, err, "not retried for")
	require.EqualValues(t, 1, f.calls.Load())

	// 같은 실패는 같은 문구여야 한다. 시각이 들어가면 실패가 이어지는 동안 poll 마다 status 를 다시 쓴다.
	now = now.Add(time.Second)
	_, again := p.Fetch(context.Background(), extsrc.Ref{Name: "other"})
	require.Equal(t, err.Error(), again.Error())

	now = now.Add(listRetryAfter + time.Second)
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.Error(t, err)
	require.EqualValues(t, 2, f.calls.Load())
}

// 목록 조회 실패는 처음 그 실패를 받은 호출자에게도, 캐시에서 받는 다음 호출자에게도 같은 문구다. 문구가 다르면
// 실패가 이어지는 동안 listRetry 마다 status 가 두 문구 사이를 오가며 다시 쓰인다.
func TestFetch_ByNameListFailureHasOneMessage(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{}
	f.handle = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 500, map[string]any{"error": map[string]any{"errorCode": "999"}})
	}
	p := newTestProvider(t, f, WithClock(func() time.Time { return now }))

	_, first := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.Error(t, first)
	_, cached := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.EqualValues(t, 1, f.calls.Load())
	require.Equal(t, first.Error(), cached.Error())
	require.ErrorContains(t, first, "not retried for")
}

// evictValue 값 캐시(MaxEntries 1)에 다른 시크릿을 ID 로 읽어 넣어, 앞서 읽은 값을 밀어낸다. 다음 조회가 NCP 로
// 가게 한다. ID 로 읽으므로 이름 맵은 건드리지 않는다.
func evictValue(t *testing.T, p *Provider) {

	t.Helper()

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: fmt.Sprintf("%064x", 99)})
	require.NoError(t, err)
}

// 같은 이름으로 지우고 다시 만들면 ID 가 바뀐다. 캐시한 ID 가 없다고 나오면 이름을 한 번 다시 찾는다.
func TestFetch_ByNameFollowsRecreatedSecret(t *testing.T) {

	oldID, newID := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Hour, MaxEntries: 1}))

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)

	// 값 캐시에서 밀어내 다음 조회가 NCP 로 가게 하고, 옛 ID 는 501001 로 답하게 한다.
	evictValue(t, p)
	f.list = []map[string]any{secret(2, "db-pass")}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, oldID) {

			writeJSON(w, 404, map[string]any{"error": map[string]any{"errorCode": "501001"}})
			return
		}

		f.serveSecret(w, r)
	}

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+newID+"/values"))
	require.Equal(t, 2, f.countPaths(listPath))

	// ID 로 직접 가리킨 시크릿이 없으면 이름을 다시 찾지 않는다.
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: oldID})
	require.ErrorContains(t, err, "501001")
	require.Equal(t, 2, f.countPaths(listPath))
}

// 낡은 이름 하나 때문에 맵을 다시 읽다 실패해도, 이전 맵은 그대로 남아 다른 이름은 계속 읽힌다. 맵을 먼저
// 지우면 다시 읽기가 실패한 뒤 모든 이름 조회가 목록 조회 실패로 끝난다.
func TestFetch_ByNameFailedRelistKeepsTheMap(t *testing.T) {

	oldID := fmt.Sprintf("%064x", 1)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass"), secret(2, "other")}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Hour, MaxEntries: 1}))

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)

	evictValue(t, p)
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, oldID):
			writeJSON(w, 404, map[string]any{"error": map[string]any{"errorCode": "501001"}})
		case strings.HasPrefix(r.URL.RequestURI(), listPath):
			writeJSON(w, 500, map[string]any{"error": map[string]any{"errorCode": "999"}})
		default:
			f.serveSecret(w, r)
		}
	}

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "501001", "the lookup's own error, not the failed relist")
	lists := f.countPaths(listPath)

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: "other"})
	require.NoError(t, err, "other names still resolve through the previous map")
	require.Equal(t, "v", string(v.Data))
	require.Equal(t, lists, f.countPaths(listPath), "and without another list request")
}

// 삭제를 예약한(REVOKE) 시크릿은 목록에 남지만 이름 맵에는 넣지 않는다. 같은 이름으로 다시 만든 시크릿과
// 겹쳐 "이름 중복"이 되지 않아야 한다.
func TestFetch_ByNameIgnoresRevokedSecrets(t *testing.T) {

	f := &fakeNCP{chain: map[string]any{"active": "v"},
		list: []map[string]any{secret(1, "db-pass", statusRevoked), secret(2, "db-pass")}}
	p := newTestProvider(t, f)

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.Equal(t, 1, f.countPaths("/secretmanager/api/v1/secrets/"+fmt.Sprintf("%064x", 2)+"/values"))

	// 삭제 예약만 남은 이름은 없는 이름이다.
	f2 := &fakeNCP{list: []map[string]any{secret(1, "gone", statusRevoked)}}
	_, err = newTestProvider(t, f2).Fetch(context.Background(), extsrc.Ref{Name: "gone"})
	require.ErrorContains(t, err, "no secret named")
}

// 캐시한 맵이 ENABLE 이라던 시크릿이 삭제 예약되어 501007 이 오면, 맵을 버리고 다시 찾아 새 시크릿을 쓴다.
func TestFetch_ByNameFollowsRevokedAndRecreatedSecret(t *testing.T) {

	oldID := fmt.Sprintf("%064x", 1)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Hour, MaxEntries: 1}))

	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)

	evictValue(t, p)
	f.list = []map[string]any{secret(1, "db-pass", statusRevoked), secret(2, "db-pass")}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, oldID) {

			writeJSON(w, 400, map[string]any{"error": map[string]any{"errorCode": "501007"}})
			return
		}

		f.serveSecret(w, r)
	}

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.Equal(t, 2, f.countPaths(listPath))
}

// 맵이 이미 읽을 수 없는 상태(DISABLE)라고 알고 있으면 501007 이 와도 목록을 다시 읽지 않는다. 다시 읽으면
// 비활성 시크릿을 이름으로 가리키는 항목이 reconcile 할 때마다 목록 전체를 읽는다.
func TestFetch_ByNameDisabledSecretDoesNotRelist(t *testing.T) {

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
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
		require.ErrorContains(t, err, "501007")
	}
	require.Equal(t, 1, f.countPaths(listPath))
}

// 목록은 ENABLE 이라는데 값 조회가 계속 501007 이면, 조회할 때마다 목록 전체를 다시 읽지 않는다. 다시 읽는 것은
// relistInterval 에 한 번이다.
func TestFetch_ByNameRelistHasACooldown(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{list: []map[string]any{secret(1, "db-pass")}}
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, fmt.Sprintf("%064x", 1)) {

			writeJSON(w, 400, map[string]any{"error": map[string]any{"errorCode": "501007"}})
			return
		}

		f.serveSecret(w, r)
	}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Hour}), WithClock(func() time.Time { return now }))

	for range 3 {
		_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
		require.ErrorContains(t, err, "501007")
	}
	require.Equal(t, 2, f.countPaths(listPath), "the first lookup and one forced relist")

	now = now.Add(relistInterval)
	_, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "501007")
	require.Equal(t, 3, f.countPaths(listPath))
}

// 다음 요청이 다른 키를 쓰는 401 은 목록 조회 실패로 listRetry 동안 붙잡아 두지 않는다. 붙잡으면 키가 바뀐
// 뒤에도 그동안 이름을 쓰는 조회가 모두 같은 401 로 실패한다. 다른 키도 거절되면 그때부터 붙잡는다.
func TestFetch_ByNameRejectedKeyIsNotHeldWhenTheNextKeyDiffers(t *testing.T) {

	now := time.Unix(1_800_000_000, 0)
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()

	old := signer.Key{AccessKey: "OLD", SecretKey: "OLD"}
	good := signer.Key{AccessKey: testAK, SecretKey: testSK}
	p, err := New(srv.URL+"/secretmanager", &rotatingKeys{keys: []signer.Key{old, good}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	require.NoError(t, err)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "authentication failed")
	require.True(t, apierr.IsTemporary(err))

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.Equal(t, "v", string(v.Data))

	wrong := signer.Key{AccessKey: "WRONG", SecretKey: "WRONG"}
	p, err = New(srv.URL+"/secretmanager", &rotatingKeys{keys: []signer.Key{old, wrong}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	require.NoError(t, err)

	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.True(t, apierr.IsTemporary(err))
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.False(t, apierr.IsTemporary(err))

	calls := f.calls.Load()
	_, err = p.Fetch(context.Background(), extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "not retried for")
	require.Equal(t, calls, f.calls.Load())
}

// lockedClock 뒤에서 목록을 다시 읽는 고루틴도 읽는 시계.
type lockedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *lockedClock) Now() time.Time {

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *lockedClock) Add(d time.Duration) {

	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// 이름 맵은 TTL 의 절반이 지나면 쓰는 동안 뒤에서 다시 읽는다. 조회는 그동안 기다리지 않고, 다시 읽기가 실패해도
// 아직 맞는 맵을 TTL 까지 쓴다. TTL 이 지나면 맵을 버리고 기다려서 새로 읽는다.
func TestFetch_ByNameMapIsRefreshedBeforeItExpires(t *testing.T) {

	ctx := context.Background()
	clk := &lockedClock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeNCP{chain: map[string]any{"active": "v"}, list: []map[string]any{secret(1, "db-pass")}}
	p := newTestProvider(t, f, WithCache(ttlcache.Config{TTL: time.Minute}), WithClock(clk.Now))

	_, err := p.Fetch(ctx, extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err)
	require.Equal(t, 1, f.countPaths(listPath))

	f.list = []map[string]any{secret(1, "db-pass"), secret(2, "new-pass")}
	clk.Add(30 * time.Second)
	_, err = p.Fetch(ctx, extsrc.Ref{Name: "db-pass"})
	require.NoError(t, err, "served from the map while it is re-read")
	require.Eventually(t, func() bool {
		_, err := p.Fetch(ctx, extsrc.Ref{Name: "new-pass"})
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "the background re-read found the new secret before the TTL")
	lists := f.countPaths(listPath)

	f.handle = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.RequestURI(), listPath) {

			writeJSON(w, 500, map[string]any{"error": map[string]any{"errorCode": "999"}})
			return
		}

		f.serveSecret(w, r)
	}
	clk.Add(30 * time.Second)
	_, err = p.Fetch(ctx, extsrc.Ref{Name: "new-pass"})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return f.countPaths(listPath) == lists+1 }, 5*time.Second, 10*time.Millisecond)
	for range 3 {
		_, err = p.Fetch(ctx, extsrc.Ref{Name: "db-pass"})
		require.NoError(t, err, "a failed re-read keeps the map")
	}
	require.Equal(t, lists+1, f.countPaths(listPath), "and is not retried before listRetry")

	clk.Add(30 * time.Second)
	_, err = p.Fetch(ctx, extsrc.Ref{Name: "db-pass"})
	require.ErrorContains(t, err, "errorCode=999", "past the TTL the map is gone and the list is read again")
}
