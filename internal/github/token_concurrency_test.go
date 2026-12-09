package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/httpbody"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// tokenServer 토큰별로 동시에 처리 중인 요청 수를 센다. hold 가 있으면 그 토큰의 요청은 hold 가 닫히거나 요청이
// 취소될 때까지 응답하지 않는다.
type tokenServer struct {
	mu       sync.Mutex
	inFlight map[string]int
	maxSeen  map[string]int
	sent     map[string]int
	started  chan string
	hold     map[string]chan struct{}
	respond  func(r *http.Request) *http.Response
}

func newTokenServer() *tokenServer {

	return &tokenServer{
		inFlight: map[string]int{}, maxSeen: map[string]int{}, sent: map[string]int{},
		started: make(chan string, 64), hold: map[string]chan struct{}{},
	}
}

func (s *tokenServer) RoundTrip(r *http.Request) (*http.Response, error) {

	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")

	s.mu.Lock()
	s.inFlight[tok]++
	s.sent[tok]++
	s.maxSeen[tok] = max(s.maxSeen[tok], s.inFlight[tok])
	hold := s.hold[tok]
	respond := s.respond
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.inFlight[tok]--
		s.mu.Unlock()
	}()

	s.started <- tok

	if hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():

			return nil, r.Context().Err()
		}
	} else {

		time.Sleep(5 * time.Millisecond)
	}

	if respond != nil {

		return respond(r), nil
	}
	if strings.Contains(r.URL.Path, "/contents/") {

		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
			Type: "file", Encoding: "base64", Content: b64WithNewline("k: v\n"),
			Path: contentsPath(r), SHA: "s"}), nil
	}

	return jsonResp(http.StatusOK, []any{}), nil
}

// count m 에서 토큰 "tok" 의 값.
func (s *tokenServer) count(m map[string]int) int {

	s.mu.Lock()
	defer s.mu.Unlock()

	return m["tok"]
}

// requireNoSlotHeld 끝난 요청이 자리를 잡고 있거나 기다리는 것으로 남지 않았다.
func requireNoSlotHeld(t *testing.T, g *TokenGate) {

	t.Helper()

	g.mu.Lock()
	defer g.mu.Unlock()

	require.Empty(t, g.lanes, "every finished request gave its slot back")
}

func valuesRef(t *testing.T, i int) ContentRef {

	return mustContentRef(t,
		ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: fmt.Sprintf("app-%d/values.yaml", i)})
}

// GitHub 는 secondary rate limit 을 피하려면 한 사용자의 요청을 동시에 보내지 말고 차례로 보내라고 안내한다. 같은
// TokenGate 를 쓰는 Fetcher 와 AccessChecker 를 합쳐 한 토큰의 요청은 한 번에 하나만 나간다.
func TestTokenGate_SendsOneRequestAtATimePerToken(t *testing.T) {

	srv := newTokenServer()
	gate := NewTokenGate(nil)
	hc := &http.Client{Transport: srv}
	f := NewFetcher(Options{HTTPClient: hc, TokenGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, TokenGate: gate})

	var wg sync.WaitGroup
	for i := range 8 {

		wg.Go(func() {
			_, _, err := f.Fetch(context.Background(), valuesRef(t, i), "tok")
			require.NoError(t, err)
		})
		wg.Go(func() {
			require.NoError(t, checkErr(c.CheckAccess(context.Background(), fmt.Sprintf("github.com/org-%d", i), "tok")))
		})
	}
	wg.Wait()

	require.Equal(t, 16, srv.count(srv.sent))
	require.Equal(t, 1, srv.count(srv.maxSeen), "requests with one token are sent one at a time")
	requireNoSlotHeld(t, gate)
}

// 한 토큰의 요청이 오래 걸려도 다른 토큰의 요청은 기다리지 않는다.
func TestTokenGate_OtherTokensAreNotHeldUp(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["slow"] = release
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})

	done := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "slow")
		done <- err
	}()
	require.Equal(t, "slow", <-srv.started)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err := f.Fetch(ctx, valuesRef(t, 1), "fast")
	require.NoError(t, err)

	close(release)
	require.NoError(t, <-done)
}

// 자리를 기다리는 요청은 ctx 가 끝나면 보내지 않고 돌아간다. 응답을 받지 못한 다른 실패처럼 일시적 실패다. 기다리던
// 요청은 자리를 잡지 않으므로 앞 요청이 끝나면 다음 요청은 바로 나간다.
func TestTokenGate_WaitForSlotEndsWithTheContext(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["tok"] = release
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})

	done := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "tok")
		done <- err
	}()
	<-srv.started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, _, err := f.Fetch(ctx, valuesRef(t, 1), "tok")
	require.Error(t, err)
	require.True(t, apierr.IsTemporary(err), "got %v", err)
	require.Equal(t, 1, srv.count(srv.sent), "the waiting request is not sent")

	close(release)
	require.NoError(t, <-done)

	srv.mu.Lock()
	delete(srv.hold, "tok")
	srv.mu.Unlock()

	_, _, err = f.Fetch(context.Background(), valuesRef(t, 2), "tok")
	require.NoError(t, err)
	require.Equal(t, 2, srv.count(srv.sent))
	requireNoSlotHeld(t, f.api.gate)
}

// 기다리는 동안 앞 요청이 rate limit 을 받으면, 자리를 얻은 요청도 보내지 않고 그 대기를 돌려준다. 막힌 토큰의
// 요청은 자리를 기다리지도 잡지도 않는다.
func TestTokenGate_RequestWaitingForSlotHonoursALimitOpenedMeanwhile(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["tok"] = release
	srv.respond = func(*http.Request) *http.Response { return secondaryLimited() }
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})

	first := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "tok")
		first <- err
	}()
	<-srv.started

	second := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 1), "tok")
		second <- err
	}()

	close(release)
	require.ErrorAs(t, <-first, new(*RateLimitError))
	require.ErrorAs(t, <-second, new(*RateLimitError))
	require.Equal(t, 1, srv.count(srv.sent), "the waiting request is not sent into the open limit")

	_, _, err := f.Fetch(context.Background(), valuesRef(t, 2), "tok")
	require.ErrorAs(t, err, new(*RateLimitError))
	require.Equal(t, 1, srv.count(srv.sent))
	requireNoSlotHeld(t, f.api.gate)
}

// 자리는 응답 바디를 닫을 때 돌려준다. 바디를 받는 동안 같은 토큰의 다음 요청이 나가면 GitHub 쪽에서는 두 요청이
// 함께 처리된다. 바디를 두 번 닫아도 자리는 한 번만 돌려준다.
func TestTokenGate_HoldsTheSlotUntilTheBodyIsClosed(t *testing.T) {

	srv := newTokenServer()
	api := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}}).api

	send := func() (*http.Response, error) {

		req, err := newRequest(context.Background(), "https://api.github.com/orgs/acme/repos", "test-slot", "tok")
		require.NoError(t, err)

		return api.do(req)
	}

	first, err := send()
	require.NoError(t, err)
	<-srv.started

	second := make(chan error, 1)
	go func() {
		resp, err := send()
		if err == nil {

			httpbody.DrainAndClose(resp.Body)
		}
		second <- err
	}()

	select {
	case <-srv.started:
		t.Fatal("a request with the same token was sent while the previous response's body was still open")
	case <-time.After(100 * time.Millisecond):
	}

	httpbody.DrainAndClose(first.Body)
	require.NotPanics(t, func() { _ = first.Body.Close() }, "closing the body again does not release the slot twice")

	require.Equal(t, "tok", <-srv.started)
	require.NoError(t, <-second)
	require.Equal(t, 1, srv.count(srv.maxSeen))
	requireNoSlotHeld(t, api.gate)
}

// 요청 하나의 시간 제한은 자리를 잡은 뒤부터 잰다. 같은 토큰의 앞 요청을 기다린 시간까지 세면, 앞 요청이 조금
// 오래 걸린 것만으로 프로브는 보내 보지도 못하고 timeout 으로 끝나고, 그 결과가 GitHub 의 일시적 실패로 캐시돼 같은
// 조직과 토큰을 쓰는 OctoRepository 모두에 AccessCheckFailed 로 남는다.
func TestAccessChecker_TimeoutStartsOnceTheSlotIsHeld(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["tok"] = release
	gate := NewTokenGate(nil)
	hc := &http.Client{Transport: srv}
	f := NewFetcher(Options{HTTPClient: hc, TokenGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, TokenGate: gate})
	c.api.timeout = 200 * time.Millisecond

	fetched := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "tok")
		fetched <- err
	}()
	<-srv.started

	probed := make(chan error, 1)
	go func() { probed <- checkErr(c.CheckAccess(context.Background(), "github.com/acme", "tok")) }()

	// 프로브의 시간 제한보다 오래 자리를 기다리게 한다.
	time.Sleep(2 * c.api.timeout)
	srv.mu.Lock()
	delete(srv.hold, "tok")
	srv.mu.Unlock()
	close(release)

	require.NoError(t, <-fetched)
	require.NoError(t, <-probed, "the probe's own time limit starts when it is sent")
	require.Equal(t, 2, srv.count(srv.sent))
	requireNoSlotHeld(t, gate)
}

// 호출자가 준 http.Client 에 시간 제한이 없어도 요청 하나에는 시간 제한이 걸린다. 걸리지 않으면 응답하지 않는 요청이
// 그 토큰의 자리를 끝없이 잡아, 그 토큰의 다른 요청은 하나도 나가지 못한다.
func TestFetcher_RequestTimeoutAppliesWithACallersClient(t *testing.T) {

	srv := newTokenServer()
	srv.hold["tok"] = make(chan struct{})
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})
	f.api.timeout = 50 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, _, err := f.Fetch(ctx, valuesRef(t, 0), "tok")
	require.Error(t, err)
	require.True(t, apierr.IsTemporary(err), "got %v", err)
	require.Less(t, time.Since(start), 2*time.Second, "the request's own time limit ended it, not the caller's context")
	requireNoSlotHeld(t, f.api.gate)
}

// 자리를 기다리는 시간에는 상한이 있다. 넘으면 보내지 않고 ErrTokenBusy 를 돌려준다. 워커가 한 토큰의 줄에서 앞
// 요청들이 끝날 때까지 서 있으면, 다른 토큰의 reconcile 은 그 토큰과 상관없이 빈 워커를 기다린다. GitHub 가 알려준
// 것이 아니므로 일시적 실패(apierr)도 rate limit 도 아니다.
func TestTokenGate_WaitForSlotIsBounded(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["tok"] = release
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})
	f.api.gate.slotWait = 50 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "tok")
		done <- err
	}()
	<-srv.started

	var m dto.Metric
	busy := ovmetrics.RequestsSuppressedTotal.WithLabelValues(kindContents, "token_busy")
	require.NoError(t, busy.Write(&m))
	before := m.GetCounter().GetValue()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err := f.Fetch(ctx, valuesRef(t, 1), "tok")
	require.ErrorIs(t, err, ErrTokenBusy)
	require.False(t, apierr.IsTemporary(err), "local queueing is not a GitHub failure")
	_, limited := RetryAfterFor(err)
	require.False(t, limited, "local queueing is not a GitHub rate limit")
	require.Equal(t, 1, srv.count(srv.sent), "the request that gave up waiting is not sent")
	require.NoError(t, busy.Write(&m))
	require.Equal(t, before+1, m.GetCounter().GetValue())

	close(release)
	require.NoError(t, <-done)
	requireNoSlotHeld(t, f.api.gate)
}

// 차례를 기다리다 돌아간 검증은 캐시하지 않는다. 캐시하면 같은 조직과 토큰을 쓰는 OctoRepository 모두가, 이 컨트롤러
// 안에서 줄이 길었다는 이유만으로 check-failure TTL 동안 같은 실패를 읽는다. 다음 검증은 프로브를 보낸다.
func TestAccessChecker_DoesNotCacheTokenBusy(t *testing.T) {

	srv := newTokenServer()
	release := make(chan struct{})
	srv.hold["tok"] = release
	gate := NewTokenGate(nil)
	gate.slotWait = 50 * time.Millisecond
	hc := &http.Client{Transport: srv}
	f := NewFetcher(Options{HTTPClient: hc, TokenGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, TokenGate: gate})

	fetched := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(context.Background(), valuesRef(t, 0), "tok")
		fetched <- err
	}()
	<-srv.started

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
	require.ErrorIs(t, err, ErrTokenBusy)
	_, failed := errors.AsType[*AccessCheckError](err)
	require.False(t, failed, "not reported as GitHub failing to answer")

	srv.mu.Lock()
	delete(srv.hold, "tok")
	srv.mu.Unlock()
	close(release)
	require.NoError(t, <-fetched)

	require.NoError(t, checkErr(c.CheckAccess(context.Background(), "github.com/acme", "tok")))
	require.Equal(t, 2, srv.count(srv.sent), "the probe that was not sent is not remembered")
	requireNoSlotHeld(t, gate)
}

// 커밋 조회가 차례를 기다리다 돌아가면 Fetch 전체가 ErrTokenBusy 다. RevisionLookupError 로 돌려주면 내용이 바뀐
// 동기화가 RevisionUnresolved 로 기록된다. 커밋 조회가 실패한 것이 아니라 보내지 않았을 뿐이고, 곧 다시 시도하면
// 내용은 304 로(한도를 쓰지 않고) 다시 받는다.
func TestFetcher_CommitLookupThatGaveUpWaitingFailsTheFetch(t *testing.T) {

	gate := NewTokenGate(nil)
	gate.slotWait = 50 * time.Millisecond
	unblock := make(chan struct{})
	defer close(unblock)

	var api apiClient
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Path, "/contents/"):
			// 응답 바디를 닫기 전에 같은 토큰의 다른 요청이 줄을 선다. 이 바디를 닫으면 자리는 그 요청에게 간다.
			go func() {
				req, _ := newRequest(context.Background(), "https://api.github.com/orgs/acme/repos", "test-other", "tok")
				if resp, err := api.do(req); err == nil {

					httpbody.DrainAndClose(resp.Body)
				}
			}()
			require.Eventually(t, func() bool {
				gate.mu.Lock()
				defer gate.mu.Unlock()

				return gate.lanes[fingerprintOf("tok")].users == 2
			}, time.Second, time.Millisecond)

			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(), Type: "file", Encoding: "base64",
				Content: b64WithNewline("k: v\n"), Path: contentsPath(r), SHA: "blob"}), nil
		case strings.Contains(r.URL.Path, "/orgs/"):
			<-unblock

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusOK, []commitResp{{SHA: "commit", URL: commitURL(r, "commit")}}), nil
	}

	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}, TokenGate: gate, RevisionFromCommit: true})
	api = f.api

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err := f.Fetch(ctx, valuesRef(t, 0), "tok")
	require.ErrorIs(t, err, ErrTokenBusy)
	_, failed := errors.AsType[*RevisionLookupError](err)
	require.False(t, failed, "a lookup that was not sent is not a failed lookup")
}

// transport 가 panic 해도 자리는 돌려준다. 그러지 않으면 그 토큰의 요청은 다시 나가지 못한다.
func TestTokenGate_PanicReleasesTheSlot(t *testing.T) {

	srv := newTokenServer()
	panicked := false
	srv.respond = func(r *http.Request) *http.Response {
		if !panicked {

			panicked = true
			panic("transport bug")
		}

		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
			Type: "file", Encoding: "base64", Content: b64WithNewline("k: v\n"),
			Path: contentsPath(r), SHA: "s"})
	}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: srv}})

	require.Panics(t, func() { _, _, _ = f.Fetch(context.Background(), valuesRef(t, 0), "tok") })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err := f.Fetch(ctx, valuesRef(t, 1), "tok")
	require.NoError(t, err)
	requireNoSlotHeld(t, f.api.gate)
}
