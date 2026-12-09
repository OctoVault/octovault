package redirect

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOrigin(t *testing.T) {

	cases := map[string]string{
		"https://GHE.corp:443/api/v3": "https://ghe.corp",
		"https://ghe.corp/x":          "https://ghe.corp",
		"http://ghe.corp:80/x":        "http://ghe.corp",
		"http://ghe.corp/x":           "http://ghe.corp",
		"https://ghe.corp:8443/x":     "https://ghe.corp:8443",
		"https://[::1]:8443/x":        "https://[::1]:8443",
	}
	for raw, want := range cases {

		u, err := url.Parse(raw)
		require.NoError(t, err)
		require.Equal(t, want, Origin(u), raw)
	}
}

// recorder next 가 돌려주는 곳으로 리다이렉트하는 핸들러를 만들고, 받은 요청의 호스트와 경로를 기록한다.
type recorder struct{ paths []string }

func (r *recorder) handler(next func(path string) string) http.Handler {

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {

		r.paths = append(r.paths, req.Host+req.URL.Path)
		if loc := next(req.URL.Path); loc != "" {

			http.Redirect(w, req, loc, http.StatusFound)
			return
		}

		_, _ = w.Write([]byte("ok"))
	})
}

func get(t *testing.T, c *http.Client, rawURL string) *http.Response {

	t.Helper()
	resp, err := c.Get(rawURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	return resp
}

func originOf(t *testing.T, rawURL string) string {

	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)

	return Origin(u)
}

func TestSameOrigin_FollowsWithinTheOrigin(t *testing.T) {

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(path string) string {
		if path == "/old" {

			return "/new"
		}

		return ""
	}))
	defer srv.Close()

	resp := get(t, SameOrigin(srv.Client(), originOf(t, srv.URL)), srv.URL+"/old")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Len(t, rec.paths, 2)
}

// 다른 origin(다른 호스트나 포트, 같은 호스트의 다른 scheme)으로 가는 리다이렉트는 따라가지 않고 3xx 를 돌려준다.
// 조건부 요청 헤더는 처음 요청한 대상에 대한 것이다. 리다이렉트로 다른 대상을 요청할 때는 붙이지 않는다. 붙이면 그
// 대상이 같은 validator 로 304 를 주고, 호출자는 옛 대상에 대해 캐시한 결과를 새 대상의 응답으로 쓴다.
func TestSameOrigin_DropsPreconditionsOnRedirect(t *testing.T) {

	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {

			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
			return
		}

		seen = r.Header.Clone()
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/old", nil)
	require.NoError(t, err)
	for _, h := range preconditions {

		req.Header.Set(h, `"v1"`)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := SameOrigin(srv.Client(), originOf(t, srv.URL)).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.NotNil(t, seen, "the redirect was followed")
	for _, h := range preconditions {

		require.Empty(t, seen.Get(h), h)
	}
	require.Equal(t, "application/json", seen.Get("Accept"), "other headers are kept")
	require.Equal(t, `"v1"`, req.Header.Get("If-None-Match"), "the caller's request is not changed")
}

func TestSameOrigin_StopsAtAnotherOrigin(t *testing.T) {

	other := &recorder{}
	otherSrv := httptest.NewServer(other.handler(func(string) string { return "" }))
	defer otherSrv.Close()

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(string) string { return otherSrv.URL + "/stolen" }))
	defer srv.Close()

	resp := get(t, SameOrigin(srv.Client(), originOf(t, srv.URL)), srv.URL+"/x")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Empty(t, other.paths, "followed a redirect to another origin")

	// https 에서 같은 호스트의 http 로 가는 리다이렉트도 다른 origin 이다.
	https := originOf(t, strings.Replace(srv.URL, "http://", "https://", 1))
	resp = get(t, SameOrigin(srv.Client(), https), srv.URL+"/x")
	require.Equal(t, http.StatusFound, resp.StatusCode)
}

func TestSameOrigin_UnknownOriginFollowsNothing(t *testing.T) {

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(path string) string {
		if path == "/old" {

			return "/new"
		}

		return ""
	}))
	defer srv.Close()

	resp := get(t, SameOrigin(srv.Client(), ""), srv.URL+"/old")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, rec.paths, 1)
}

// 리다이렉트 고리는 MaxRequests 번 보낸 뒤 멈추고 마지막 3xx 를 돌려준다(일시적인 전송 실패가 아니다).
func TestSameOrigin_StopsAfterMaxRequests(t *testing.T) {

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(string) string { return "/loop" }))
	defer srv.Close()

	resp := get(t, SameOrigin(srv.Client(), originOf(t, srv.URL)), srv.URL+"/loop")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, rec.paths, MaxRequests)
}

// 호출자의 CheckRedirect 는 따라갈 리다이렉트를 줄일 수만 있다. 같은 origin 이라도 호출자가 막으면 멈추고,
// 호출자가 모두 허용해도 다른 origin 으로는 가지 않는다.
func TestSameOrigin_KeepsTheCallersPolicy(t *testing.T) {

	other := &recorder{}
	otherSrv := httptest.NewServer(other.handler(func(string) string { return "" }))
	defer otherSrv.Close()

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(path string) string {
		switch path {
		case "/old":
			return "/new"
		case "/away":
			return otherSrv.URL + "/stolen"
		}

		return ""
	}))
	defer srv.Close()

	strict := srv.Client()
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp := get(t, SameOrigin(strict, originOf(t, srv.URL)), srv.URL+"/old")
	require.Equal(t, http.StatusFound, resp.StatusCode, "followed a redirect the caller's policy stops")

	open := srv.Client()
	open.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	resp = get(t, SameOrigin(open, originOf(t, srv.URL)), srv.URL+"/away")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Empty(t, other.paths, "the caller's policy widened SameOrigin")
}

func TestNever(t *testing.T) {

	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(func(path string) string {
		if path == "/old" {

			return "/new"
		}

		return ""
	}))
	defer srv.Close()

	base := srv.Client()
	resp := get(t, Never(base), srv.URL+"/old")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, rec.paths, 1)
	require.Nil(t, base.CheckRedirect, "changed the caller's client")
}

func TestIsRedirect(t *testing.T) {

	for _, code := range []int{301, 302, 303, 307, 308} {

		require.True(t, IsRedirect(code), code)
	}
	for _, code := range []int{200, 300, 304, 305, 400} {

		require.False(t, IsRedirect(code), code)
	}
}

// 같은 origin 안의 루프로 MaxRequests 번 보낸 뒤 멈춘 응답만 Exhausted 다. 다른 origin 이라서 멈춘 응답은 아니다.
func TestExhausted_OnlyForALoopWithinTheOrigin(t *testing.T) {

	rec := &recorder{}
	loop := httptest.NewServer(rec.handler(func(path string) string { return path }))
	defer loop.Close()

	resp := get(t, SameOrigin(loop.Client(), originOf(t, loop.URL)), loop.URL+"/x")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, rec.paths, MaxRequests)
	require.True(t, Exhausted(resp))

	away := httptest.NewServer(rec.handler(func(string) string { return "https://elsewhere.example/x" }))
	defer away.Close()

	resp = get(t, SameOrigin(away.Client(), originOf(t, away.URL)), away.URL+"/x")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.False(t, Exhausted(resp))
}
