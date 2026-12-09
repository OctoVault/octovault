package github

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// cachingServer 경로마다 ETag 를 붙여 파일을 돌려주고, 그 ETag 로 온 조건부 요청에는 304 를 준다. 경로별로 마지막
// 요청이 조건부였는지 기록한다.
type cachingServer struct {
	content     string
	conditional map[string]bool
}

func (s *cachingServer) handle(r *http.Request) (*http.Response, error) {

	p := contentsPath(r)
	etag := `"e-` + p + `"`
	s.conditional[p] = r.Header.Get("If-None-Match") != ""
	if r.Header.Get("If-None-Match") == etag {

		return rawResp(http.StatusNotModified, "", nil), nil
	}

	resp := jsonResp(http.StatusOK,
		contentResp{URL: r.URL.String(),
			Type: "file", Encoding: "base64", Content: b64WithNewline(s.content), Path: p, SHA: "sha-" + p})
	resp.Header.Set("ETag", etag)

	return resp, nil
}

func fetchPath(t *testing.T, f *Fetcher, p string) []byte {

	t.Helper()

	v, _, err := f.Fetch(context.Background(),
		mustContentRef(t, ContentSpec{Organization: "github.com/o", Repository: "r", Path: p}), "tok")
	require.NoError(t, err)

	return v
}

// ETag 캐시는 항목 수가 아니라 바이트로 제한한다. 항목 하나가 1MB 에 가까운 파일을 담을 수 있으므로 항목 수(1024)만
// 제한하면 큰 파일 수백 개로 256Mi 메모리 한도를 넘는다. 한도를 넘으면 가장 오래 쓰지 않은 항목을 밀어내고, 밀려난
// 파일은 다음에 조건 없이 받는다.
func TestFetcher_ETagCacheIsBoundedByBytes(t *testing.T) {

	srv := &cachingServer{content: strings.Repeat("a", 1_000_000), conditional: map[string]bool{}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: &stubRT{t: t, handler: srv.handle}}})

	files := int(DefaultCacheBytes/1_000_000) + 4
	for i := range files {

		fetchPath(t, f, fmt.Sprintf("f%d.yaml", i))
	}

	fetchPath(t, f, fmt.Sprintf("f%d.yaml", files-1))
	require.True(t, srv.conditional[fmt.Sprintf("f%d.yaml", files-1)], "the most recent file is still cached")

	fetchPath(t, f, "f0.yaml")
	require.False(t, srv.conditional["f0.yaml"], "the oldest file was evicted to stay within the byte budget")
}

// 캐시에는 응답 바디(base64 를 담은 JSON, 내용의 약 1.37배)가 아니라 푼 내용과 SHA 만 둔다. 바이트 한도에 거의 꽉
// 차는 내용은 바디로 두면 넘치지만 푼 내용으로는 모두 남는다.
func TestFetcher_ETagCacheHoldsDecodedContent(t *testing.T) {

	srv := &cachingServer{content: strings.Repeat("a", 1_000_000), conditional: map[string]bool{}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: &stubRT{t: t, handler: srv.handle}}})

	files := int(DefaultCacheBytes/1_000_000) - 2
	for i := range files {

		fetchPath(t, f, fmt.Sprintf("f%d.yaml", i))
	}

	for i := range files {

		p := fmt.Sprintf("f%d.yaml", i)
		require.Equal(t, srv.content, string(fetchPath(t, f, p)))
		require.True(t, srv.conditional[p], "%s is still cached", p)
	}
}

// 조건부 요청을 끄면 캐시를 읽지 않으므로 만들지도 않는다. 만들면 쓰지 않을 바디로 메모리만 찬다.
func TestFetcher_NoETagCacheWhenConditionalRequestsDisabled(t *testing.T) {

	srv := &cachingServer{content: "k: v\n", conditional: map[string]bool{}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: &stubRT{t: t, handler: srv.handle}},
		DisableConditionalRequests: true})

	fetchPath(t, f, "values.yaml")
	fetchPath(t, f, "values.yaml")

	require.False(t, srv.conditional["values.yaml"])
	require.Zero(t, f.cache.Len(), "nothing is cached")
}

// 돌려준 내용을 호출자가 고쳐도 캐시한 내용은 바뀌지 않는다. 304 에는 처음 받은 내용을 그대로 돌려준다.
func TestFetcher_CachedContentIsNotSharedWithCallers(t *testing.T) {

	srv := &cachingServer{content: "k: v\n", conditional: map[string]bool{}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: &stubRT{t: t, handler: srv.handle}}})

	first := fetchPath(t, f, "values.yaml")
	copy(first, "XXXX")

	second := fetchPath(t, f, "values.yaml")
	require.True(t, srv.conditional["values.yaml"])
	require.Equal(t, "k: v\n", string(second))
	copy(second, "YYYY")

	require.Equal(t, "k: v\n", string(fetchPath(t, f, "values.yaml")))
}
