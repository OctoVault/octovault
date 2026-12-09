package github

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
)

// GitHub 에 닿지 못한 실패는 시도마다 접속한 주소가 달라도 같은 문구여야 한다. 문구는 OctoVault 의 status 로
// 가므로, 달라지면 장애가 이어지는 동안 poll 마다 status 를 다시 쓰고 Warning 이벤트를 새로 남긴다.
func TestFetcher_TransportFailure_HasStableMessage(t *testing.T) {

	ips := []string{"140.82.112.6", "140.82.121.4"}
	stub := &stubRT{t: t}
	stub.handler = func(*http.Request) (*http.Response, error) {

		ip := ips[(len(stub.requests)-1)%len(ips)]

		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443},
			Err: errors.New("connection refused")}
	}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

	_, _, first := f.Fetch(context.Background(), src, "tok")
	_, _, second := f.Fetch(context.Background(), src, "tok")

	require.Error(t, first)
	require.Equal(t, first.Error(), second.Error())
	require.NotContains(t, first.Error(), "140.82.")
	require.True(t, apierr.IsTemporary(first))
	require.Contains(t, apierr.Detail(first), "140.82.112.6", "the address stays available for logs")
}

// rawResp 본문을 그대로 담은 응답.
func rawResp(status int, body string, header http.Header) *http.Response {

	if header == nil {

		header = make(http.Header)
	}

	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader([]byte(body))), Header: header}
}

// 200 인데 GitHub 의 JSON 이 아닌 응답(프록시의 오류 페이지, 잘린 본문)은 영구 실패이고, 문구는 늘 같다. 알려진
// 일시적 원인(전송 오류, 타임아웃, 5xx, 429)이 아니고 응답 내용이 틀렸다. 영구 실패도 다음 poll 에 다시 받는다.
// ETag 와 함께 캐시하지 않는다. 캐시하면 다음 poll 부터 304 로 같은 본문을 되돌려 받아 고칠 길이 없다.
func TestFetcher_MalformedOKIsPermanentAndNotCached(t *testing.T) {

	for name, body := range map[string]string{
		"html":          "<html>502 Bad Gateway</html>",
		"truncated":     `{"type":"file","encoding":"base64","content":"azog`,
		"not an object": `"values.yaml"`,
	} {
		stub := &stubRT{t: t}
		stub.handler = func(r *http.Request) (*http.Response, error) {
			if len(stub.requests) == 1 {

				return rawResp(http.StatusOK, body, http.Header{"Etag": {`"e1"`}}), nil
			}

			require.Empty(t, r.Header.Get("If-None-Match"), "%s: a malformed body is not cached", name)

			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
				Type: "file", Encoding: "base64", Content: b64WithNewline("k: v\n"),
				Path: contentsPath(r), SHA: "b1"}), nil
		}
		f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
		src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

		_, _, err := f.Fetch(context.Background(), src, "tok")
		require.Error(t, err, name)
		_, classified := errors.AsType[*apierr.Error](err)
		require.True(t, classified, name)
		require.False(t, apierr.IsTemporary(err), name)
		require.Equal(t, "fetch values.yaml failed: malformed GitHub response", err.Error(), name)

		v, _, err := f.Fetch(context.Background(), src, "tok")
		require.NoError(t, err, name)
		require.Equal(t, "k: v\n", string(v), name)
	}
}

// 내용 때문에 쓸 수 없는 파일은 다시 받아도 같으므로 영구 실패로 남는다.
func TestFetcher_ContentErrorsStayPermanent(t *testing.T) {

	for name, resp := range map[string]func(r *http.Request) *http.Response{
		"directory": func(*http.Request) *http.Response { return rawResp(http.StatusOK, `[{"type":"file"}]`, nil) },
		"symlink": func(r *http.Request) *http.Response {
			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(), Type: "symlink", Path: contentsPath(r)})
		},
		"path mismatch": func(r *http.Request) *http.Response {
			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
				Type: "file", Encoding: "base64", Path: "other.yaml"})
		},
		"over 1MB": func(r *http.Request) *http.Response {
			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
				Type: "file", Encoding: "none", Size: 2 << 20, Path: contentsPath(r)})
		},
		"encoding": func(r *http.Request) *http.Response {
			return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
				Type: "file", Encoding: "utf-8", Content: "k", Path: contentsPath(r)})
		},
	} {
		stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) { return resp(r), nil }}
		f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
		src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

		_, _, err := f.Fetch(context.Background(), src, "tok")
		require.Error(t, err, name)
		require.False(t, apierr.IsTemporary(err), name)
	}
}

// If-None-Match 는 되돌려줄 본문이 있을 때만 보낸다. 그런데도 304 가 오면(조건 없는 요청에 304 를 주는 중간
// 캐시) 같은 호출 안에서 한 번만 조건 없이 다시 요청한다.
func TestFetcher_NotModifiedWithoutCachedBody(t *testing.T) {

	ok := func(r *http.Request) *http.Response {
		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
			Type: "file", Encoding: "base64", Content: b64WithNewline("k: v\n"),
			Path: contentsPath(r), SHA: "b1"})
	}
	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

	// 본문 없이 남은 캐시 항목으로는 조건부 요청을 하지 않는다.
	stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) { return ok(r), nil }}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	cr := f.contentRequest(src, src.path, "", "tok", kindContents)
	f.cache.Put(fingerprintOf("tok").scopedKey(cr.url), etagEntry{etag: `"e0"`})
	_, _, err := f.Fetch(context.Background(), src, "tok")
	require.NoError(t, err)
	require.Empty(t, stub.requests[0].Header.Get("If-None-Match"))

	// 조건 없는 요청에 304 가 오면 한 번 다시 요청한다.
	stub = &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		require.Empty(t, r.Header.Get("If-None-Match"))
		if len(stub.requests) == 1 {

			return rawResp(http.StatusNotModified, "", nil), nil
		}

		return ok(r), nil
	}
	f = NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	v, _, err := f.Fetch(context.Background(), src, "tok")
	require.NoError(t, err)
	require.Equal(t, "k: v\n", string(v))
	require.Len(t, stub.requests, 2)

	// 다시 요청해도 304 면 그 호출은 실패한다. 더 다시 요청하지 않는다.
	stub = &stubRT{t: t,
		handler: func(*http.Request) (*http.Response, error) { return rawResp(http.StatusNotModified, "", nil), nil }}
	f = NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	_, _, err = f.Fetch(context.Background(), src, "tok")
	require.ErrorContains(t, err, "304 Not Modified")
	require.Len(t, stub.requests, 2)
}
