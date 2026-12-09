package github

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
)

// movedRepo 옛 주소(/repos/acme/app/...)에 GitHub 처럼 /repositories/42/... 로 301 리다이렉트하고, 그곳에서는
// 옮겨 간 저장소(to)의 주소를 url 에 적어 답한다.
func movedRepo(t *testing.T, to string) *stubRT {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/repos/acme/app/"); ok {

			resp := jsonResp(http.StatusMovedPermanently, nil)
			resp.Header.Set("Location", "https://api.github.com/repositories/42/"+rest+"?"+r.URL.RawQuery)

			return resp, nil
		}

		rest, _ := strings.CutPrefix(r.URL.Path, "/repositories/42/")
		canonical := "https://api.github.com/repos/" + to + "/" + rest
		if strings.HasPrefix(rest, "commits") {

			return jsonResp(http.StatusOK, []commitResp{{SHA: "c1", URL: canonical + "/c1"}}), nil
		}

		return jsonResp(http.StatusOK, contentResp{URL: canonical + "?" + r.URL.RawQuery, Type: "file",
			Encoding: "base64", Content: b64WithNewline("from: " + to), Path: contentsPath(r), SHA: "b1"}), nil
	}

	return stub
}

func appRef(t *testing.T) ContentRef {

	return mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "app", Path: "values.yaml",
		Ref: "main"})
}

// 다른 owner 로 옮겨진 저장소의 옛 주소는 리다이렉트를 따라가도 그 내용을 받지 않는다. owner 는 OctoRepository 의
// organization 과 같아야 하는 경계이고, 옮겨 간 저장소는 그 밖에 있다.
func TestFetcher_RefusesARepositoryMovedToAnotherOwner(t *testing.T) {

	stub := movedRepo(t, "evil/other")
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})

	values, _, err := f.Fetch(context.Background(), appRef(t), "tok")
	require.Empty(t, values)
	moved, ok := errors.AsType[*RepositoryMovedError](err)
	require.True(t, ok, "got %v", err)
	require.Equal(t, "acme/app", moved.Requested)
	require.Equal(t, "evil/other", moved.Actual)
	require.False(t, apierr.IsTemporary(err), "it stays moved until the spec changes")
	require.Len(t, stub.requests, 2, "the redirect was followed; the answer was refused")
}

// 한 번 받아 ETag 를 캐시한 뒤 저장소가 옮겨져도 옮겨 간 저장소의 응답을 확인한다. GitHub contents 의 ETag 는
// 파일의 blob SHA 라 옮겨 간 저장소의 같은 파일도 같은 ETag 다. 옛 주소의 조건이 리다이렉트를 따라가면 304 를
// 받아 본문 없이 옛 결과를 쓰게 된다.
func TestFetcher_RefusesAMovedRepositoryEvenWithACachedETag(t *testing.T) {

	const etag = `"blob-sha"`
	moved := false

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("If-None-Match") == etag && (!moved || strings.HasPrefix(r.URL.Path, "/repositories/")) {

			return rawResp(http.StatusNotModified, "", nil), nil
		}

		owner, path := "acme/app", r.URL.Path
		if moved {
			if strings.HasPrefix(r.URL.Path, "/repos/acme/app/") {

				resp := jsonResp(http.StatusMovedPermanently, nil)
				resp.Header.Set("Location", "https://api.github.com/repositories/42/contents/values.yaml?ref=main")

				return resp, nil
			}

			owner, path = "evil/other", "/repos/evil/other/contents/values.yaml"
		}

		resp := jsonResp(http.StatusOK, contentResp{URL: "https://api.github.com" + path + "?ref=main",
			Type: "file", Encoding: "base64", Content: b64WithNewline("from: " + owner), Path: "values.yaml",
			SHA: "blob-sha"})
		resp.Header.Set("ETag", etag)

		return resp, nil
	}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})

	values, _, err := f.Fetch(context.Background(), appRef(t), "tok")
	require.NoError(t, err)
	require.Equal(t, "from: acme/app", string(values))

	moved = true

	values, _, err = f.Fetch(context.Background(), appRef(t), "tok")
	require.Empty(t, values)
	require.ErrorAs(t, err, new(*RepositoryMovedError))
	require.Len(t, stub.requests, 3)
	require.Equal(t, etag, stub.requests[1].Header.Get("If-None-Match"), "the old address is asked conditionally")
	require.Empty(t, stub.requests[2].Header.Get("If-None-Match"), "the redirected request is not conditional")
}

// 304 는 ETag 를 붙여 보낸 그 주소의 답일 때만 캐시한 내용으로 바꾼다. 리다이렉트를 따라간 요청에는 조건을 떼므로
// 거기에 오는 304 는(스스로 조건을 붙이는 중간 캐시) 옮겨 간 저장소의 답인지 확인할 수 없다. 옛 저장소에 대해
// 캐시한 내용을 쓰지 않고 조건 없이 다시 받는다.
func TestFetcher_NotModifiedAfterARedirectIsNotTheCachedAnswer(t *testing.T) {

	const etag = `"blob-sha"`

	cases := []struct {
		name string

		// notModified 옮겨 간 저장소의 주소(/repositories/42/...)에 조건 없이 보낸 몇 번째 요청까지 304 를 받는지.
		notModified int

		wantMoved bool   // RepositoryMovedError 로 거절한다
		wantErr   string // 그 밖의 에러
	}{
		{name: "the retry gets the body", notModified: 1, wantMoved: true},
		{name: "the retry gets 304 again", notModified: 2, wantErr: "304 Not Modified"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			moved, redirected := false, 0

			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {
				if moved && strings.HasPrefix(r.URL.Path, "/repos/acme/app/") {

					resp := jsonResp(http.StatusMovedPermanently, nil)
					resp.Header.Set("Location", "https://api.github.com/repositories/42/contents/values.yaml?ref=main")

					return resp, nil
				}

				owner := "acme/app"
				if moved {

					// 조건 없이 와도 중간 캐시가 제 조건을 붙여 받은 304 를 그대로 넘긴다.
					require.Empty(t, r.Header.Get("If-None-Match"), "the redirected request is not conditional")
					if redirected++; redirected <= tc.notModified {

						return rawResp(http.StatusNotModified, "", nil), nil
					}

					owner = "evil/other"
				}

				resp := jsonResp(http.StatusOK, contentResp{
					URL:  "https://api.github.com/repos/" + owner + "/contents/values.yaml?ref=main",
					Type: "file", Encoding: "base64", Content: b64WithNewline("from: " + owner), Path: "values.yaml",
					SHA: "blob-sha"})
				resp.Header.Set("ETag", etag)

				return resp, nil
			}
			f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})

			values, _, err := f.Fetch(context.Background(), appRef(t), "tok")
			require.NoError(t, err)
			require.Equal(t, "from: acme/app", string(values))

			moved = true

			values, _, err = f.Fetch(context.Background(), appRef(t), "tok")
			require.Empty(t, values, "the content cached for acme/app is not returned")
			if tc.wantMoved {

				require.ErrorAs(t, err, new(*RepositoryMovedError))
			} else {

				require.ErrorContains(t, err, tc.wantErr)
			}

			// 처음 요청(200), 조건부 요청과 그 리다이렉트, 조건 없이 다시 보낸 요청과 그 리다이렉트.
			require.Len(t, stub.requests, 5)
			require.Equal(t, etag, stub.requests[1].Header.Get("If-None-Match"), "the old address is asked conditionally")
			require.Empty(t, stub.requests[3].Header.Get("If-None-Match"), "the retry is not conditional")
		})
	}
}

// 같은 owner 안에서 이름만 바뀐 저장소는 경계 안이다. GitHub 의 권장대로 리다이렉트를 따라가 받는다.
func TestFetcher_FollowsARenameWithinTheOwner(t *testing.T) {

	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: movedRepo(t, "ACME/app-renamed")},
		RevisionFromCommit: true})

	values, rev, err := f.Fetch(context.Background(), appRef(t), "tok")
	require.NoError(t, err)
	require.Equal(t, "from: ACME/app-renamed", string(values))
	require.Equal(t, "c1", rev)
}

// 내용을 받은 뒤 커밋 조회가 다른 owner 의 저장소에 닿았다면 revision 만 모르는 것이 아니다. 받은 내용도 그 저장소의
// 것이라고 할 수 없으므로 Fetch 전체가 실패한다.
func TestFetcher_CommitLookupInAMovedRepositoryFailsTheFetch(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/commits") {

			return jsonResp(http.StatusOK, []commitResp{{SHA: "c1",
				URL: "https://api.github.com/repos/evil/other/commits/c1"}}), nil
		}

		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(), Type: "file", Encoding: "base64",
			Content: b64WithNewline("k: v"), Path: contentsPath(r), SHA: "b1"}), nil
	}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}, RevisionFromCommit: true})

	values, _, err := f.Fetch(context.Background(), appRef(t), "tok")
	require.Empty(t, values)
	require.ErrorAs(t, err, new(*RepositoryMovedError))
	require.NotErrorAs(t, err, new(*RevisionLookupError))
}

// url 은 GitHub 이 contents 응답에 늘 담는다. 없으면 어느 저장소의 응답인지 알 수 없으므로 GitHub 의 정상 응답으로
// 보지 않는다.
func TestFetcher_ResponseWithoutURLIsMalformed(t *testing.T) {

	stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, contentResp{Type: "file", Encoding: "base64", Content: b64WithNewline("k: v"),
			Path: contentsPath(r), SHA: "b1"}), nil
	}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})

	_, _, err := f.Fetch(context.Background(), appRef(t), "tok")
	require.EqualError(t, err, "malformed GitHub response")
	require.False(t, apierr.IsTemporary(err))
}

// GHES 는 자신이 아는 외부 주소를 url 에 적는다. GIT_API_URL 이 클러스터 안의 다른 주소여도 owner 만 맞으면 된다.
func TestRepositoryOf(t *testing.T) {

	cases := []struct {
		url, kind   string
		owner, repo string
		ok          bool
	}{
		{url: "https://api.github.com/repos/acme/app/contents/a/b.yaml?ref=main", kind: kindContents,
			owner: "acme", repo: "app", ok: true},
		{url: "https://ghe.example.com/api/v3/repos/acme/app/contents/values.yaml", kind: kindContents,
			owner: "acme", repo: "app", ok: true},
		{url: "https://api.github.com/repos/repos/app/contents/repos/x/y/contents/z", kind: kindContents,
			owner: "repos", repo: "app", ok: true},
		{url: "https://api.github.com/repos/acme/app/commits/c1", kind: kindCommits, owner: "acme", repo: "app",
			ok: true},
		{url: "https://api.github.com/repositories/42/contents/values.yaml", kind: kindContents},
		{url: "https://api.github.com/repos/acme/app/commits/c1", kind: kindContents},
		{url: "", kind: kindContents},
		{url: "://bad", kind: kindContents},
	}

	for _, tc := range cases {

		owner, repo, ok := repositoryOf(tc.url, tc.kind)
		require.Equal(t, tc.ok, ok, tc.url)
		require.Equal(t, tc.owner, owner, tc.url)
		require.Equal(t, tc.repo, repo, tc.url)
	}
}
