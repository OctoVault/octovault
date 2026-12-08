package github

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseContentRef_Values(t *testing.T) {

	ref, err := ParseContentRef(ContentSpec{Organization: " github.com/Acme ", Repository: "acme/.github", Path: "/app/values.yaml", Ref: " main "})
	require.NoError(t, err)

	assert.Equal(t, "Acme", ref.Owner())
	assert.Equal(t, ".github", ref.Repo())
	assert.Equal(t, "app/values.yaml", ref.Path(), "앞의 '/' 하나는 뗀다")
	assert.Equal(t, "main", ref.Ref())
}

func TestParseContentRef_OwnerMismatch(t *testing.T) {

	_, err := ParseContentRef(ContentSpec{Organization: "github.com/acme", Repository: "other/repo", Path: "values.yaml"})

	var mismatch *OwnerMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, "other", mismatch.RepositoryOwner)
	assert.Equal(t, "acme", mismatch.Organization)
	assert.False(t, errors.Is(err, ErrInvalidReference), "owner 불일치는 형식 오류와 구분한다")
}

// 검증을 거치지 않은 ContentRef(영값)로는 요청을 보내지 않는다.
func TestFetcher_RejectsZeroContentRef(t *testing.T) {

	stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) {

		t.Fatalf("unexpected request %s", r.URL)
		return nil, nil
	}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})

	_, _, _, err := f.Fetch(context.Background(), ContentRef{}, "tok")
	require.ErrorIs(t, err, ErrInvalidReference)
	assert.Empty(t, stub.requests)
}

// 서버나 프록시가 요청 경로를 다시 써서 다른 파일을 돌려주면 받지 않는다. GitHub 은 실제로
// /repos/a/b/contents/../../../c/d/contents/f 를 c/d 의 f 로 정규화하고 path 에 "f" 를 돌려준다.
func TestFetcher_RejectsResponseForAnotherPath(t *testing.T) {

	stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, contentResp{Type: "file", Encoding: "base64", Content: b64WithNewline("a: 1"), SHA: "x", Path: "README"}), nil
	}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: stub}})

	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})
	_, _, _, err := f.Fetch(context.Background(), src, "tok")
	require.ErrorContains(t, err, `GitHub returned path "README" for requested path "values.yaml"`)
}

// 스키마 파일 이름도 같은 경로 규칙을 따른다. path.Join 처럼 ".." 를 풀어 다른 디렉터리를 읽지 않는다.
func TestFetcher_RejectsSchemaFileNameTraversal(t *testing.T) {

	stub := &stubRT{t: t, handler: func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, contentResp{Type: "file", Encoding: "base64", Content: b64WithNewline("a: 1"), SHA: "x", Path: contentsPath(r)}), nil
	}}
	f := NewFetcher(Options{HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: stub}, SchemaFileName: "../schema.json"})

	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "app/values.yaml"})
	_, _, _, err := f.Fetch(context.Background(), src, "tok")
	require.ErrorIs(t, err, ErrInvalidReference)
	require.Len(t, stub.requests, 1, "values.yaml 요청만 나가고 스키마 요청은 나가지 않아야 한다")
}
