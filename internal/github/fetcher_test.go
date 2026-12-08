package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ---- test helpers ------------------------------------------------------------

type stubRT struct {
	t        *testing.T
	handler  func(*http.Request) (*http.Response, error)
	requests []*http.Request
}

func (s *stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	s.requests = append(s.requests, r)
	return s.handler(r)
}

func jsonResp(status int, v any) *http.Response {
	var body []byte
	if v != nil {
		body, _ = json.Marshal(v)
	} else {
		body = []byte("{}")
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(bytes.NewReader(body)),
		Header:     make(http.Header),
	}
}

func mustContentRef(t *testing.T, spec ContentSpec) ContentRef {

	t.Helper()

	ref, err := ParseContentRef(spec)
	require.NoError(t, err)

	return ref
}

// contentsPath contents API 요청이 가리키는 파일 경로. 실제 GitHub 처럼 응답의 path 에 그대로 돌려준다.
func contentsPath(r *http.Request) string {

	_, p, _ := strings.Cut(r.URL.Path, "/contents/")

	return p
}

func b64WithNewline(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s)) + "\n"
}

// ---- tests -------------------------------------------------------------------

func TestFetcher_Fetch_PerCallRef_AndSchema_CommitWins(t *testing.T) {
	ctx := context.Background()

	const (
		owner      = "acme"
		repo       = "octo"
		valuesPath = "app/values.yaml"
		perRef     = "feature/ab"
		token      = "tok123"
	)

	valuesB64 := b64WithNewline("k: v\n")
	schemaB64 := b64WithNewline(`{"type":"object"}`)
	blobSHA := "blobsha1234567"
	commitSHA := "commitsha42"

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}

	f := NewFetcher(Options{
		BaseURL:            "https://api.github.com",
		HTTPClient:         client,
		SchemaFileName:     "validator.schema.json",
		Ref:                "main", // default ref (should be overridden by per-call ref)
		UserAgent:          "utest",
		RevisionFromCommit: true,
	})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		u := r.URL
		qs := u.Query()
		// values
		if strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/contents/app/values.yaml") {
			require.Equal(t, perRef, qs.Get("ref")) // per-call ref 우선
			return jsonResp(http.StatusOK, contentResp{
				Encoding: "base64",
				Content:  valuesB64,
				SHA:      blobSHA,
				Name:     "values.yaml",
				Path:     "app/values.yaml",
				Type:     "file",
			}), nil
		}
		// schema
		if strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/contents/app/validator.schema.json") {
			require.Equal(t, perRef, qs.Get("ref"))
			return jsonResp(http.StatusOK, contentResp{
				Encoding: "base64",
				Content:  schemaB64,
				SHA:      "schemasha",
				Name:     "validator.schema.json",
				Path:     "app/validator.schema.json",
				Type:     "file",
			}), nil
		}
		// commits
		if strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/commits") {
			require.Equal(t, "app/values.yaml", qs.Get("path"))
			require.Equal(t, "1", qs.Get("per_page"))
			require.Equal(t, perRef, qs.Get("sha")) // ref=feature/ab 로 pin
			return jsonResp(http.StatusOK, []commitResp{{SHA: commitSHA}}), nil
		}
		return jsonResp(http.StatusNotFound, nil), nil
	}

	values, schema, rev, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/" + owner, Repository: repo, Path: valuesPath, Ref: perRef}), token)
	require.NoError(t, err)
	require.Equal(t, []byte("k: v\n"), values)
	require.Equal(t, []byte(`{"type":"object"}`), schema)
	require.Equal(t, commitSHA, rev) // commit sha가 우선

	// Authorization/User-Agent 헤더가 붙는지 간단 확인
	require.NotEmpty(t, stub.requests)
	for _, r := range stub.requests {
		require.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		require.Equal(t, "utest", r.Header.Get("User-Agent"))
	}
}

// 커밋 조회가 실패하면 blob SHA 로 대신하지 않는다. 대신하면 revision 라벨이 commit SHA 와 blob SHA 사이를
// 오가며 내용이 같아도 대상을 갱신한다. 받은 내용은 RevisionLookupError 와 함께 돌려줘 동기화는 막지 않는다.
func TestFetcher_Fetch_CommitLookupFailure_ReturnsContentWithoutRevision(t *testing.T) {
	ctx := context.Background()

	const (
		owner      = "acme"
		repo       = "octo"
		valuesPath = "app/values.yaml"
		defRef     = "main"
		token      = "tok"
	)
	valuesB64 := b64WithNewline("foo: bar\n")
	blobSHA := "blobcafebabe"

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}

	f := NewFetcher(Options{
		BaseURL:            "https://api.github.com",
		HTTPClient:         client,
		SchemaFileName:     "validator.schema.json",
		Ref:                defRef,
		RevisionFromCommit: true,
	})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		u := r.URL
		q := u.Query()
		switch {
		case strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/contents/app/values.yaml"):
			require.Equal(t, defRef, q.Get("ref")) // per-call ref 비었으므로 default ref 사용
			return jsonResp(http.StatusOK, contentResp{
				Encoding: "base64",
				Content:  valuesB64,
				SHA:      blobSHA,
				Path:     contentsPath(r),
			}), nil
		case strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/contents/app/validator.schema.json"):
			require.Equal(t, defRef, q.Get("ref"))
			// 스키마는 отсутств → 404 허용
			return jsonResp(http.StatusNotFound, nil), nil
		case strings.HasSuffix(u.Path, "/repos/"+owner+"/"+repo+"/commits"):
			return jsonResp(http.StatusBadGateway, nil), nil
		default:
			return jsonResp(http.StatusNotFound, nil), nil
		}
	}

	values, schema, rev, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/" + owner, Repository: repo, Path: valuesPath, Ref: ""}), token)
	_, ok := AsRevisionLookupError(err)
	require.True(t, ok, "got %v", err)
	require.Equal(t, []byte("foo: bar\n"), values, "받은 내용은 그대로 돌려줘야 한다")
	require.Nil(t, schema)
	require.Empty(t, rev, "blob SHA 로 대신하면 안 된다")
	require.NotEqual(t, blobSHA, rev)
}

// 커밋 목록이 비어 있어도 blob SHA 로 대신하지 않고, 내용은 돌려준다.
func TestFetcher_Fetch_NoCommitForPath_ReturnsContentWithoutRevision(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/commits") {

			return jsonResp(http.StatusOK, []commitResp{}), nil
		}

		return jsonResp(http.StatusOK, contentResp{Encoding: "base64", Content: b64WithNewline("a: 1"), SHA: "blob", Path: contentsPath(r)}), nil
	}

	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}, RevisionFromCommit: true})

	values, _, rev, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml", Ref: ""}), "tok")
	_, ok := AsRevisionLookupError(err)
	require.True(t, ok, "got %v", err)
	require.ErrorContains(t, err, "no commit found")
	require.Equal(t, []byte("a: 1"), values)
	require.Empty(t, rev)
}

func TestFetcher_Fetch_404_OnValues(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{HTTPClient: client})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/contents/") {
			return jsonResp(http.StatusNotFound, nil), nil
		}
		return jsonResp(http.StatusOK, nil), nil
	}

	_, _, _, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/org", Repository: "repo", Path: "values.yaml", Ref: ""}), "t")
	require.Error(t, err)
	require.Contains(t, err.Error(), "fetch values.yaml failed")
	require.Contains(t, err.Error(), "404 not found")
}

func TestFetcher_Fetch_DefaultRefUsed_WhenPerCallEmpty(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{
		BaseURL:            "https://api.github.com",
		HTTPClient:         client,
		SchemaFileName:     "validator.schema.json",
		Ref:                "default-branch",
		RevisionFromCommit: true,
	})

	valuesB64 := b64WithNewline("a: 1\n")

	stub.handler = func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		switch {
		case strings.Contains(r.URL.Path, "/contents/values.yaml"):
			require.Equal(t, "default-branch", q.Get("ref"))
			return jsonResp(http.StatusOK, contentResp{
				Encoding: "base64",
				Content:  valuesB64,
				SHA:      "blob-1",
				Path:     contentsPath(r),
			}), nil
		case strings.Contains(r.URL.Path, "/contents/validator.schema.json"):
			require.Equal(t, "default-branch", q.Get("ref"))
			return jsonResp(http.StatusNotFound, nil), nil
		case strings.Contains(r.URL.Path, "/commits"):
			require.Equal(t, "default-branch", q.Get("sha"))
			require.Equal(t, "values.yaml", q.Get("path"))
			require.Equal(t, "1", q.Get("per_page"))
			return jsonResp(http.StatusOK, []commitResp{{SHA: "c1"}}), nil
		default:
			return jsonResp(http.StatusNotFound, nil), nil
		}
	}

	v, s, rev, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/x", Repository: "y", Path: "values.yaml", Ref: ""}), "tok")
	require.NoError(t, err)
	require.Equal(t, []byte("a: 1\n"), v)
	require.Nil(t, s)
	require.Equal(t, "c1", rev)
}

func TestFetcher_Fetch_PathEscaping(t *testing.T) {
	ctx := context.Background()

	const fp = "test/resources/config-secret.yaml"
	encoded := "/repos/octovault/octovault/contents/test/resources/config-secret.yaml"

	valuesB64 := b64WithNewline("ok\n")
	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{
		HTTPClient:         client,
		SchemaFileName:     "validator.schema.json",
		RevisionFromCommit: true,
	})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, encoded) {
			return jsonResp(http.StatusOK, contentResp{
				Encoding: "base64",
				Content:  valuesB64,
				SHA:      "blob",
				Path:     contentsPath(r),
			}), nil
		}
		if strings.Contains(r.URL.Path, "/commits") {
			// path 쿼리 파라미터는 선행 슬래시 없이 raw 값이어야 함
			uq, _ := url.QueryUnescape(r.URL.RawQuery)
			require.Contains(t, uq, "path="+fp)
			return jsonResp(http.StatusOK, []commitResp{{SHA: "c1"}}), nil
		}
		// schema 404
		if strings.Contains(r.URL.Path, "/contents/validator.schema.json") {
			return jsonResp(http.StatusNotFound, nil), nil
		}
		return jsonResp(http.StatusNotFound, nil), nil
	}

	v, s, rev, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/octovault", Repository: "octovault", Path: "/" + fp, Ref: "main"}), "")
	require.NoError(t, err)
	require.Equal(t, []byte("ok\n"), v)
	require.Nil(t, s)
	require.Equal(t, "c1", rev)
}

func TestFetcher_fetchContentBase64_UnsupportedEncoding(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{HTTPClient: client})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, contentResp{
			Encoding: "utf-16", // not supported
			Content:  "deadbeef",
			SHA:      "x",
		}), nil
	}

	_, _, err := f.fetchContentBase64(ctx, contentRequest{
		url:   "https://api.github.com/whatever",
		token: "tok",
		kind:  "contents",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported encoding")
}

// 1MB 를 넘는 파일은 내용 없이 encoding "none" 으로 온다. 원인을 알 수 있는 에러여야 한다.
func TestFetcher_fetchContentBase64_TooLarge(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{HTTPClient: client})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, contentResp{
			Encoding: "none",
			Content:  "",
			Size:     2 << 20,
			SHA:      "x",
		}), nil
	}

	_, _, err := f.fetchContentBase64(ctx, contentRequest{
		url:   "https://api.github.com/whatever",
		token: "tok",
		kind:  "contents",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "file is 2097152 bytes")
	require.Contains(t, err.Error(), "1MB")
}

// 파일이 아닌 경로는 1MB 메시지가 아니라 실제 원인을 알려야 한다.
func TestFetcher_fetchContentBase64_NotAFile(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	client := &http.Client{Timeout: 5 * time.Second, Transport: stub}
	f := NewFetcher(Options{HTTPClient: client})

	for _, tc := range []struct {
		name string
		resp any
		want string
	}{
		{name: "symlink", resp: contentResp{Type: "symlink", Size: 23, SHA: "x"}, want: "path is a symlink"},
		{name: "submodule", resp: contentResp{Type: "submodule", SHA: "x"}, want: "path is a submodule"},
		{name: "directory", resp: []contentResp{{Type: "file", Name: "a.yaml"}}, want: "path is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub.handler = func(r *http.Request) (*http.Response, error) {
				return jsonResp(http.StatusOK, tc.resp), nil
			}

			_, _, err := f.fetchContentBase64(ctx, contentRequest{url: "https://api.github.com/" + tc.name, token: "tok", kind: "contents"})
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// 기본 미디어 타입에서 1MB 를 넘는 파일은 403 too_large 로 온다. 권한 오류로 보고하면 안 된다.
func TestFetcher_Fetch_TooLargeForbiddenIsNotAPermissionError(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	f := NewFetcher(Options{HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: stub}})

	stub.handler = func(r *http.Request) (*http.Response, error) {
		resp := jsonResp(http.StatusForbidden, map[string]any{
			"message": "This API returns blobs up to 1 MB in size. The requested blob is too large to fetch via the API, but you can use the Git Data API to request blobs up to 100 MB in size.",
			"errors":  []map[string]string{{"resource": "Blob", "field": "data", "code": "too_large"}},
		})
		resp.Header.Set("X-RateLimit-Remaining", "4999")

		return resp, nil
	}

	_, _, _, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "big.yaml", Ref: ""}), "tok")
	require.ErrorContains(t, err, "larger than 1MB")
	require.NotContains(t, err.Error(), "lacks access")
}

// 스키마 파일이 없으면 무시하지만, 그 밖의 이유로 받지 못하면 조용히 검증을 끄지 않고 실패한다.
func TestFetcher_Fetch_SchemaErrors(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		schema  *http.Response
		wantErr string
	}{
		{name: "missing schema is ignored", schema: jsonResp(http.StatusNotFound, nil)},
		{name: "oversized schema fails", schema: jsonResp(http.StatusOK, contentResp{Encoding: "none", Size: 2 << 20}), wantErr: "fetch schema file"},
		{name: "symlink schema fails", schema: jsonResp(http.StatusOK, contentResp{Type: "symlink"}), wantErr: "path is a symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/schema.json") {

					return tc.schema, nil
				}

				return jsonResp(http.StatusOK, contentResp{Encoding: "base64", Content: b64WithNewline("a: b"), SHA: "sha", Path: contentsPath(r)}), nil
			}

			f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}, SchemaFileName: "schema.json"})
			_, _, _, err := f.Fetch(ctx, mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "app/values.yaml", Ref: ""}), "tok")
			if tc.wantErr == "" {

				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
