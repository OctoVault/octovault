package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/lru"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// maxErrorBodyBytes 오류 응답에서 읽어들일 최대 바이트.
// 바디를 끝까지 읽지 않으면 Go transport 가 커넥션을 재사용하지 않으므로
// 오류 경로에서도 반드시 드레인해야 한다.
const maxErrorBodyBytes = 4 << 10

// 요청 종류. 메트릭 라벨이자, 응답을 어떻게 해석할지 정하는 데 쓴다.
const (
	kindContents = "contents"
	kindSchema   = "schema"
	kindCommits  = "commits"
)

// errNotFound 요청한 경로가 저장소에 없다(404).
var errNotFound = errors.New("404 not found")

type Options struct {
	BaseURL    string       // e.g. "https://api.github.com"
	HTTPClient *http.Client // nil = default client

	// SchemaFileName 비우면 스키마를 아예 조회하지 않는다.
	// Validator 가 설정되지 않은 배포에서는 반드시 비워야 한다. 그렇지 않으면
	// 쓰이지도 않는 파일 때문에 폴링마다 요청 1개를 낭비한다.
	SchemaFileName string

	Ref       string // default ref (fallback when per-call ref is empty)
	UserAgent string // default: "octovault-operator"

	// RevisionFromCommit true 면 revision 을 얻기 위해 /commits 를 추가 조회한다.
	// false(기본)면 contents 응답에 이미 들어있는 blob SHA 를 쓴다. blob SHA 는
	// 파일 내용이 바뀔 때만 변하므로 revision 마커로 충분하며 요청 1개를 아낀다.
	RevisionFromCommit bool

	// CacheEntries ETag 캐시 크기. 0 이면 DefaultCacheEntries.
	CacheEntries int

	// DisableConditionalRequests true 면 If-None-Match 를 보내지 않는다. 디버깅용.
	DisableConditionalRequests bool

	// RateLimitGate 토큰별 rate limit 기억. AccessChecker 와 같은 값을 넘기면 한쪽이 받은 제한을 함께 지킨다.
	// nil 이면 실제 시계를 쓰는 이 Fetcher 전용 게이트를 만든다. 시계는 게이트가 가진다. 테스트는
	// NewRateLimitGate(가짜 시계)를 넘긴다.
	RateLimitGate *RateLimitGate
}

type Fetcher struct {
	baseURL            string
	httpClient         *http.Client
	schemaFileName     string
	ref                string
	revisionFromCommit bool
	conditional        bool
	cache              *lru.Cache[etagEntry]
}

// etagEntry 조건부 요청에 필요한 ETag 와, 304 응답 시 되돌려줄 원본 바디.
//
// GitHub 는 If-None-Match 로 304 를 받은 요청을 primary rate limit 에 카운트하지 않는다.
// 따라서 내용이 바뀌지 않는 한 폴링 비용이 0 이 된다.
type etagEntry struct {
	etag string
	body []byte
}

func NewFetcher(opts Options) *Fetcher {

	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {

		base = "https://api.github.com"
	}

	hc := opts.HTTPClient
	if hc == nil {

		hc = &http.Client{Timeout: 15 * time.Second}
	}

	ua := opts.UserAgent
	if ua == "" {

		ua = "octovault-operator"
	}

	// rate limit 에 걸린 토큰은 리셋 전까지 GitHub 를 다시 부르지 않는다. 대상 변경 이벤트나 status 기록
	// 재시도처럼 poll 주기와 무관하게 reconcile 이 돌아도 한도가 풀리기 전에는 요청이 나가지 않는다.
	gate := opts.RateLimitGate
	if gate == nil {

		gate = NewRateLimitGate(nil)
	}

	return &Fetcher{
		baseURL:            base,
		httpClient:         newAPIClient(hc, base, ua, gate),
		schemaFileName:     strings.TrimSpace(opts.SchemaFileName),
		ref:                strings.TrimSpace(opts.Ref),
		revisionFromCommit: opts.RevisionFromCommit,
		conditional:        !opts.DisableConditionalRequests,
		cache:              lru.New[etagEntry](opts.CacheEntries),
	}
}

// 컨트롤러 인터페이스 준수
var _ interface {
	Fetch(context.Context, ContentRef, string) ([]byte, []byte, string, error)
} = (*Fetcher)(nil)

// Fetch values.yaml 과 (설정했다면) 같은 디렉터리의 스키마 파일, revision 을 받는다.
//
// src 는 ParseContentRef 로 검증한 값이어야 한다. 영값이면 요청을 보내지 않는다.
func (f *Fetcher) Fetch(ctx context.Context, src ContentRef, token string) ([]byte, []byte, string, error) {
	if !src.valid() {

		return nil, nil, "", fmt.Errorf("%w: ContentRef must come from ParseContentRef", ErrInvalidReference)
	}

	// per-call ref > default ref
	refParam := src.ref
	if refParam == "" {

		refParam = f.ref
	}

	// 1) values.yaml
	values, blobSHA, err := f.fetchContentBase64(ctx, f.contentRequest(src, src.path, refParam, token, kindContents))
	if err != nil {

		return nil, nil, "", fmt.Errorf("fetch values.yaml failed: %w", err)
	}

	// 2) schema (optional) — SchemaFileName 이 비어있으면 요청을 보내지 않는다.
	var schema []byte
	if f.schemaFileName != "" {

		// path.Join 은 ".." 를 조용히 풀어 다른 디렉터리를 가리키게 하므로, 이어 붙인 뒤 같은 규칙으로 검증한다.
		schemaPath, pErr := ParseFilePath(dirOf(src.path) + "/" + f.schemaFileName)
		if pErr != nil {

			return nil, nil, "", fmt.Errorf("schema file %q: %w", f.schemaFileName, pErr)
		}

		// 스키마 파일이 없으면(404) 검증 없이 진행한다. 그 밖의 오류(1MB 초과, symlink, 권한, rate limit)를
		// 무시하면 검증이 아무 표시 없이 꺼지므로 동기화를 실패시킨다.
		s, _, sErr := f.fetchContentBase64(ctx, f.contentRequest(src, schemaPath, refParam, token, kindSchema))
		switch {
		case sErr == nil:
			schema = s
		case !errors.Is(sErr, errNotFound):
			return nil, nil, "", fmt.Errorf("fetch schema file %s failed: %w", schemaPath, sErr)
		}
	}

	// 3) revision — 기본은 blob SHA. RevisionFromCommit 일 때만 커밋을 추가 조회한다.
	//
	// 커밋 조회가 실패해도 blob SHA 로 대신하지 않는다. revision 은 대상의 라벨이 되므로, 조회가 한 번
	// 실패할 때마다 commit SHA 와 blob SHA 를 오가며 내용이 같아도 대상을 갱신하고 롤아웃을 일으킨다.
	// 그렇다고 동기화까지 실패시키지도 않는다. 내용은 이미 받았고, 커밋 조회는 revision 표시를 위한 부가
	// 정보일 뿐이다. 내용과 함께 RevisionLookupError 를 돌려주고, revision 을 어떻게 기록할지는 이전에
	// 적용한 내용을 아는 컨트롤러가 정한다.
	rev := blobSHA
	if f.revisionFromCommit {

		sha, cErr := f.fetchLatestCommitSHA(ctx, commitRequest{
			owner: src.owner,
			repo:  src.repo,
			path:  src.path,
			ref:   refParam,
			token: token,
		})
		if cErr != nil {

			return values, schema, "", &RevisionLookupError{Err: cErr}
		}

		rev = sha
	}

	return values, schema, rev, nil
}

// RevisionLookupError 내용은 받았지만 커밋 revision 을 알아내지 못했다(RevisionFromCommit).
//
// Fetch 는 이 에러를 받은 내용과 함께 돌려준다. 호출자는 내용을 그대로 동기화하고 revision 만 미확정으로
// 다뤄야 한다. 커밋 조회 실패로 동기화를 막으면 부가 정보 하나 때문에 values.yaml 변경이 반영되지 않는다.
type RevisionLookupError struct {
	Err error
}

func (e *RevisionLookupError) Error() string {

	return "commit revision lookup failed: " + e.Err.Error()
}

func (e *RevisionLookupError) Unwrap() error {

	return e.Err
}

// AsRevisionLookupError 에러 체인에서 RevisionLookupError 를 꺼낸다.
func AsRevisionLookupError(err error) (*RevisionLookupError, bool) {

	var rle *RevisionLookupError
	if errors.As(err, &rle) {

		return rle, true
	}

	return nil, false
}

// contentRequest src 저장소의 fp 파일을 받는 contents API 요청.
func (f *Fetcher) contentRequest(src ContentRef, fp, refParam, token, kind string) contentRequest {

	u := f.apiURL(fmt.Sprintf("/repos/%s/%s/contents/%s",
		url.PathEscape(src.owner), url.PathEscape(src.repo), escapePath(fp)))

	if refParam != "" {

		u += "?ref=" + url.QueryEscape(refParam)
	}

	return contentRequest{url: u, path: fp, token: token, kind: kind}
}

type contentRequest struct {
	url   string
	path  string // contents 요청이 가리키는 파일 경로. 응답의 path 와 같아야 한다.
	token string
	kind  string
}

func (f *Fetcher) fetchContentBase64(ctx context.Context, cr contentRequest) ([]byte, string, error) {

	body, err := f.doJSON(ctx, cr)
	if err != nil {

		return nil, "", err
	}

	// 디렉터리 경로면 contents API 는 항목 배열을 돌려준다.
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '[' {

		return nil, "", errors.New("path is a directory, not a file")
	}

	var c contentResp
	if err := json.Unmarshal(body, &c); err != nil {

		return nil, "", err
	}

	// 저장소 밖을 가리키는 symlink, submodule 등은 type 이 file 이 아니고 내용도 없다.
	// 아래 1MB 판정보다 먼저 걸러야 원인과 다른 메시지가 나가지 않는다.
	if c.Type != "" && c.Type != "file" {

		return nil, "", fmt.Errorf("path is a %s, not a file", c.Type)
	}

	// 받은 파일이 요청한 파일인지 확인한다. 서버나 프록시가 요청 경로를 정규화하거나 다시 쓰면 다른 파일,
	// 다른 저장소의 내용이 올 수 있다. 입력 검증(ParseFilePath)이 놓친 변형이 있어도 여기서 막힌다.
	if c.Path != cr.path {

		return nil, "", fmt.Errorf("GitHub returned path %q for requested path %q", c.Path, cr.path)
	}

	// 1MB 를 넘는 파일은 contents API 가 내용 없이 encoding "none" 으로 돌려준다.
	// ConfigMap/Secret 자체가 1MiB 를 넘을 수 없으므로 다른 API 로 받아올 이유가 없다.
	if strings.EqualFold(strings.TrimSpace(c.Encoding), "none") || (c.Content == "" && c.Size > 0) {

		return nil, "", fmt.Errorf("file is %d bytes: GitHub's contents API does not return files over 1MB inline, and a ConfigMap or Secret cannot exceed 1MiB", c.Size)
	}

	if strings.ToLower(strings.TrimSpace(c.Encoding)) != "base64" {

		return nil, "", fmt.Errorf("unsupported encoding %q", c.Encoding)
	}

	raw := strings.ReplaceAll(c.Content, "\n", "")

	out, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {

		return nil, "", fmt.Errorf("base64 decode: %w", err)
	}

	return out, c.SHA, nil
}

type commitRequest struct {
	owner string
	repo  string
	path  string
	ref   string
	token string
}

func (f *Fetcher) fetchLatestCommitSHA(ctx context.Context, cr commitRequest) (string, error) {

	u := f.apiURL(fmt.Sprintf("/repos/%s/%s/commits", url.PathEscape(cr.owner), url.PathEscape(cr.repo)))

	v := url.Values{}
	v.Set("path", cr.path)
	v.Set("per_page", "1")

	if strings.TrimSpace(cr.ref) != "" {

		v.Set("sha", cr.ref) // branch/tag/SHA pin
	}

	u += "?" + v.Encode()

	body, err := f.doJSON(ctx, contentRequest{url: u, token: cr.token, kind: kindCommits})
	if err != nil {

		return "", err
	}

	var commits []commitResp
	if err := json.Unmarshal(body, &commits); err != nil {

		return "", err
	}

	if len(commits) == 0 || commits[0].SHA == "" {

		return "", fmt.Errorf("no commit found for path %q", cr.path)
	}

	return commits[0].SHA, nil
}

// doJSON 조건부 요청을 담당하는 단일 진입점. 헤더, rate limit, 메트릭은 transport 체인이 맡는다.
// 200 이면 바디를 ETag 와 함께 캐시하고, 304 면 캐시된 바디를 되돌려준다.
func (f *Fetcher) doJSON(ctx context.Context, cr contentRequest) ([]byte, error) {

	req, err := newRequest(ctx, cr.url, cr.kind, cr.token)
	if err != nil {

		return nil, err
	}

	key := fingerprintOf(cr.token).scopedKey(cr.url)

	cached, hasCached := f.cache.Get(key)
	if f.conditional && hasCached {

		req.Header.Set("If-None-Match", cached.etag)
	}

	resp, err := do(f.httpClient, req)
	if err != nil {

		return nil, err
	}
	defer drainAndClose(resp)

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(resp.Body)
		if err != nil {

			return nil, err
		}

		if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {

			f.cache.Put(key, etagEntry{etag: etag, body: body})
		}

		return body, nil

	case http.StatusNotModified:
		ovmetrics.ConditionalHitsTotal.WithLabelValues(cr.kind).Inc()

		if hasCached && len(cached.body) > 0 {

			return cached.body, nil
		}

		// ETag 는 보냈지만 되돌려줄 바디가 없는 상태. 캐시를 버리고 다음 폴링에서 200 을 받는다.
		f.cache.Drop(key)

		return nil, errors.New("304 not modified but no cached body available")
	}

	// 1MB 초과는 파일 내용을 받는 요청에서만 생긴다. 공통 분류기에 두면 접근 프로브나 /commits 의 403 까지
	// 파일 크기 문제로 보고한다.
	if resp.StatusCode == http.StatusForbidden && (cr.kind == kindContents || cr.kind == kindSchema) && isTooLarge(resp) {

		return nil, errTooLarge
	}

	err = responseError(resp)
	if errors.Is(err, errNotFound) {

		return nil, fmt.Errorf("%w: %s", err, cr.url)
	}

	return nil, err
}

func (f *Fetcher) apiURL(p string) string {

	return strings.TrimRight(f.baseURL, "/") + p
}

func dirOf(fp string) string {

	dir := path.Dir("/" + fp)
	if dir == "/" || dir == "." {

		return ""
	}

	return strings.TrimPrefix(dir, "/")
}

func escapePath(pth string) string {

	pth = strings.TrimPrefix(pth, "/")
	if pth == "" {

		return ""
	}

	parts := strings.Split(pth, "/")
	for i := range parts {

		parts[i] = url.PathEscape(parts[i])
	}

	return strings.Join(parts, "/")
}

// payloads
type contentResp struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Size     int64  `json:"size"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Content  string `json:"content"`
	SHA      string `json:"sha"`
}

type commitResp struct {
	SHA string `json:"sha"`
}
