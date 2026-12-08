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
	"strings"
	"time"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/lru"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// maxErrorBodyBytes 오류 응답에서 읽어들일 최대 바이트.
// 바디를 끝까지 읽지 않으면 Go transport 가 커넥션을 재사용하지 않으므로
// 오류 경로에서도 반드시 드레인해야 한다.
const maxErrorBodyBytes = 4 << 10

// maxResponseBytes 성공 응답에서 읽는 최대 바이트. contents API 는 1MB 이하의 파일만 내용을 담아 주고(base64 와
// JSON 을 더해 약 1.4MB), ConfigMap/Secret 도 1MiB 를 넘을 수 없다. 이보다 큰 응답은 GitHub 의 정상 응답이 아니므로
// (잘못된 프록시 등) 끝까지 읽어 메모리에 올리거나 ETag 캐시에 넣지 않는다.
const maxResponseBytes = 2 << 20

// errResponseTooLarge 성공 응답이 maxResponseBytes 를 넘었다. 영구 실패다. 같은 응답이면 다시 받아도 같다.
var errResponseTooLarge = fmt.Errorf("GitHub response is larger than %d bytes", maxResponseBytes)

// errUnexpectedNotModified If-None-Match 없이 보낸 요청에 304 가 왔다. 되돌려줄 본문이 없다.
var errUnexpectedNotModified = errors.New("GitHub answered 304 Not Modified to a request without If-None-Match")

// malformedResponse 200 응답을 끝까지 받았는데 GitHub 의 JSON 이 아니다(프록시의 오류 페이지, 잘린 본문). 영구
// 실패다. 일시적 실패는 같은 요청이 그대로 성공할 수 있고 원인이 알려진 일시적 원인(전송 오류, 타임아웃, 5xx,
// 429)일 때만이다. 응답 내용이 틀린 것은 그렇지 않다. 일시적으로 보면 원인이 계속되는 동안 Ready=Unknown 으로
// 남는다. 영구 실패도
// 다음 poll 에 다시 받고, 이 바디는 캐시하지 않으므로 그때 새로 받는다(doJSON).
// 요약은 늘 같고, 디코드 에러는 로그로 간다. 내용 때문에 쓸 수 없는 파일(디렉터리, symlink, 경로 불일치, 1MB
// 초과, 인코딩)은 GitHub 의 정상 응답이라 여기에 들지 않는다.
func malformedResponse(err error) error {
	return apierr.New("malformed GitHub response", err)
}

// 요청 종류. 메트릭 라벨이자, 응답을 어떻게 해석할지 정하는 데 쓴다.
const (
	kindContents = "contents"
	kindCommits  = "commits"
)

// fetchTimeout HTTPClient 를 넘기지 않았을 때 요청 하나에 허용하는 시간.
const fetchTimeout = 15 * time.Second

// errNotFound 요청한 경로가 저장소에 없다(404).
var errNotFound = errors.New("404 not found")

type Options struct {
	BaseURL    *url.URL     // nil 이면 DefaultBaseURL. host 가 있는 절대 URL(GIT_API_URL 은 config.Load 가 검사한다)
	HTTPClient *http.Client // nil 이면 fetchTimeout 을 건 클라이언트

	Ref       string // default ref (fallback when per-call ref is empty)
	UserAgent string // 비우면 DefaultUserAgent

	// RevisionFromCommit true 면 revision 을 얻기 위해 /commits 를 추가 조회한다.
	// false(기본)면 contents 응답에 이미 들어있는 blob SHA 를 쓴다. blob SHA 는
	// 파일 내용이 바뀔 때만 변하므로 revision 마커로 충분하며 요청 1개를 아낀다.
	RevisionFromCommit bool

	// CacheEntries ETag 캐시 크기. 0 이면 DefaultCacheEntries.
	CacheEntries int

	// DisableConditionalRequests true 면 If-None-Match 를 보내지 않는다. 디버깅용.
	DisableConditionalRequests bool

	// TokenGate 토큰별 rate limit 기억. AccessChecker 와 같은 값을 넘기면 한쪽이 받은 제한을 함께 지킨다.
	// nil 이면 실제 시계를 쓰는 이 Fetcher 전용 게이트를 만든다. 시계는 게이트가 가진다. 테스트는
	// NewTokenGate(가짜 시계)를 넘긴다.
	TokenGate *TokenGate
}

type Fetcher struct {
	baseURL            string
	api                apiClient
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

	// rate limit 에 걸린 토큰은 리셋 전까지 GitHub 를 다시 부르지 않는다(TokenGate). 대상 변경 이벤트나 status
	// 기록 재시도처럼 poll 주기와 무관하게 reconcile 이 돌아도 한도가 풀리기 전에는 요청이 나가지 않는다.
	base, api := apiClientOptions{
		BaseURL: opts.BaseURL, HTTPClient: opts.HTTPClient, UserAgent: opts.UserAgent,
		TokenGate: opts.TokenGate, Timeout: fetchTimeout,
	}.build()

	return &Fetcher{
		baseURL:            base,
		api:                api,
		ref:                strings.TrimSpace(opts.Ref),
		revisionFromCommit: opts.RevisionFromCommit,
		conditional:        !opts.DisableConditionalRequests,
		cache:              lru.New[etagEntry](opts.CacheEntries),
	}
}

// 컨트롤러 인터페이스 준수
var _ interface {
	Fetch(context.Context, ContentRef, string) ([]byte, string, error)
} = (*Fetcher)(nil)

// Fetch values.yaml 과 그 revision 을 받는다.
//
// src 는 ParseContentRef 로 검증한 값이어야 한다. 영값이면 요청을 보내지 않는다.
func (f *Fetcher) Fetch(ctx context.Context, src ContentRef, token string) ([]byte, string, error) {
	if !src.valid() {

		return nil, "", fmt.Errorf("%w: ContentRef must come from ParseContentRef", ErrInvalidReference)
	}

	// per-call ref > default ref
	refParam := src.ref
	if refParam == "" {

		refParam = f.ref
	}

	// 1) values.yaml
	values, blobSHA, err := f.fetchContentBase64(ctx, f.contentRequest(src, src.path, refParam, token, kindContents))
	if err != nil {

		return nil, "", fmt.Errorf("fetch values.yaml failed: %w", err)
	}

	// 2) revision — 기본은 blob SHA. RevisionFromCommit 일 때만 커밋을 추가 조회한다.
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

			return values, "", &RevisionLookupError{Err: cErr}
		}

		rev = sha
	}

	return values, rev, nil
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

	var cb contentsBody
	if err := f.doJSON(ctx, cr, &cb); err != nil {

		return nil, "", err
	}

	if cb.dir {

		return nil, "", errors.New("path is a directory, not a file")
	}
	c := cb.file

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

	var commits []commitResp
	if err := f.doJSON(ctx, contentRequest{url: u, token: cr.token, kind: kindCommits}, &commits); err != nil {

		return "", err
	}

	if len(commits) == 0 || commits[0].SHA == "" {

		return "", fmt.Errorf("no commit found for path %q", cr.path)
	}

	return commits[0].SHA, nil
}

// doJSON 조건부 요청을 담당하는 단일 진입점. 헤더, rate limit, 메트릭은 transport 체인이 맡는다.
// 바디를 out 에 푼다. 200 이면 바디를 ETag 와 함께 캐시하고, 304 면 캐시된 바디를 푼다.
//
// If-None-Match 는 304 에 되돌려줄 바디가 있을 때만 보낸다. 그런데도 조건 없이 보낸 요청에 304 가 오면(스스로
// 조건부 요청을 붙이는 중간 캐시 등) 같은 호출 안에서 한 번만 다시 조건 없이 요청한다. 다음 poll 까지 미루면
// 그동안 쓸 내용이 없다. 다시 304 면 그 에러를 돌려준다.
func (f *Fetcher) doJSON(ctx context.Context, cr contentRequest, out any) error {

	key := fingerprintOf(cr.token).scopedKey(cr.url)

	var cond *etagEntry
	if cached, ok := f.cache.Get(key); ok && f.conditional && len(cached.body) > 0 {

		cond = &cached
	}

	err := f.request(ctx, cr, key, cond, out)
	if errors.Is(err, errUnexpectedNotModified) {

		err = f.request(ctx, cr, key, nil, out)
	}

	return err
}

// request 요청 하나. cond 가 있으면 그 ETag 로 조건부로 보내고, 304 에는 그 바디를 푼다.
func (f *Fetcher) request(ctx context.Context, cr contentRequest, key string, cond *etagEntry, out any) error {

	req, err := newRequest(ctx, cr.url, cr.kind, cr.token)
	if err != nil {

		return err
	}
	if cond != nil {

		req.Header.Set("If-None-Match", cond.etag)
	}

	resp, err := f.api.do(req)
	if err != nil {

		return err
	}
	defer drainAndClose(resp)

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {

			return apierr.Transport(err)
		}
		if len(body) > maxResponseBytes {

			return errResponseTooLarge
		}

		// 풀리지 않는 바디는 캐시하지 않는다. 캐시하면 다음 poll 부터 304 로 같은 바디를 되돌려 받는다.
		if err := json.Unmarshal(body, out); err != nil {

			return malformedResponse(err)
		}

		if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {

			f.cache.Put(key, etagEntry{etag: etag, body: body})
		}

		return nil

	case http.StatusNotModified:
		if cond == nil {

			return errUnexpectedNotModified
		}

		ovmetrics.ConditionalHitsTotal.WithLabelValues(cr.kind).Inc()

		// 캐시한 바디는 풀린 것만 넣었다.
		if err := json.Unmarshal(cond.body, out); err != nil {

			return malformedResponse(err)
		}

		return nil
	}

	// 1MB 초과는 파일 내용을 받는 요청에서만 생긴다. 공통 분류기에 두면 접근 프로브나 /commits 의 403 까지
	// 파일 크기 문제로 보고한다.
	if resp.StatusCode == http.StatusForbidden && cr.kind == kindContents && isTooLarge(resp) {

		return errTooLarge
	}

	err = responseError(resp)
	if errors.Is(err, errNotFound) {

		return fmt.Errorf("%w: %s", err, cr.url)
	}

	return err
}

func (f *Fetcher) apiURL(p string) string {

	return strings.TrimRight(f.baseURL, "/") + p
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

// contentsBody contents API 응답. 파일이면 객체가, 디렉터리 경로면 항목 배열이 온다. 둘 다 GitHub 의 정상
// 응답이라 풀리는 것으로 본다(디렉터리는 fetchContentBase64 가 영구 실패로 다룬다).
type contentsBody struct {
	dir  bool
	file contentResp
}

func (b *contentsBody) UnmarshalJSON(data []byte) error {
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '[' {

		b.dir = true
		return nil
	}

	return json.Unmarshal(data, &b.file)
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
