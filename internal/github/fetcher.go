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
	"github.com/octovault/octovault/internal/httpbody"
	"github.com/octovault/octovault/internal/lru"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// maxResponseBytes 성공 응답에서 읽는 최대 바이트. contents API 는 1MB 이하의 파일만 내용을 담아 주고(base64 와
// JSON 을 더해 약 1.4MB), ConfigMap/Secret 도 1MiB 를 넘을 수 없다. 이보다 큰 응답은 GitHub 의 정상 응답이 아니므로
// (잘못된 프록시 등) 끝까지 읽어 메모리에 올리거나 ETag 캐시에 넣지 않는다.
const maxResponseBytes = 2 << 20

// errResponseTooLarge 성공 응답이 maxResponseBytes 를 넘었다. 영구 실패다. 같은 응답이면 다시 받아도 같다.
var errResponseTooLarge = fmt.Errorf("GitHub response is larger than %d bytes", maxResponseBytes)

// errUnexpectedNotModified If-None-Match 없이 보낸 요청에 304 가 왔다. 되돌려줄 본문이 없다. 처음 요청에는 붙였어도
// 리다이렉트를 따라간 요청에서 304 가 왔다면 그 요청에는 붙지 않았으므로 여기에 든다(answersCondition).
var errUnexpectedNotModified = errors.New("GitHub answered 304 Not Modified to a request without If-None-Match")

// malformedResponse 200 응답을 끝까지 받았는데 GitHub 의 JSON 이 아니다(프록시의 오류 페이지, 잘린 본문). 영구
// 실패다. 일시적 실패는 같은 요청이 그대로 성공할 수 있고 원인이 알려진 일시적 원인(전송 오류, 타임아웃, 5xx,
// 429)일 때만이다. 응답 내용이 틀린 것은 그렇지 않다. 일시적으로 보면 원인이 계속되는 동안 Ready=Unknown 으로
// 남는다. 영구 실패도
// 다음 poll 에 다시 받고, 이 바디는 캐시하지 않으므로 그때 새로 받는다(request).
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

// RepositoryMovedError GitHub 가 요청한 저장소 대신 다른 owner 의 저장소로 답했다. 이름이 바뀌거나 다른 owner 로
// 옮겨진 저장소의 옛 주소에 GitHub 는 /repositories/{id}/... 로 301 리다이렉트하고, 클라이언트는 같은 origin 의
// 리다이렉트를 따라간다(GitHub REST API 권장 사항, redirect.SameOrigin). 그 끝의 응답은 새 owner 의 저장소다.
//
// owner 는 OctoRepository 의 organization 과 같아야 하는 보안 경계다(ParseContentRef, RepositoryOwnerMismatch). 그
// 경계를 요청 주소에서만 확인하면, 저장소가 organization 밖으로 옮겨진 뒤에도 옛 주소로 그 내용을 받아 동기화한다.
// 영구 실패다. spec.repository 나 OctoRepository 를 고쳐야 풀린다. 같은 owner 안에서 이름만 바뀐 저장소는 경계 안이므로
// 그대로 받는다.
type RepositoryMovedError struct {
	Requested string // 요청한 "owner/repo"
	Actual    string // 응답이 가리키는 "owner/repo"
}

func (e *RepositoryMovedError) Error() string {

	return fmt.Sprintf("GitHub answered for repository %q instead of %q: the repository moved to another owner",
		e.Actual, e.Requested)
}

// fetchTimeout 요청 하나에 허용하는 시간. 같은 토큰의 앞 요청을 기다린 시간은 세지 않는다(apiClient.do).
const fetchTimeout = 15 * time.Second

// errNotFound 요청한 경로가 저장소에 없다(404).
var errNotFound = errors.New("404 not found")

type Options struct {
	BaseURL    *url.URL     // nil 이면 DefaultBaseURL. host 가 있는 절대 URL(GIT_API_URL 은 config.Load 가 검사한다)
	HTTPClient *http.Client // nil 이면 http.Client{}. 어느 쪽이든 요청마다 fetchTimeout 이 걸린다

	Ref       string // default ref (fallback when per-call ref is empty)
	UserAgent string // 비우면 DefaultUserAgent

	// RevisionFromCommit true 면 revision 을 얻기 위해 /commits 를 추가 조회한다.
	// false(기본)면 contents 응답에 이미 들어있는 blob SHA 를 쓴다. blob SHA 는
	// 파일 내용이 바뀔 때만 변하므로 revision 마커로 충분하며 요청 1개를 아낀다.
	RevisionFromCommit bool

	// CacheEntries ETag 캐시의 최대 항목 수. 0 이면 DefaultCacheEntries.
	CacheEntries int

	// CacheBytes ETag 캐시가 담는 내용의 최대 바이트 수. 0 이면 DefaultCacheBytes.
	CacheBytes int64

	// DisableConditionalRequests true 면 If-None-Match 를 보내지 않고 ETag 캐시도 만들지 않는다. 디버깅용.
	DisableConditionalRequests bool

	// TokenGate 토큰별 rate limit 기억. AccessChecker 와 같은 값을 넘기면 한쪽이 받은 제한을 함께 지킨다.
	// nil 이면 실제 시계를 쓰는 이 Fetcher 전용 게이트를 만든다. 시계는 게이트가 가진다. 테스트는
	// NewTokenGate(가짜 시계)를 넘긴다.
	TokenGate *TokenGate
}

type Fetcher struct {
	api                apiClient
	ref                string
	revisionFromCommit bool

	// cache 조건부 요청에 쓰는 ETag 캐시. 조건부 요청을 끄면 nil 이다(읽지 않을 캐시는 만들지 않는다).
	cache *lru.Cache[etagEntry]
}

// resource 응답에서 쓰는 것. contents 는 푼 파일 내용과 blob SHA, /commits 는 커밋 SHA 만 쓴다.
type resource struct {
	content []byte
	sha     string
}

// etagEntry 조건부 요청에 필요한 ETag 와, 304 응답에 되돌려줄 해석 결과.
//
// GitHub 는 If-None-Match 로 304 를 받은 요청을 primary rate limit 에 카운트하지 않는다.
// 따라서 내용이 바뀌지 않는 한 폴링 비용이 0 이 된다.
//
// 응답 바디가 아니라 바디를 해석한 결과를 둔다. 바디는 base64 를 담은 JSON 이라 1MB 파일이면 약 1.4MB 인데, 쓰는
// 것은 푼 내용과 SHA 뿐이다. 해석은 바디만으로 정해지므로(같은 ETag 면 같은 결과) 결과를 두면 바디를 둔 것과 같다.
// err 는 바디가 GitHub 의 정상 응답이지만 쓸 수 없는 내용일 때(디렉터리, symlink, 1MB 초과 등)의 판정이다. 304 에도
// 같은 판정을 돌려준다.
type etagEntry struct {
	etag string
	res  *resource
	err  error
}

// usable 304 에 되돌려줄 해석 결과가 있는지.
func (e etagEntry) usable() bool {

	return e.etag != "" && (e.res != nil || e.err != nil)
}

// etagEntryCost 캐시 바이트 한도에 셈하는 항목의 크기. 키(URL 과 토큰 지문), ETag, 내용, SHA, 판정 문구다.
func etagEntryCost(key string, e etagEntry) int64 {

	n := len(key) + len(e.etag)
	if e.res != nil {

		n += len(e.res.content) + len(e.res.sha)
	}
	if e.err != nil {

		n += len(e.err.Error())
	}

	return int64(n)
}

func NewFetcher(opts Options) *Fetcher {

	// rate limit 에 걸린 토큰은 리셋 전까지 GitHub 를 다시 부르지 않는다(TokenGate). 대상 변경 이벤트나 status
	// 기록 재시도처럼 poll 주기와 무관하게 reconcile 이 돌아도 한도가 풀리기 전에는 요청이 나가지 않는다.
	api := apiClientOptions{
		BaseURL: opts.BaseURL, HTTPClient: opts.HTTPClient, UserAgent: opts.UserAgent,
		TokenGate: opts.TokenGate, Timeout: fetchTimeout,
	}.build()

	f := &Fetcher{
		api:                api,
		ref:                strings.TrimSpace(opts.Ref),
		revisionFromCommit: opts.RevisionFromCommit,
	}

	if !opts.DisableConditionalRequests {

		f.cache = lru.New(opts.CacheEntries, lru.WithMaxCost(positiveOr(opts.CacheBytes, DefaultCacheBytes), etagEntryCost))
	}

	return f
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
	// 값 파일을 읽는 것이 Fetch 의 본래 작업이라 덧붙일 말이 없다. 무엇을 하다 실패했는지("failed to fetch values")는
	// 부르는 쪽이 한 번 붙인다. 여기서도 붙이면 status 가 "failed to fetch values: fetch values.yaml failed: ..." 가 된다.
	values, blobSHA, err := f.fetchContentBase64(ctx, f.contentRequest(src, refParam, token))
	if err != nil {

		return nil, "", err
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
		// 같은 토큰의 차례를 기다리다 보내지 않은 조회는 실패한 조회가 아니다. RevisionLookupError 로 돌려주면 내용이
		// 바뀐 동기화가 RevisionUnresolved 로 기록된다. Fetch 전체를 ErrTokenBusy 로 돌려 곧 다시 시도하게 한다. 그때
		// 내용은 ETag 로 304 를 받으므로 한도를 쓰지 않는다.
		if errors.Is(cErr, ErrTokenBusy) {

			return nil, "", fmt.Errorf("commit lookup: %w", cErr)
		}

		// 내용을 받은 뒤 그사이 저장소가 다른 owner 로 옮겨졌다. revision 만 모르는 것이 아니라, 받은 내용도 더는
		// organization 의 저장소 것이라고 할 수 없다.
		if _, moved := errors.AsType[*RepositoryMovedError](cErr); moved {

			return nil, "", fmt.Errorf("commit lookup: %w", cErr)
		}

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

// contentRequest src 의 values 파일을 받는 contents API 요청.
func (f *Fetcher) contentRequest(src ContentRef, refParam, token string) contentRequest {

	u := f.api.url(fmt.Sprintf("/repos/%s/%s/contents/%s",
		url.PathEscape(src.owner), url.PathEscape(src.repo), escapePath(src.path)))

	if refParam != "" {

		u += "?ref=" + url.QueryEscape(refParam)
	}

	return contentRequest{url: u, owner: src.owner, repo: src.repo, path: src.path, token: token, kind: kindContents}
}

type contentRequest struct {
	url string

	// owner, repo 요청한 저장소. 응답이 가리키는 저장소의 owner 와 같아야 한다(checkOwner).
	owner string
	repo  string

	path  string // contents 요청이 가리키는 파일 경로. 응답의 path 와 같아야 한다.
	token string
	kind  string
}

// checkOwner 응답이 요청한 owner 의 저장소에 대한 것인지 확인한다. apiURL 은 응답 본문의 url 이다. GitHub 은 이 값에
// 자원의 정식 주소(/repos/{owner}/{repo}/{kind}/...)를 적는다. 리다이렉트를 따라갔다면 옮겨 간 저장소의 주소다.
// 요청 주소나 최종 요청 주소(/repositories/{id}/...)로는 owner 를 알 수 없다.
//
// host 와 앞부분 경로는 비교하지 않는다. GHES 는 자신이 아는 외부 주소를 적으므로, 클러스터 안의 다른 주소로
// GIT_API_URL 을 설정했어도 맞아야 한다. url 은 GitHub 이 contents 와 commit 응답에 늘 담는 필드다. 없거나 저장소를
// 가리키지 않으면 GitHub 의 정상 응답이 아니다.
func (cr contentRequest) checkOwner(apiURL string) error {

	owner, repo, ok := repositoryOf(apiURL, cr.kind)
	if !ok {

		return malformedResponse(fmt.Errorf("response url %q does not name a repository", apiURL))
	}

	if !strings.EqualFold(owner, cr.owner) {

		return &RepositoryMovedError{Requested: cr.owner + "/" + cr.repo, Actual: owner + "/" + repo}
	}

	return nil
}

// repositoryOf GitHub API 주소에서 owner 와 repo 를 꺼낸다. 경로의 ".../repos/{owner}/{repo}/{kind}/..." 부분을 찾는다.
// 앞부분 경로(GHES 의 /api/v3)는 무엇이든 된다.
func repositoryOf(apiURL, kind string) (owner, repo string, ok bool) {

	u, err := url.Parse(apiURL)
	if err != nil {

		return "", "", false
	}

	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := 0; i+3 < len(segs); i++ {
		if segs[i] == "repos" && segs[i+3] == kind && segs[i+1] != "" && segs[i+2] != "" {

			return segs[i+1], segs[i+2], true
		}
	}

	return "", "", false
}

func (f *Fetcher) fetchContentBase64(ctx context.Context, cr contentRequest) ([]byte, string, error) {

	res, err := fetchResource(ctx, f, cr, func(cb contentsBody) (resource, error) {
		return fileContent(cr, cb)
	})
	if err != nil {

		return nil, "", err
	}

	return res.content, res.sha, nil
}

// fileContent contents 응답에서 파일 내용과 blob SHA 를 꺼낸다. 응답만으로 정해지므로 결과를 ETag 와 함께 캐시한다.
func fileContent(cr contentRequest, cb contentsBody) (resource, error) {
	if cb.dir {

		return resource{}, errors.New("path is a directory, not a file")
	}
	c := cb.file

	if err := cr.checkOwner(c.URL); err != nil {

		return resource{}, err
	}

	// 저장소 밖을 가리키는 symlink, submodule 등은 type 이 file 이 아니고 내용도 없다.
	// 아래 1MB 판정보다 먼저 걸러야 원인과 다른 메시지가 나가지 않는다.
	if c.Type != "" && c.Type != "file" {

		return resource{}, fmt.Errorf("path is a %s, not a file", c.Type)
	}

	// 받은 파일이 요청한 파일인지 확인한다. 서버나 프록시가 요청 경로를 정규화하거나 다시 쓰면 다른 파일,
	// 다른 저장소의 내용이 올 수 있다. 입력 검증(ParseFilePath)이 놓친 변형이 있어도 여기서 막힌다.
	if c.Path != cr.path {

		return resource{}, fmt.Errorf("GitHub returned path %q for requested path %q", c.Path, cr.path)
	}

	// 1MB 를 넘는 파일은 contents API 가 내용 없이 encoding "none" 으로 돌려준다.
	// ConfigMap/Secret 자체가 1MiB 를 넘을 수 없으므로 다른 API 로 받아올 이유가 없다.
	if strings.EqualFold(strings.TrimSpace(c.Encoding), "none") || (c.Content == "" && c.Size > 0) {

		return resource{}, fmt.Errorf("file is %d bytes: GitHub's contents API does not return files over 1MB "+
			"inline, and a ConfigMap or Secret cannot exceed 1MiB", c.Size)
	}

	if strings.ToLower(strings.TrimSpace(c.Encoding)) != "base64" {

		return resource{}, fmt.Errorf("unsupported encoding %q", c.Encoding)
	}

	raw := strings.ReplaceAll(c.Content, "\n", "")

	out, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {

		return resource{}, fmt.Errorf("base64 decode: %w", err)
	}

	return resource{content: out, sha: c.SHA}, nil
}

type commitRequest struct {
	owner string
	repo  string
	path  string
	ref   string
	token string
}

func (f *Fetcher) fetchLatestCommitSHA(ctx context.Context, cr commitRequest) (string, error) {

	u := f.api.url(fmt.Sprintf("/repos/%s/%s/commits", url.PathEscape(cr.owner), url.PathEscape(cr.repo)))

	v := url.Values{}
	v.Set("path", cr.path)
	v.Set("per_page", "1")

	if strings.TrimSpace(cr.ref) != "" {

		v.Set("sha", cr.ref) // branch/tag/SHA pin
	}

	u += "?" + v.Encode()

	req := contentRequest{url: u, owner: cr.owner, repo: cr.repo, token: cr.token, kind: kindCommits}
	res, err := fetchResource(ctx, f, req,
		func(commits []commitResp) (resource, error) {
			if len(commits) == 0 || commits[0].SHA == "" {

				return resource{}, fmt.Errorf("no commit found for path %q", cr.path)
			}

			if err := req.checkOwner(commits[0].URL); err != nil {

				return resource{}, err
			}

			return resource{sha: commits[0].SHA}, nil
		})
	if err != nil {

		return "", err
	}

	return res.sha, nil
}

// fetchResource 조건부 요청을 담당하는 단일 진입점. 헤더, rate limit, 메트릭은 transport 체인이 맡는다.
// 200 이면 바디를 B 로 풀고 interpret 로 해석해, 그 결과를 ETag 와 함께 캐시한다. 304 면 캐시한 결과를 돌려준다.
//
// If-None-Match 는 요청한 주소에 대한 조건이라 리다이렉트를 따라간 요청에는 붙지 않는다(redirect.SameOrigin). 304 는
// 그 조건을 붙여 보낸 요청에 대한 답일 때만 캐시한 결과로 바꾼다(answersCondition). 그래서 리다이렉트 뒤에는 언제나
// 본문을 받아 어느 저장소의 응답인지 확인한다(checkOwner).
//
// If-None-Match 는 304 에 되돌려줄 결과가 있을 때만 보낸다. 그런데도 조건 없이 보낸 요청에 304 가 오면(스스로
// 조건부 요청을 붙이는 중간 캐시 등) 같은 호출 안에서 한 번만 다시 조건 없이 요청한다. 다음 poll 까지 미루면
// 그동안 쓸 내용이 없다. 다시 304 면 그 에러를 돌려준다.
//
// 돌려주는 내용은 캐시한 것의 사본이다. 호출자가 고쳐도 다음 304 에 돌려줄 내용은 바뀌지 않는다.
func fetchResource[B any](ctx context.Context, f *Fetcher, cr contentRequest,
	interpret func(B) (resource, error)) (resource, error) {

	key := fingerprintOf(cr.token).scopedKey(cr.url)

	var cond *etagEntry
	if cached, ok := f.cache.Get(key); ok && cached.usable() {

		cond = &cached
	}

	res, err := request(ctx, f, cr, key, cond, interpret)
	if errors.Is(err, errUnexpectedNotModified) {

		res, err = request(ctx, f, cr, key, nil, interpret)
	}

	res.content = bytes.Clone(res.content)

	return res, err
}

// request 요청 하나. cond 가 있으면 그 ETag 로 조건부로 보내고, 304 에는 그 결과를 돌려준다.
func request[B any](ctx context.Context, f *Fetcher, cr contentRequest, key string, cond *etagEntry,
	interpret func(B) (resource, error)) (resource, error) {

	req, err := newRequest(ctx, cr.url, cr.kind, cr.token)
	if err != nil {

		return resource{}, err
	}
	if cond != nil {

		req.Header.Set("If-None-Match", cond.etag)
	}

	resp, err := f.api.do(req)
	if err != nil {

		return resource{}, err
	}
	defer httpbody.DrainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {

			return resource{}, apierr.Transport(err)
		}
		if len(body) > maxResponseBytes {

			return resource{}, errResponseTooLarge
		}

		// 풀리지 않는 바디는 캐시하지 않는다. 캐시하면 다음 poll 부터 304 로 같은 바디를 되돌려 받는다.
		var decoded B
		if err := json.Unmarshal(body, &decoded); err != nil {

			return resource{}, malformedResponse(err)
		}

		res, err := interpret(decoded)
		if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {

			entry := etagEntry{etag: etag, err: err}
			if err == nil {

				entry.res = &res
			}

			f.cache.Put(key, entry)
		}

		return res, err

	case http.StatusNotModified:
		if cond == nil || !answersCondition(resp, req, cond.etag) {

			return resource{}, errUnexpectedNotModified
		}

		ovmetrics.ConditionalHitsTotal.WithLabelValues(cr.kind).Inc()

		// 캐시한 결과는 풀린 바디에서 얻은 것만 넣었다.
		if cond.err != nil {

			return resource{}, cond.err
		}

		return *cond.res, nil
	}

	// 1MB 초과는 파일 내용을 받는 요청에서만 생긴다. 공통 분류기에 두면 접근 프로브나 /commits 의 403 까지
	// 파일 크기 문제로 보고한다.
	if resp.StatusCode == http.StatusForbidden && cr.kind == kindContents && isTooLarge(resp) {

		return resource{}, errTooLarge
	}

	err = responseError(resp)
	if errors.Is(err, errNotFound) {

		return resource{}, fmt.Errorf("%w: %s", err, cr.url)
	}

	return resource{}, err
}

// answersCondition 304 응답 resp 가 req 의 주소에 etag 로 보낸 조건부 요청에 대한 답인지.
//
// 304 는 받은 요청의 조건이 거짓이라는 답이다(RFC 9110 15.4.5). 그 조건은 요청 대상에 대해 평가되고, 서버는
// 리다이렉트로 답할 요청의 조건은 평가하지 않는다(RFC 9110 13.2.1). 그러니 캐시한 결과로 바꿔도 되는 304 는 그
// 결과를 받은 주소(캐시 키)에 그 ETag 를 붙여 보낸 요청의 답뿐이다. 리다이렉트를 따라간 요청은 주소가 다르고
// 조건도 떼었다(redirect.SameOrigin). 거기에 304 가 오면(스스로 조건을 붙이는 중간 캐시 등) 옮겨 간 저장소의
// 응답인지 확인하지 못한 채 옛 저장소에 대해 캐시한 내용을 쓰게 된다.
//
// 응답을 받은 요청은 resp.Request 다. 리다이렉트를 따라갔다면 마지막 요청이다. 호출자가 준 Transport 가 이 필드를
// 채우지 않아도 authTransport 가 채운다.
func answersCondition(resp *http.Response, req *http.Request, etag string) bool {

	sent := resp.Request
	if sent == nil || sent.URL == nil {

		return false
	}

	return sent.URL.String() == req.URL.String() && sent.Header.Get("If-None-Match") == etag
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
	URL      string `json:"url"` // 이 파일의 정식 API 주소(checkOwner)
}

type commitResp struct {
	SHA string `json:"sha"`
	URL string `json:"url"` // 이 커밋의 정식 API 주소(checkOwner)
}
