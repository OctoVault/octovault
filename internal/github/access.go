package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/octovault/octovault/internal/lru"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

const (
	// DefaultAccessTTL 성공한 자격증명 검증을 신뢰하는 기간
	DefaultAccessTTL = 10 * time.Minute

	// DefaultAccessNegativeTTL 실패한 검증을 캐시하는 기간.
	//
	// 캐시 키에 토큰 지문이 들어가므로 토큰을 고쳐 넣으면 즉시 재검증된다.
	// 따라서 이 값은 "같은 토큰인데 조직 쪽 권한이 바뀐 경우"만 커버하면 되고,
	// 짧게 잡을 이유가 없다. 짧으면 잘못된 토큰이 계속 API 를 낭비한다.
	DefaultAccessNegativeTTL = 5 * time.Minute

	// DefaultAccessTransientTTL 토큰과 무관한 이유(네트워크 오류, 타임아웃, 5xx)로 검증하지 못한 결과를 캐시하는 기간.
	//
	// 같은 조직과 토큰을 쓰는 OctoRepository 들이 이 기간 동안 프로브 결과 하나를 공유한다. 캐시하지 않으면
	// GitHub 장애 중에 OctoRepository 수에 비례해 프로브가 늘어난다. 장애가 끝난 뒤 회복을 확인하기까지의
	// 지연이 이 값이므로 negative TTL 보다 짧게 잡는다.
	DefaultAccessTransientTTL = time.Minute

	probeTimeout = 10 * time.Second
)

type AccessOptions struct {
	BaseURL      string
	HTTPClient   *http.Client
	UserAgent    string
	TTL          time.Duration
	NegativeTTL  time.Duration
	TransientTTL time.Duration
	CacheEntries int
	Now          func() time.Time
}

// AccessChecker 조직/사용자 접근 권한 검증기.
//
// 검증 결과를 TTL 동안 캐시하므로, reconcile 이 몇 번 돌든 TTL 안에서는
// GitHub 요청이 발생하지 않는다. OctoRepository 가 watch/fan-out 으로
// 자주 깨어나도 rate limit 을 소모하지 않게 하는 것이 목적이다. 캐시가 빈 키를 여러 reconcile 이
// 동시에 검증하면 프로브는 한 번만 나가고 결과를 공유한다.
type AccessChecker struct {
	baseURL      string
	httpClient   *http.Client
	userAgent    string
	ttl          time.Duration
	negativeTTL  time.Duration
	transientTTL time.Duration
	cache        *lru.Cache[accessEntry]
	inflight     singleflight.Group
	now          func() time.Time
}

// AccessResult 검증 성공 시 함께 알 수 있는 정보.
type AccessResult struct {
	// LimitedToPublic 클래식 PAT 의 X-OAuth-Scopes 에 "repo" 가 없어 public 저장소만 읽을 수 있다.
	// fine-grained PAT 나 GitHub App 토큰은 이 헤더를 보내지 않으므로 항상 false 다.
	LimitedToPublic bool
}

// AccessDeniedError GitHub 가 자격증명이나 대상을 확정적으로 거절했다(401, rate limit 이 아닌 403, 404,
// 그리고 408 을 뺀 나머지 4xx 와 따라가지 않은 3xx).
//
// 같은 토큰으로 바로 다시 물어도 결과가 같으므로 negative TTL 동안 캐시한다. 네트워크 오류, 타임아웃,
// 408, 5xx 같은 일시적 실패는 이 타입이 아니라 TransientAccessError 다. 그런 실패를 접근 거부로 보고하면
// GitHub 가 잠깐 흔들린 것만으로 negative TTL 내내 Failed/AccessDenied 로 남는다.
type AccessDeniedError struct {
	// StatusCode 거절한 응답의 상태 코드. 조직/사용자 프로브의 거절을 합친 에러면 0 이다.
	StatusCode int
	Message    string
}

func (e *AccessDeniedError) Error() string {

	return e.Message
}

// IsAccessDenied 에러 체인에 확정적인 접근 거부(AccessDeniedError)가 있는지 확인한다.
func IsAccessDenied(err error) bool {

	var denied *AccessDeniedError

	return errors.As(err, &denied)
}

func denied(status int, format string, args ...any) error {

	return &AccessDeniedError{StatusCode: status, Message: fmt.Sprintf(format, args...)}
}

// TransientAccessError 토큰과 무관한 이유(네트워크 오류, 타임아웃, 408, 5xx)로 검증하지 못했다.
//
// 접근 거부가 아니므로 transient TTL 동안만 캐시하고, 호출자는 RetryAfter 뒤에 다시 검증한다.
type TransientAccessError struct {
	Subject string // "organization" 또는 "user"
	Owner   string

	// Cause 실패 종류의 짧은 요약("503 Service Unavailable", "timeout", "network error").
	// 접속한 IP 와 포트처럼 시도마다 바뀌는 값을 넣지 않는다. status 메시지가 매번 달라지면
	// 재시도할 때마다 status 를 다시 쓰고 이벤트를 새로 남긴다.
	Cause string

	// Err 원본 에러. 로그용이며 HTTP 상태 코드로 실패한 경우 nil 이다.
	Err error

	// RetryAfter 다음 검증까지 기다릴 시간. 캐시에서 꺼낼 때 남은 시간으로 다시 계산한다.
	RetryAfter time.Duration
}

// Summary status 메시지용 요약. 같은 종류의 실패면 항상 같은 문자열이다.
func (e *TransientAccessError) Summary() string {

	return fmt.Sprintf("cannot verify %s %q: %s", e.Subject, e.Owner, e.Cause)
}

func (e *TransientAccessError) Error() string {
	if e.Err == nil {

		return e.Summary()
	}

	return e.Summary() + ": " + e.Err.Error()
}

func (e *TransientAccessError) Unwrap() error {

	return e.Err
}

// AsTransientAccessError 에러 체인에서 TransientAccessError 를 꺼낸다.
func AsTransientAccessError(err error) (*TransientAccessError, bool) {

	var te *TransientAccessError
	if errors.As(err, &te) {

		return te, true
	}

	return nil, false
}

// statusCause 상태 코드로 실패한 경우의 Cause. resp.Status 는 서버가 보낸 사유 문구를 그대로 담으므로 쓰지 않는다.
func statusCause(code int) string {

	return fmt.Sprintf("%d %s", code, http.StatusText(code))
}

// transportFailure 요청을 보내지 못했거나 응답을 받지 못한 에러를 일시적 실패로 분류한다.
func transportFailure(spec probeSpec, err error) error {

	cause := "network error"

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {

		cause = "timeout"
	}

	return &TransientAccessError{Subject: spec.subject, Owner: spec.owner, Cause: cause, Err: err}
}

type accessEntry struct {
	err       error
	result    AccessResult
	expiresAt time.Time

	// preferUser 이 owner 가 조직이 아니라 개인 계정으로 확인된 경우 true.
	// 다음 검증에서 조직 프로브를 건너뛰어 요청 1개를 아낀다.
	preferUser bool
}

func NewAccessChecker(opts AccessOptions) *AccessChecker {

	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {

		base = "https://api.github.com"
	}

	hc := opts.HTTPClient
	if hc == nil {

		hc = &http.Client{Timeout: probeTimeout}
	}

	ua := opts.UserAgent
	if ua == "" {

		ua = "octovault-operator"
	}

	ttl := opts.TTL
	if ttl <= 0 {

		ttl = DefaultAccessTTL
	}

	negTTL := opts.NegativeTTL
	if negTTL <= 0 {

		negTTL = DefaultAccessNegativeTTL
	}

	transientTTL := opts.TransientTTL
	if transientTTL <= 0 {

		transientTTL = DefaultAccessTransientTTL
	}

	nowFn := opts.Now
	if nowFn == nil {

		nowFn = time.Now
	}

	return &AccessChecker{
		baseURL:      base,
		httpClient:   hc,
		userAgent:    ua,
		ttl:          ttl,
		negativeTTL:  negTTL,
		transientTTL: transientTTL,
		cache:        lru.New[accessEntry](opts.CacheEntries),
		now:          nowFn,
	}
}

// Check 접근 가능 여부만 필요한 호출자를 위한 래퍼.
func (a *AccessChecker) Check(ctx context.Context, org, token string) error {

	_, err := a.CheckAccess(ctx, org, token)

	return err
}

// CheckAccess controller.OrgAccessChecker 를 만족한다.
//
// 캐시가 빈 키를 여러 호출자가 동시에 검증하면 프로브는 한 번만 나간다. 프로브는 어느 한 호출자의
// ctx 에 묶이지 않는다. 처음 요청한 reconcile 이 취소돼도 기다리던 다른 호출자까지 실패하지 않도록
// 취소를 끊은 ctx 로 보내고(프로브마다 probeTimeout 이 걸린다), 각 호출자는 자기 ctx 가 끝나면
// 결과를 기다리지 않고 돌아간다.
func (a *AccessChecker) CheckAccess(ctx context.Context, org, token string) (AccessResult, error) {

	owner := strings.TrimPrefix(strings.TrimSpace(org), "github.com/")

	// "." 와 ".." 는 이스케이프해도 경로 세그먼트로 해석돼 /orgs/../repos 처럼 다른 엔드포인트를 가리킨다.
	// GitHub 의 owner 이름은 "." 로 시작할 수 없으므로 그런 이름은 모두 거절한다.
	if owner == "" || strings.HasPrefix(owner, ".") {

		return AccessResult{}, fmt.Errorf("invalid owner: expected 'github.com/<owner>', got %q", org)
	}

	key := credentialScopedKey(owner, token)

	if e, ok := a.fresh(key); ok {

		ovmetrics.CredentialCheckCacheTotal.WithLabelValues("hit").Inc()

		return e.result, cachedError(e, a.now())
	}

	ovmetrics.CredentialCheckCacheTotal.WithLabelValues("miss").Inc()

	if err := ctx.Err(); err != nil {

		return AccessResult{}, err
	}

	pctx := context.WithoutCancel(ctx)
	ch := a.inflight.DoChan(key, func() (v any, err error) {
		// singleflight 가 따로 띄운 고루틴이라 여기서 난 panic 은 reconcile 의 recover 가 잡지 못하고
		// 프로세스를 죽인다. 해당 검증만 실패하게 한다.
		defer func() {
			if r := recover(); r != nil {

				err = fmt.Errorf("access check panicked: %v", r)
			}
		}()

		// 앞선 호출이 방금 채웠을 수 있다.
		if e, ok := a.fresh(key); ok {

			return e, nil
		}

		return a.refresh(pctx, key, owner, token), nil
	})

	select {
	case <-ctx.Done():
		return AccessResult{}, ctx.Err()

	case res := <-ch:
		if res.Err != nil {

			return AccessResult{}, res.Err
		}

		e, _ := res.Val.(accessEntry)

		return e.result, cachedError(e, a.now())
	}
}

// fresh 아직 만료되지 않은 캐시 항목.
func (a *AccessChecker) fresh(key string) (accessEntry, bool) {

	e, ok := a.cache.Get(key)
	if !ok || !a.now().Before(e.expiresAt) {

		return accessEntry{}, false
	}

	return e, true
}

// refresh 프로브하고 결과를 캐시에 넣는다. 만료된 항목도 preferUser 기억을 위해 읽는다.
func (a *AccessChecker) refresh(ctx context.Context, key, owner, token string) accessEntry {

	prev, hadPrev := a.cache.Get(key)

	outcome, err := a.probe(ctx, probeTarget{
		owner:      owner,
		token:      token,
		preferUser: hadPrev && prev.preferUser,
	})

	// 만료 시각은 응답을 받은 뒤의 시각으로 잡는다. 프로브가 오래 걸려도 캐시 기간이 줄지 않는다.
	entry := accessEntry{
		err:        err,
		result:     AccessResult{LimitedToPublic: outcome.limitedToPublic},
		expiresAt:  a.now().Add(a.cacheTTLFor(err)),
		preferUser: outcome.preferUser,
	}
	a.cache.Put(key, entry)

	return entry
}

type probeTarget struct {
	owner      string
	token      string
	preferUser bool
}

type probeOutcome struct {
	preferUser      bool // owner 가 개인 계정으로 판별됨
	limitedToPublic bool
}

// cachedError 캐시된 실패를 돌려준다. rate limit 과 일시적 실패는 RetryAfter 를 지금 기준으로 다시 계산한다.
// 처음 계산한 값을 그대로 돌려주면 캐시에 오래 머물수록 호출자가 만료 시각을 넘겨서까지 기다린다.
func cachedError(e accessEntry, now time.Time) error {
	if rle, ok := AsRateLimitError(e.err); ok {

		fresh := *rle
		fresh.RetryAfter = clampBackoff(e.expiresAt.Sub(now))

		return &fresh
	}

	if te, ok := AsTransientAccessError(e.err); ok {

		fresh := *te
		fresh.RetryAfter = max(e.expiresAt.Sub(now), time.Second)

		return &fresh
	}

	return e.err
}

// probe 접근 가능 여부를 실제로 확인한다.
//
// 다음 프로브로 넘어가는 것은 앞 프로브가 확정적으로 거절됐을 때뿐이다. owner 가 조직이 아니라
// 개인 계정이거나 그 반대일 수 있어서다. rate limit 이나 일시적 오류면 다음 프로브도 같은 이유로
// 실패하고 한도만 더 쓴다. 게다가 그 프로브가 성공하면 owner 의 종류를 잘못 기억하게 된다.
func (a *AccessChecker) probe(ctx context.Context, target probeTarget) (probeOutcome, error) {

	owner := url.PathEscape(target.owner)
	orgProbe := probeSpec{
		url:     fmt.Sprintf("%s/orgs/%s/repos?per_page=1", a.baseURL, owner),
		kind:    "org-probe",
		subject: "organization",
		owner:   target.owner,
		token:   target.token,
	}
	userProbe := probeSpec{
		url:     fmt.Sprintf("%s/users/%s/repos?per_page=1", a.baseURL, owner),
		kind:    "user-probe",
		subject: "user",
		owner:   target.owner,
		token:   target.token,
	}

	// userErr 이번 검증에서 이미 받은 사용자 프로브의 거절. 같은 프로브를 두 번 보내지 않는다.
	var userErr error

	if target.preferUser {

		limited, err := a.probeList(ctx, userProbe)
		if err == nil {

			return probeOutcome{preferUser: true, limitedToPublic: limited}, nil
		}

		if !IsAccessDenied(err) {

			return probeOutcome{preferUser: true}, err
		}

		userErr = err
	}

	limited, orgErr := a.probeList(ctx, orgProbe)
	if orgErr == nil {

		return probeOutcome{limitedToPublic: limited}, nil
	}

	if !IsAccessDenied(orgErr) {

		return probeOutcome{preferUser: target.preferUser}, orgErr
	}

	if userErr == nil {

		limited, userErr = a.probeList(ctx, userProbe)
		if userErr == nil {

			return probeOutcome{preferUser: true, limitedToPublic: limited}, nil
		}
	}

	if !IsAccessDenied(userErr) {

		return probeOutcome{preferUser: target.preferUser}, userErr
	}

	// 두 프로브가 모두 확정적으로 거절됐을 때만 접근 거부다.
	return probeOutcome{preferUser: target.preferUser}, denied(0, "org probe failed: %v; user probe failed: %v", orgErr, userErr)
}

// cacheTTLFor rate limit 이면 리셋 시점까지 캐시해 재시도를 막는다. 확정적인 거절은 negative TTL,
// 일시적 실패는 transient TTL 동안 캐시한다. 그 밖의 실패(요청을 만들지 못함)는 캐시하지 않는다.
func (a *AccessChecker) cacheTTLFor(err error) time.Duration {
	if err == nil {

		return a.ttl
	}

	if rle, ok := AsRateLimitError(err); ok {

		return rle.RetryAfter
	}

	if IsAccessDenied(err) {

		return a.negativeTTL
	}

	if _, ok := AsTransientAccessError(err); ok {

		return a.transientTTL
	}

	return 0
}

type probeSpec struct {
	url     string
	kind    string
	subject string
	owner   string
	token   string
}

// probeList 성공하면 토큰이 public 저장소로 제한되는지 함께 반환한다.
func (a *AccessChecker) probeList(ctx context.Context, spec probeSpec) (bool, error) {

	cctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, spec.url, nil)
	if err != nil {

		return false, err
	}

	req.Header.Set("Authorization", "Bearer "+spec.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", a.userAgent)

	resp, err := a.httpClient.Do(req)
	if err != nil {

		return false, transportFailure(spec, err)
	}
	defer func() {
		// 커넥션 재사용을 위해 바디를 드레인한다.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
	}()

	observeRateLimit(spec.kind, spec.token, resp)

	switch resp.StatusCode {
	case http.StatusOK:
		return limitedToPublic(resp.Header), nil

	case http.StatusUnauthorized:
		return false, denied(http.StatusUnauthorized, "401 unauthorized: invalid token or scope")

	case http.StatusForbidden, http.StatusTooManyRequests:
		peek, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))

		if rle, limited := rateLimitErrorFrom(spec.kind, resp, peek, a.now()); limited {

			return false, rle
		}

		return false, denied(http.StatusForbidden, "403 forbidden: token lacks access to the resource")

	case http.StatusNotFound:
		return false, denied(http.StatusNotFound, "404 not found: no access to the %s %q or it does not exist", spec.subject, spec.owner)

	case http.StatusRequestTimeout:
		return false, &TransientAccessError{Subject: spec.subject, Owner: spec.owner, Cause: statusCause(resp.StatusCode)}
	}

	// 5xx 는 GitHub 쪽 장애다. 그 밖의 코드(400, 410, 422, 451, 따라가지 않은 3xx 등)는 같은 요청을 다시
	// 보내도 결과가 같으므로 확정적 거절로 보고 negative TTL 동안 캐시한다.
	if resp.StatusCode >= http.StatusInternalServerError {

		return false, &TransientAccessError{Subject: spec.subject, Owner: spec.owner, Cause: statusCause(resp.StatusCode)}
	}

	return false, denied(resp.StatusCode, "%d unexpected: GitHub rejected the %s %q probe", resp.StatusCode, spec.subject, spec.owner)
}

// limitedToPublic 클래식 PAT/OAuth 토큰은 X-OAuth-Scopes 로 스코프를 알려준다.
// 스코프 목록이 있는데 "repo" 가 없으면 private 저장소를 읽을 수 없다.
//
// 헤더가 없거나 비어 있으면 판단하지 않는다. fine-grained PAT 와 GitHub App 토큰은 스코프 대신
// 저장소별 권한을 쓰므로 이 헤더가 의미가 없고, 빈 값으로 오는지 아예 빠지는지가 문서로 보장되지
// 않는다. 그 토큰들을 잘못 경고하느니, 스코프가 하나도 없는 클래식 PAT 를 놓치는 쪽을 택한다.
func limitedToPublic(h http.Header) bool {

	scopes := strings.TrimSpace(h.Get("X-OAuth-Scopes"))
	if scopes == "" {

		return false
	}

	for _, scope := range strings.Split(scopes, ",") {
		if strings.TrimSpace(scope) == "repo" {

			return false
		}
	}

	return true
}
