package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/lru"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ttlcache"

	"github.com/octovault/octovault/internal/apierr"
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

	// DefaultAccessCheckFailureTTL GitHub 의 판정을 받지 못해 검증하지 못한 결과(AccessCheckError)를 캐시하는 기간.
	// 일시적 실패(네트워크 오류, 타임아웃, 408, 5xx)와 설정 문제(인증서 검증 실패, 없는 호스트) 모두 이 기간이다.
	//
	// 같은 조직과 토큰을 쓰는 OctoRepository 들이 이 기간 동안 프로브 결과 하나를 공유한다. 캐시하지 않으면
	// GitHub 장애 중에 OctoRepository 수에 비례해 프로브가 늘어난다. 장애가 끝나거나 설정을 고친 뒤 회복을
	// 확인하기까지의 지연이 이 값이므로 negative TTL 보다 짧게 잡는다.
	DefaultAccessCheckFailureTTL = time.Minute

	// probeTimeout 프로브 요청 하나에 허용하는 시간. 같은 토큰의 앞 요청을 기다린 시간은 세지 않는다(apiClient.do).
	probeTimeout = 10 * time.Second
)

type AccessOptions struct {
	BaseURL         *url.URL     // nil 이면 DefaultBaseURL. host 가 있는 절대 URL(GIT_API_URL 은 config.Load 가 검사한다)
	HTTPClient      *http.Client // nil 이면 http.Client{}. 어느 쪽이든 요청마다 probeTimeout 이 걸린다
	UserAgent       string       // 비우면 DefaultUserAgent
	TTL             time.Duration
	NegativeTTL     time.Duration
	CheckFailureTTL time.Duration
	CacheEntries    int

	// TokenGate 토큰별 rate limit 기억. Fetcher 와 같은 값을 넘기면 한쪽이 받은 제한을 함께 지킨다.
	// nil 이면 실제 시계를 쓰는 이 검증기 전용 게이트를 만든다.
	//
	// 검증기의 시계(캐시 TTL)도 이 게이트의 시계다. 시계를 따로 받으면 캐시 만료와 rate limit 해제가
	// 서로 다른 시계로 계산된다. 테스트는 NewTokenGate(가짜 시계)를 넘긴다.
	TokenGate *TokenGate
}

// AccessChecker 조직/사용자 접근 권한 검증기.
//
// 검증 결과를 TTL 동안 캐시하므로, reconcile 이 몇 번 돌든 TTL 안에서는
// GitHub 요청이 발생하지 않는다. OctoRepository 가 watch/fan-out 으로
// 자주 깨어나도 rate limit 을 소모하지 않게 하는 것이 목적이다. 캐시가 빈 키를 여러 reconcile 이
// 동시에 검증하면 프로브는 한 번만 나가고 결과를 공유한다.
type AccessChecker struct {
	baseURL         string
	api             apiClient
	ttl             time.Duration
	negativeTTL     time.Duration
	checkFailureTTL time.Duration
	cache           *ttlcache.Cache[accessResult]
	now             func() time.Time

	// userOwners owner 가 조직이 아니라 개인 계정으로 확인됐는지(키는 캐시와 같다). 검증 결과보다 오래 기억한다.
	// 결과가 만료되거나 캐시하지 않는 결과(rate limit)로 바뀌어도, 다음 검증에서 조직 프로브를 건너뛰어 요청 1개를 아낀다.
	userOwners *lru.Cache[bool]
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
// 같은 토큰으로 바로 다시 물어도 결과가 같으므로 negative TTL 동안 캐시한다. GitHub 의 판정을 받지 못한 실패
// (네트워크 오류, 타임아웃, 408, 5xx, 인증서 검증 실패)는 이 타입이 아니라 AccessCheckError 다. 그런 실패를 접근
// 거부로 보고하면 GitHub 가 잠깐 흔들린 것만으로 negative TTL 내내 Failed/AccessDenied 로 남는다.
type AccessDeniedError struct {
	// StatusCode 거절한 응답의 상태 코드. 조직/사용자 프로브의 거절을 합친 에러면 0 이다.
	StatusCode int
	Message    string
}

func (e *AccessDeniedError) Error() string {

	return e.Message
}

// Is 404 거절은 errNotFound 로도 식별된다. Fetcher 는 이것으로 "파일 없음"을 구분한다.
func (e *AccessDeniedError) Is(target error) bool {

	return target == errNotFound && e.StatusCode == http.StatusNotFound
}

func denied(status int, format string, args ...any) error {

	return &AccessDeniedError{StatusCode: status, Message: fmt.Sprintf(format, args...)}
}

// AccessCheckError 토큰과 무관한 이유로 GitHub 의 판정을 받지 못해 검증하지 못했다. 접근 거부가 아니다.
//
// Temporary 면 같은 요청이 그대로 성공할 수 있는 실패다(네트워크 오류, 타임아웃, 408, 5xx). 아니면 설정을 고쳐야
// 풀리는 실패다(인증서를 검증할 수 없음, 없는 호스트; apierr.Transport). 어느 쪽이든 CheckFailureTTL 동안만 캐시하고,
// 호출자는 RetryAfter 뒤에 다시 검증한다.
type AccessCheckError struct {
	Subject string // "organization" 또는 "user"
	Owner   string

	// Temporary 다시 시도하면 결과가 달라질 수 있다(apierr.Error.Temporary).
	Temporary bool

	// Cause 실패 종류의 짧은 요약("503 Service Unavailable", "timeout", "network error",
	// "TLS certificate verification failed").
	// 접속한 IP 와 포트처럼 시도마다 바뀌는 값을 넣지 않는다. status 메시지가 매번 달라지면
	// 재시도할 때마다 status 를 다시 쓰고 이벤트를 새로 남긴다.
	Cause string

	// Err 원본 에러(apierr.Error). 원본 전송 에러는 apierr.Detail 로 꺼내 로그에 남긴다.
	Err error

	// RetryAfter 다음 검증까지 기다릴 시간. 캐시에서 꺼낼 때 남은 시간으로 다시 계산한다.
	RetryAfter time.Duration
}

// Summary status 메시지용 요약. 같은 종류의 실패면 항상 같은 문자열이다.
func (e *AccessCheckError) Summary() string {

	return fmt.Sprintf("cannot verify %s %q: %s", e.Subject, e.Owner, e.Cause)
}

// Error 요약과 같다. 원본 에러는 Unwrap 과 apierr.Detail 로 꺼낸다.
func (e *AccessCheckError) Error() string {

	return e.Summary()
}

func (e *AccessCheckError) Unwrap() error {

	return e.Err
}

// checkFailure GitHub 의 판정을 받지 못한 실패(apierr.Error: 응답이 없었거나 일시적인 상태 코드)를 이 owner 의 검증
// 실패로 감싼다. 일시적인지는 apierr 의 분류를 그대로 따른다. 그 밖의 에러(거절, rate limit)는 그대로 돌려준다.
func checkFailure(spec probeSpec, err error) error {
	if ae, ok := errors.AsType[*apierr.Error](err); ok {

		return &AccessCheckError{Subject: spec.subject, Owner: spec.owner, Temporary: ae.Temporary, Cause: ae.Msg,
			Err: err}
	}

	return err
}

// accessResult 캐시하는 검증 결과와, 그 결과를 낸 토큰의 지문(revalidate 가 TokenGate 에 물어볼 때 쓴다).
type accessResult struct {
	result AccessResult
	fp     tokenFingerprint
}

func NewAccessChecker(opts AccessOptions) *AccessChecker {

	base, api := apiClientOptions{
		BaseURL: opts.BaseURL, HTTPClient: opts.HTTPClient, UserAgent: opts.UserAgent,
		TokenGate: opts.TokenGate, Timeout: probeTimeout,
	}.build()

	ttl := opts.TTL
	if ttl <= 0 {

		ttl = DefaultAccessTTL
	}

	negTTL := opts.NegativeTTL
	if negTTL <= 0 {

		negTTL = DefaultAccessNegativeTTL
	}

	checkFailureTTL := opts.CheckFailureTTL
	if checkFailureTTL <= 0 {

		checkFailureTTL = DefaultAccessCheckFailureTTL
	}

	a := &AccessChecker{
		baseURL:         base,
		api:             api,
		ttl:             ttl,
		negativeTTL:     negTTL,
		checkFailureTTL: checkFailureTTL,
		now:             api.gate.now,
		userOwners:      lru.New[bool](opts.CacheEntries),
	}
	// 결과마다 캐시할 기간은 load 가 cacheTTLFor 로 정한다. 여기 주는 TTL 은 쓰지 않는다.
	a.cache = ttlcache.New(ttl,
		ttlcache.WithMaxEntries[accessResult](opts.CacheEntries),
		ttlcache.WithClock[accessResult](api.gate.now),
		ttlcache.WithRevalidate(a.revalidate),
		ttlcache.WithLookupHook[accessResult](countLookup))

	return a
}

// Start ctx 가 끝날 때까지 검증 결과 캐시에서 만료된 항목을 지운다(manager.Runnable, ttlcache.Cache.Start).
func (a *AccessChecker) Start(ctx context.Context) error {
	return a.cache.Start(ctx)
}

// countLookup 검증 캐시의 hit/miss 를 센다. 진행 중인 검증에 합류한 호출자는 miss 다.
func countLookup(hit bool) {
	if hit {

		ovmetrics.CredentialCheckCacheTotal.WithLabelValues("hit").Inc()
		return
	}

	ovmetrics.CredentialCheckCacheTotal.WithLabelValues("miss").Inc()
}

// CheckAccess controller.OrgAccessChecker 를 만족한다.
//
// 캐시가 빈 키를 여러 호출자가 동시에 검증하면 프로브는 한 번만 나간다. 프로브는 어느 한 호출자의
// ctx 에 묶이지 않는다. 처음 요청한 reconcile 이 취소돼도 기다리던 다른 호출자까지 실패하지 않도록
// 취소를 끊은 ctx 로 보내고(요청마다 probeTimeout 이 걸린다), 각 호출자는 자기 ctx 가 끝나면
// 결과를 기다리지 않고 돌아간다.
func (a *AccessChecker) CheckAccess(ctx context.Context, org, token string) (AccessResult, error) {

	// owner 는 /orgs/<owner> 같은 경로 세그먼트가 된다. "." 와 ".." 는 이스케이프해도 다른 엔드포인트를
	// 가리키므로 ParseOwner 가 거부한다.
	owner, err := ParseOwner(org)
	if err != nil {

		return AccessResult{}, err
	}

	fp := fingerprintOf(token)
	key := fp.scopedKey(owner)

	v, exp, err := a.cache.Fetch(ctx, key, func(ctx context.Context) (accessResult, time.Duration, error) {
		return a.load(ctx, key, owner, token, fp)
	})

	return v.result, cachedError(err, exp, a.now())
}

// revalidate 캐시한 결과를 쓰지 않고 다시 검증할지.
//
// 성공 결과는 TokenGate 가 이 토큰을 막고 있으면(401 로 거절했거나 rate limit 대기 중) 쓰지 않는다. 토큰이 유효한지는
// 게이트 한 곳이 정한다. 다른 클라이언트(Fetcher)가 받은 401 을 모른 채 캐시된 성공을 돌려주면, 그 토큰을 쓰는
// OctoVault 가 모두 실패하는 동안 OctoRepository 는 TTL 내내 접근 가능하다고 보고한다. 쓰지 않은 결과는 캐시에서
// 놓친 것처럼 다시 검증하고, 게이트가 보내지 않고 거절한 결과가 그 자리를 대신한다(캐시하지 않는 rate limit 이면
// 그 자리를 비운다).
func (a *AccessChecker) revalidate(v accessResult, err error) bool {

	return err == nil && a.api.gate.blocks(v.fp)
}

// load 프로브하고 결과를 캐시할 기간(cacheTTLFor)과 함께 돌려준다. 결과와 별도로 owner 가 개인 계정인지 기억한다.
func (a *AccessChecker) load(ctx context.Context, key, owner, token string,
	fp tokenFingerprint) (accessResult, time.Duration, error) {

	preferUser, _ := a.userOwners.Get(key)

	outcome, err := a.probe(ctx, probeTarget{
		owner:      owner,
		token:      token,
		preferUser: preferUser,
	})
	a.userOwners.Put(key, outcome.preferUser)

	return accessResult{result: AccessResult{LimitedToPublic: outcome.limitedToPublic}, fp: fp}, a.cacheTTLFor(err), err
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

// cachedError 검증 실패를 돌려준다. 캐시한 검증 실패(AccessCheckError)는 RetryAfter 를 그 결과가 만료되는 시각(exp)까지 남은
// 시간으로 다시 계산한다. 처음 계산한 값을 그대로 돌려주면 캐시에 오래 머물수록 호출자가 만료 시각을 넘겨서까지
// 기다린다. rate limit 은 캐시하지 않는다(TokenGate 가 남은 시간으로 다시 계산해 준다).
func cachedError(err error, exp, now time.Time) error {
	if te, ok := errors.AsType[*AccessCheckError](err); ok && !exp.IsZero() {

		fresh := *te
		fresh.RetryAfter = max(exp.Sub(now), time.Second)

		return &fresh
	}

	return err
}

// probe 접근 가능 여부를 실제로 확인한다.
//
// 다음 프로브로 넘어가는 것은 앞 프로브가 404 일 때뿐이다(ownerKindUnknown). owner 가 조직이 아니라 개인 계정이거나
// 그 반대일 수 있어서다. 그 밖의 실패에서 넘어가면 원래의 실패를 가린다.
//   - 401, 403 은 owner 의 종류와 무관한 거절이다(무효한 토큰, SAML SSO 를 승인하지 않은 토큰, IP allow list,
//     승인되지 않은 fine-grained PAT). /users/{owner}/repos 는 조직 이름에도 공개 저장소 목록을 200 으로 돌려주므로,
//     넘어가면 거절된 조직이 접근 가능으로 보이고 owner 를 개인 계정으로 잘못 기억해 다음부터 조직 프로브를 하지
//     않는다.
//   - rate limit 이나 일시적 오류면 다음 프로브도 같은 이유로 실패하고 한도만 더 쓴다. 그 프로브가 성공하면 역시
//     owner 의 종류를 잘못 기억한다.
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

		if !ownerKindUnknown(err) {

			return probeOutcome{preferUser: true}, err
		}

		userErr = err
	}

	limited, orgErr := a.probeList(ctx, orgProbe)
	if orgErr == nil {

		return probeOutcome{limitedToPublic: limited}, nil
	}

	if !ownerKindUnknown(orgErr) {

		return probeOutcome{preferUser: target.preferUser}, orgErr
	}

	if userErr == nil {

		limited, userErr = a.probeList(ctx, userProbe)
		if userErr == nil {

			return probeOutcome{preferUser: true, limitedToPublic: limited}, nil
		}
	}

	if !ownerKindUnknown(userErr) {

		return probeOutcome{preferUser: target.preferUser}, userErr
	}

	// 두 프로브가 모두 404 일 때만 owner 가 보이지 않는다는 접근 거부다.
	return probeOutcome{preferUser: target.preferUser}, denied(0, "org probe failed: %v; user probe failed: %v", orgErr,
		userErr)
}

// ownerKindUnknown 다른 종류의 owner 프로브로 다시 물어볼 실패인지. 404 만 "이 종류의 owner 로는 보이지 않는다"는
// 뜻이다. 그 밖의 실패는 다른 엔드포인트에 물어도 같거나, 원래의 실패를 가린다(probe).
func ownerKindUnknown(err error) bool {

	return errors.Is(err, errNotFound)
}

// cacheTTLFor 성공은 TTL, 확정적인 거절은 negative TTL, 판정을 받지 못한 검증 실패는 CheckFailureTTL 동안 캐시한다. rate limit 은
// 캐시하지 않는다. 리셋 시각은 TokenGate 가 토큰 단위로 한 곳에서 기억하고, 남은 시간으로 RetryAfter 를
// 다시 계산해 준다. 같은 토큰의 차례를 기다리다 보내지 않은 검증(ErrTokenBusy)도 캐시하지 않는다. GitHub 에 대해
// 알게 된 것이 없고, 캐시하면 같은 조직과 토큰을 쓰는 OctoRepository 모두가 줄이 길었다는 이유만으로 같은 실패를
// 읽는다. 그 밖의 실패(요청을 만들지 못함)도 캐시하지 않는다.
func (a *AccessChecker) cacheTTLFor(err error) time.Duration {
	if err == nil {

		return a.ttl
	}

	if _, ok := errors.AsType[*AccessDeniedError](err); ok {

		return a.negativeTTL
	}

	if _, ok := errors.AsType[*AccessCheckError](err); ok {

		return a.checkFailureTTL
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

	req, err := newRequest(ctx, spec.url, spec.kind, spec.token)
	if err != nil {

		return false, err
	}

	resp, err := a.api.do(req)
	if err != nil {

		return false, checkFailure(spec, err)
	}
	defer drainAndClose(resp)

	if resp.StatusCode == http.StatusOK {

		return limitedToPublic(resp.Header), nil
	}

	err = responseError(resp)
	if errors.Is(err, errNotFound) {

		return false, fmt.Errorf("%w: no access to the %s %q or it does not exist", err, spec.subject, spec.owner)
	}

	return false, checkFailure(spec, err)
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
