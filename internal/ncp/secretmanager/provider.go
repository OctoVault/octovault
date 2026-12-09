// Package ncpsm NCP Secret Manager 에서 시크릿 값을 읽는다.
//
// 값은 GET /api/v1/secrets/{secretId}/values 로 읽고, 응답의 data.decryptedSecretChain 에서 스테이지
// (active/previous/pending)를 고른다. 문서에 있는 스테이지별 조회 API(/{secretId}/active)는
// ocapi-kr 엔드포인트에서 404 (API Gateway errorCode 300) 가 나서 쓰지 않는다(2026-12-07 실측).
// 체인 전체를 한 번에 받으므로 캐시 키는 secretId 하나다. 스테이지만 다른 참조가 있어도 조회는 한 번이다.
//
// NCP 는 값마다 버전 ID 를 주지 않는다. 그래서 값보다 먼저 시크릿 상세(GET /api/v1/secrets/{secretId})를
// 읽어 updateDate 를 버전으로 쓴다(extsrc.Value.VersionID). 교체(자동/수동)와 값 변경 때 바뀌므로, 같은 값으로
// 교체돼도 status.externalRefs 에 드러난다.
package ncpsm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/httpbody"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ncp/signer"
	"github.com/octovault/octovault/internal/redirect"
	"github.com/octovault/octovault/internal/ttlcache"

	"github.com/octovault/octovault/internal/apierr"
)

const (
	// Endpoint 지원하는 유일한 엔드포인트: 한국 리전, KMS 리전 격리 키(새 시크릿은 격리 키로만 만들어진다).
	// 글로벌 키로 만든 예전 시크릿(secretmanager.apigw.ntruss.com)과 다른 리전은 지원하지 않는다.
	// values.yaml 에서 엔드포인트를 고르게 하지 않는다. 서명에 호스트가 들어가지 않아서, 다른 호스트로 보낸
	// 서명 요청을 5분 안에 NCP 로 재전송하면 시크릿을 꺼낼 수 있기 때문이다.
	Endpoint = "https://ocapi-kr.ncloud.com/secretmanager"

	// StageActive, StagePrevious, StagePending 시크릿 체인의 스테이지.
	StageActive   = "active"
	StagePrevious = "previous"
	StagePending  = "pending"

	// MaxResponseBytes 응답 본문 상한. 시크릿 값 상한은 10,000 Bytes 다.
	MaxResponseBytes = 64 << 10

	// DefaultTimeout HTTP 요청 하나에 허용하는 시간.
	DefaultTimeout = 10 * time.Second
)

// 시크릿은 이름이나 ID 로 가리킨다. 이름은 3~15자라서 길이로 구분한다(maxNameLen 이하면 이름).
var (
	// secretIDPattern 경로에 그대로 넣으므로 영문자와 숫자만 받는다. 실제 ID 는 64자 hex 다.
	secretIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)

	// secretNamePattern NCP 의 이름 규칙: 영문으로 시작, 영문·숫자·-·_, 3~15자.
	secretNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{2,14}$`)
)

const (
	maxNameLen = 15

	// MaxListPages 이름을 찾을 때 읽는 목록의 최대 페이지 수(한 페이지 20개). 이보다 많으면 ID 를 쓴다.
	MaxListPages = 50

	// listAttempts 읽는 사이 목록이 바뀌었을 때 처음부터 다시 읽는 최대 횟수(첫 시도 포함).
	listAttempts = 3

	// namesLoadTimeout 이름 맵을 만드는 데 허용하는 시간. 목록은 페이지마다 한 번씩 순서대로 요청하므로
	// 값 하나를 읽는 시간(ttlcache.DefaultLoadTimeout)보다 길게 준다.
	namesLoadTimeout = 3 * time.Minute

	// listRetryAfter 목록 조회가 실패하면 그 에러를 이 시간(과 TTL 중 짧은 쪽) 동안 이름 맵 자리에 캐시해, 그동안은
	// 다시 요청하지 않고 같은 에러를 돌려준다. 캐시하지 않으면 이름을 쓰는 OctoVault 마다 reconcile 할 때마다
	// 목록 전체를 다시 읽는다(권한이 없을 때도 마찬가지다).
	listRetryAfter = 30 * time.Second

	// relistInterval 낡은 이름 맵을 버리고 목록을 다시 읽는 최소 간격(과 TTL 중 짧은 쪽). 목록은 최대
	// MaxListPages 번의 요청이다.
	relistInterval = time.Minute
)

// versionLayout Fetch 가 돌려주는 VersionID 의 형식.
const versionLayout = "2006-01-02T15:04:05.000Z07:00"

// KeySource 요청마다 쓸 인증 키. credentials.Credentials 가 구현한다.
type KeySource interface {
	// Key 지금 쓸 키. 키를 새로 받아야 하면 ctx 가 끝날 때까지 기다린다.
	Key(ctx context.Context) (signer.Key, error)

	// Invalidate NCP 가 key 로 서명한 요청을 인증 실패로 거절했다. 다음 Key 에서 새로 받게 하고, 다음 Key 가
	// key 와 다른 키일지 알린다(교체된 임시 키, 바뀐 키 파일). 그 키 대신 받은 키가 한 번도 받아들여지지 않고
	// 거절됐으면 false 다.
	Invalidate(key signer.Key) bool

	// Accepted NCP 가 key 로 서명한 요청을 받아들였다(200). 거절된 키 대신 받은 키가 맞는 키로 확인돼, 그 뒤의
	// 거절은 다시 키를 바꿔 볼 만한 실패가 된다.
	Accepted(key signer.Key)
}

type Option func(*Provider)

// WithCache 캐시 설정. 값 캐시와 이름 맵이 같은 TTL 과 시계를 쓴다. Now 가 없으면 WithClock 의 시계를 쓴다.
func WithCache(o ttlcache.Config) Option {
	return func(p *Provider) {
		p.cacheOpts = o
	}
}

// WithHTTPClient HTTP 클라이언트. 기본은 DefaultTimeout 을 건 클라이언트.
// 어떤 클라이언트를 줘도 리다이렉트는 따라가지 않는다(New 참고).
func WithHTTPClient(c *http.Client) Option {
	return func(p *Provider) {
		p.http = c
	}
}

// WithClock 시계(테스트용). 서명 timestamp, 다시 읽기 간격, 목록 실패를 두는 시간과 두 캐시의 만료에 모두 쓴다.
// WithCache 의 Config.Now 보다 우선한다.
func WithClock(now func() time.Time) Option {
	return func(p *Provider) {
		p.now = now
		p.clockSet = true
	}
}

type Provider struct {
	endpoint  *url.URL
	keys      KeySource
	http      *http.Client
	now       func() time.Time
	clockSet  bool
	cacheOpts ttlcache.Config
	cache     *ttlcache.Cache[secretEntry]

	// names 이름 -> 목록 항목. 키는 하나(namesKey)다. 같은 이름이 여럿이면 ID 를 비워 둔다. 목록 조회의 실패도
	// listRetry 동안 이 자리에 캐시한다(loadNames).
	names     *ttlcache.Cache[map[string]listedSecret]
	namesTTL  time.Duration
	listRetry time.Duration

	// relist 이름 맵을 버리고 다시 읽을 수 있는 가장 이른 시각(relistAllowed).
	relistMu    sync.Mutex
	relistAfter time.Time
	relistEvery time.Duration
}

const namesKey = "names"

// listedSecret 목록에서 본 시크릿.
type listedSecret struct {
	id     string
	status string
}

// statusRevoked 삭제를 예약한 시크릿의 secretStatus. 실제로 지워질 때까지 목록에 남고, 값을 읽으면
// HTTP 400 501007 이 온다(2026-12-07 실측). 이름 맵에는 넣지 않는다. 넣으면 같은 이름으로 다시 만든
// 시크릿과 겹쳐 삭제 대기 기간 내내 "이름 중복"이 된다.
const statusRevoked = "REVOKE"

// statusEnabled 값을 읽을 수 있는 상태.
const statusEnabled = "ENABLE"

// secretEntry 캐시 항목. 스테이지 이름(소문자) -> 값, 그리고 그 체인을 읽을 때의 버전.
type secretEntry struct {
	chain   map[string]string
	version string
}

// clone 캐시 밖으로 나가는 사본. chain 은 맵이라 그대로 넘기면 호출자가 고친 내용이 캐시와 다른 호출자에게 보인다.
func (e secretEntry) clone() secretEntry {

	e.chain = maps.Clone(e.chain)

	return e
}

// New endpoint 는 https URL 이어야 한다(운영에서는 Endpoint, 테스트에서는 가짜 서버). 경로 접두사(/secretmanager)도 서명에 들어간다.
func New(endpoint string, keys KeySource, opts ...Option) (*Provider, error) {

	u, err := parseEndpoint(endpoint)
	if err != nil {

		return nil, err
	}
	if keys == nil {

		return nil, errors.New("ncp sm: key source required")
	}

	p := &Provider{
		endpoint: u,
		keys:     keys,
		http:     &http.Client{Timeout: DefaultTimeout},
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(p)
	}
	// 리다이렉트는 따라가지 않는다. Go 의 http.Client 는 리다이렉트할 때 Authorization 과 Cookie 외의 헤더는
	// 그대로 다시 보낸다. 따라가면 서명 헤더가 다른 호스트나 http 로 나가고, 서명에는 호스트가 들어가지 않으므로
	// 5분 안에 같은 경로로 재전송해 시크릿을 꺼낼 수 있다. 3xx 응답은 그대로 받아 오류로 처리한다.
	p.http = redirect.Never(p.http)

	// 시계는 하나다. 서명, 다시 읽기 간격(relistAfter), 목록 실패를 캐시해 두는 시간과 두 캐시의 만료가 모두 p.now 를
	// 쓴다. 시계가 갈라지면 테스트가 캐시 만료와 backoff 를 함께 옮길 수 없다. WithClock 이 없으면 WithCache 의
	// Config.Now 를 이 시계로 쓴다(AWS provider 처럼 Config.Now 만 줘도 된다).
	if p.cacheOpts.Now != nil && !p.clockSet {

		p.now = p.cacheOpts.Now
	}
	cacheCfg := ttlcache.Config{TTL: p.cacheOpts.EffectiveTTL(), MaxEntries: p.cacheOpts.MaxEntries, Now: p.now}
	ttl := cacheCfg.TTL
	// 요청 지표(ExternalLoadHook)는 두 캐시 모두에 건다. 이름 맵을 읽는 것도 NCP 로 가는 요청이고, 이름 조회가
	// 느리거나 실패하는 원인은 대개 그쪽이다. 값 읽기(get)와 목록 읽기(list)는 operation 으로 나눈다. 한 시리즈에
	// 섞으면 여러 페이지를 읽는 목록과 값 읽기 가운데 어느 쪽이 느리거나 실패하는지 알 수 없다.
	p.cache = ttlcache.NewFromConfig(cacheCfg,
		ovmetrics.SourceCacheOptions(extsrc.ProviderNcpSecretManager, secretEntry.clone)...)
	// 이름 맵은 TTL 의 절반이 지나면 쓰는 동안 뒤에서 다시 읽는다. 만료될 때마다 목록 전체(최대 MaxListPages 번의
	// 요청)를 읽는 동안 이름 조회가 모두 기다리지 않게 하고, 다시 읽기가 한 번 실패해도 아직 맞는 맵을 TTL 까지 쓴다.
	// 만료는 그대로 TTL 이라 새로 만든 시크릿은 여전히 TTL 안에 보인다. 이름과 ID 뿐이라 낡은 맵을 잠시 더 써도 된다.
	// 값 캐시에는 쓰지 않는다(만료된 값은 바로 지운다).
	//
	// 이름 맵에는 WithClone 을 주지 않는다. 패키지 밖으로 나가지 않고 secretID 가 읽기만 한다. 복사하면 이름 조회마다
	// 최대 MaxListPages 페이지 분량의 맵을 새로 만든다.
	p.names = ttlcache.New(ttl,
		ttlcache.WithLoadTimeout[map[string]listedSecret](namesLoadTimeout),
		ttlcache.WithClock[map[string]listedSecret](cacheCfg.Now),
		ttlcache.WithLoadHook[map[string]listedSecret](ovmetrics.ExternalLoadHook(extsrc.ProviderNcpSecretManager,
			ovmetrics.OperationList)),
		ttlcache.WithRefreshAhead[map[string]listedSecret](ttl/2))
	p.namesTTL = ttl
	p.listRetry = min(listRetryAfter, ttl)
	p.relistEvery = min(relistInterval, ttl)

	return p, nil
}

// Start ctx 가 끝날 때까지 값 캐시와 이름 맵에서 만료된 항목을 지운다(manager.Runnable, ttlcache.Cache.Start).
func (p *Provider) Start(ctx context.Context) error {
	return ttlcache.StartAll(ctx, p.cache, p.names)
}

func parseEndpoint(endpoint string) (*url.URL, error) {

	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil {

		return nil, fmt.Errorf("ncp sm: invalid endpoint %q: %w", endpoint, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {

		return nil, fmt.Errorf("ncp sm: endpoint must be an https URL without query, fragment or credentials: %q", endpoint)
	}

	return u, nil
}

// NormalizeStage 빈 값은 active. 대소문자는 가리지 않는다.
func NormalizeStage(stage string) (string, error) {

	s := strings.ToLower(strings.TrimSpace(stage))
	switch s {
	case "":
		return StageActive, nil
	case StageActive, StagePrevious, StagePending:
		return s, nil
	}

	return "", fmt.Errorf("unsupported stage %q (want active, previous or pending)", stage)
}

// Fetch ref.Name(시크릿 이름 또는 ID)의 ref.Stage 값. stage 가 비면 active 다(NormalizeStage).
//
// VersionID 는 시크릿이 마지막으로 바뀐 시각(상세의 updateDate, 한 번도 바뀌지 않았으면 registerDate)을
// RFC 3339(밀리초, UTC)로 쓴 것이다. NCP 에는 값 버전 ID 가 없어서 바뀌면 달라지는 이 값을 대신 쓴다. 메모처럼 값이
// 아닌 속성을 고쳐도 바뀐다. 실제로 바뀐 것보다 덜 알리는 것보다는 낫다. VersionStages 는 응답에 쓰인 스테이지
// 이름 하나다(ACTIVE, PREVIOUS, PENDING).
func (p *Provider) Fetch(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

	st, err := NormalizeStage(ref.Stage)
	if err != nil {

		return extsrc.Value{}, fmt.Errorf("ncp sm: %w", err)
	}

	secret := strings.TrimSpace(ref.Name)
	entry, listed, err := p.load(ctx, secret)
	// 이름 맵은 읽을 수 있다(ENABLE)고 했는데 NCP 가 없다(501001)거나 지금 상태로는 못 읽는다(501007)고
	// 하면 맵이 낡은 것이다. 같은 이름으로 지우고 다시 만들어 ID 가 바뀌었을 수 있다. 맵을 한 번만 다시 읽고
	// 다시 찾는다. 새 맵이 그 상태를 반영하면(없음, DISABLE 등) 다음 조회부터는 다시 읽지 않는다.
	//
	// 맵을 지우고 다시 읽지 않고 바꿔 넣는다(Reload). 낡은 것은 이 이름 하나일 뿐 나머지 항목은 대개 맞다. 지우면
	// 다시 읽는 동안 다른 이름의 조회까지 목록 조회를 기다리고, 다시 읽기가 실패하면 모든 이름 조회가
	// listRetry 동안 실패한다. 실패하면 이전 맵을 그대로 두고 이 조회의 에러를 돌려준다.
	if isName(secret) && listed.status == statusEnabled && isStaleTarget(err) && p.relistAllowed() {
		if _, rerr := p.names.Reload(ctx, namesKey, p.listNames); rerr == nil {

			entry, _, err = p.load(ctx, secret)
		}
	}
	if err != nil {

		return extsrc.Value{}, err
	}

	// 빈 문자열도 값이 없는 것으로 본다. NCP 시크릿 값은 1~100 쌍의 JSON key-value 라서 빈 문자열은
	// 정상 값일 수 없다. 받아들이면 빈 Secret 을 조용히 만들게 된다.
	v, ok := entry.chain[st]
	if !ok || v == "" {

		return extsrc.Value{}, fmt.Errorf("ncp sm: secret %q has no %s stage value", secret, st)
	}

	return extsrc.Value{Data: []byte(v), VersionID: entry.version, VersionStages: []string{strings.ToUpper(st)}}, nil
}

// relistAllowed 낡은 이름 맵을 버리고 다시 읽어도 되는지. 되면 다음 기회를 relistEvery 뒤로 미룬다.
//
// 목록은 ENABLE 이라는데 값 조회는 계속 501001/501007 인 시크릿(목록 반영 지연, 권한 차이)이 있으면, 막지 않을 때
// 그 이름을 쓰는 항목이 조회할 때마다 목록 전체(최대 MaxListPages 번의 요청)를 다시 읽는다. 다시 읽어도 같은
// 맵이 나오는 동안에는 간격을 두고, 그사이에는 조회 에러를 그대로 돌려준다.
func (p *Provider) relistAllowed() bool {

	p.relistMu.Lock()
	defer p.relistMu.Unlock()

	now := p.now()
	if now.Before(p.relistAfter) {

		return false
	}

	p.relistAfter = now.Add(p.relistEvery)

	return true
}

// load ref(이름 또는 ID)의 체인과 버전. ref 가 이름이면 목록에서 본 항목도 돌려준다.
func (p *Provider) load(ctx context.Context, ref string) (secretEntry, listedSecret, error) {

	listed, err := p.secretID(ctx, ref)
	if err != nil {

		return secretEntry{}, listedSecret{}, err
	}

	entry, err := p.cache.Get(ctx, listed.id, func(ctx context.Context) (secretEntry, error) {
		return p.fetch(ctx, listed.id)
	})

	return entry, listed, err
}

// isName 이름은 3~15자, ID 는 64자라서 길이로 구분한다.
func isName(ref string) bool {
	return len(ref) <= maxNameLen
}

// IsSecretIDRef ref 를 이름이 아니라 시크릿 ID 로 읽는지(이름은 15자 이하). 허용 목록처럼 이 provider 가
// 무엇을 읽을지 미리 판단하는 곳이 같은 기준을 쓰게 한다.
func IsSecretIDRef(ref string) bool {
	return !isName(ref)
}

// isStaleTarget 서비스가 시크릿이 없다(501001)거나 지금 상태로는 읽을 수 없다(501007)고 답했다. 게이트웨이의
// 경로 없음(300)은 엔드포인트 문제라 들지 않는다.
func isStaleTarget(err error) bool {

	apiErr, ok := errors.AsType[*APIError](err)

	return ok && (apiErr.Code == serviceNotFound || apiErr.Code == serviceOperationNotSupported)
}

// secretID s 가 이름이면 목록에서 ID 를 찾고, ID 면 그대로 쓴다(status 는 비어 있다). 둘 다 경로에 넣기 전에
// 문자 집합을 확인한다.
func (p *Provider) secretID(ctx context.Context, s string) (listedSecret, error) {

	const rules = "a name is 3-15 characters (starts with a letter; letters, digits, - and _), an id is 16-128 " +
		"letters and digits"
	if !isName(s) {
		if !secretIDPattern.MatchString(s) {

			return listedSecret{}, fmt.Errorf("ncp sm: %q is neither a secret name nor a secret id (%s)", s, rules)
		}

		return listedSecret{id: s}, nil
	}

	if !secretNamePattern.MatchString(s) {

		return listedSecret{}, fmt.Errorf("ncp sm: %q is neither a secret name nor a secret id (%s)", s, rules)
	}

	names, err := p.lookupNames(ctx)
	if err != nil {

		return listedSecret{}, err
	}

	listed, ok := names[s]
	switch {
	case !ok:
		return listedSecret{}, fmt.Errorf("ncp sm: no secret named %q (names are case-sensitive; secrets encrypted "+
			"with a global KMS key are not supported)", s)
	case listed.id == "":
		return listedSecret{}, fmt.Errorf("ncp sm: more than one secret is named %q; use the secret id", s)
	}

	return listed, nil
}

// lookupNames 이름 맵. 최근에 목록 조회가 실패했으면 다시 요청하지 않고 캐시한 그 에러를 돌려준다.
func (p *Provider) lookupNames(ctx context.Context) (map[string]listedSecret, error) {

	names, _, err := p.names.Fetch(ctx, namesKey, p.loadNames)

	return names, err
}

// loadNames 목록을 읽어 이름 맵을 만들고, 그 결과를 캐시할 기간을 정한다. 성공은 TTL, 실패는 listRetry 동안이다.
//
// 다음 요청이 다른 키를 쓰는 401 은 캐시하지 않는다. 캐시하면 키가 바뀐 뒤에도 listRetry 동안 이름 조회가 모두 같은
// 401 로 실패한다. 호출자의 ctx 가 끝난 것은 목록 조회의 실패가 아니다. 목록은 호출자의 취소와 끊은 ctx 로 읽으므로
// (ttlcache) 그 취소가 여기 에러로 오지 않는다.
func (p *Provider) loadNames(ctx context.Context) (map[string]listedSecret, time.Duration, error) {

	names, err := p.listNames(ctx)
	switch {
	case err == nil:
		return names, p.namesTTL, nil
	case isKeyReplaced(err):
		return nil, 0, err
	}

	// 다시 시도할 시각을 문구에 넣지 않는다. 그 시각은 실패할 때마다 달라져, 같은 실패인데도 status 를 매번 다시 쓴다.
	return nil, p.listRetry, fmt.Errorf("%w (not retried for %s)", err, p.listRetry)
}

// isKeyReplaced NCP 가 키를 거절했고 다음 요청은 다른 키를 쓴다(getJSON 참고).
func isKeyReplaced(err error) bool {

	apiErr, ok := errors.AsType[*APIError](err)

	return ok && apiErr.keyReplaced
}

// codeSuccess 성공 응답(목록, 상세, 값)의 code 값.
const codeSuccess = "SUCCESS"

type listResponse struct {
	Code string `json:"code"`
	Data struct {
		TotalCount  int `json:"totalCount"`
		TotalPageNo int `json:"totalPageNo"`
		SecretList  []struct {
			SecretID     string `json:"secretId"`
			SecretName   string `json:"secretName"`
			SecretStatus string `json:"secretStatus"`
		} `json:"secretList"`
	} `json:"data"`
}

// listNames 목록(GET /api/v1/secrets?pageNo=N)을 끝까지 읽어 이름 -> ID 맵을 만든다. 목록 API 는 이름으로
// 거르는 조건이 없어서 전체를 읽는다. 결과는 TTL 동안 캐시하므로 새로 만든 시크릿은 TTL 뒤에 보인다.
//
// 페이지는 번호(오프셋)로 나뉘므로, 읽는 사이 시크릿이 생기거나 지워지면 항목이 다음/이전 페이지로
// 밀려 같은 시크릿을 두 번 보거나 하나를 건너뛴다. 그런 맵은 TTL 동안 틀린 답(중복, 없음)을 낸다.
// 그래서 한 번 읽은 결과가 일관된지 확인하고, 아니면 처음부터 다시 읽는다(listOnce 참고).
func (p *Provider) listNames(ctx context.Context) (map[string]listedSecret, error) {

	key, err := p.keys.Key(ctx)
	if err != nil {

		return nil, apierr.NotSent(fmt.Errorf("ncp sm: %w", err))
	}

	for range listAttempts {
		names, consistent, err := p.listOnce(ctx, key)
		if err != nil {

			return nil, err
		}
		if consistent {

			return names, nil
		}
	}

	return nil, fmt.Errorf("ncp sm: list secrets: the list kept changing while it was read (%d attempts); refer to "+
		"secrets by id or retry later", listAttempts)
}

// listOnce 목록을 한 번 끝까지 읽는다. 다음 중 하나면 읽는 사이 목록이 바뀐 것으로 보고 consistent=false:
//   - 페이지마다 오는 전체 개수(totalCount)가 첫 페이지와 다르다(생성 또는 삭제).
//   - 끝까지 읽은 서로 다른 시크릿 수가 전체 개수와 다르다(밀려서 건너뜀).
//
// 같은 시크릿(같은 ID)을 두 번 보면 한 번으로 센다. 이름이 같고 ID 가 다를 때만 중복 이름이다. 삭제를
// 예약한 시크릿(REVOKE)은 개수 확인에는 세지만 이름 맵에는 넣지 않는다(statusRevoked 참고).
// 페이지 끝은 totalPageNo 가 있으면 그것으로, 없으면 빈 페이지로 판단한다.
func (p *Provider) listOnce(ctx context.Context, key signer.Key) (map[string]listedSecret, bool, error) {

	names := map[string]listedSecret{}
	seen := map[string]bool{}
	total := -1
	for page := 1; ; page++ {
		if page > MaxListPages {

			return nil, false, fmt.Errorf("ncp sm: more than %d pages of secrets; refer to secrets by id", MaxListPages)
		}

		var out listResponse
		q := url.Values{"pageNo": {strconv.Itoa(page)}}
		if err := p.getJSON(ctx, key, "", secretsPath, q, &out); err != nil {

			return nil, false, err
		}
		if out.Code != codeSuccess {

			return nil, false, fmt.Errorf("ncp sm: list secrets: unexpected response code %q", out.Code)
		}

		if total < 0 {

			total = out.Data.TotalCount
		} else if out.Data.TotalCount != total {

			return nil, false, nil
		}

		for _, s := range out.Data.SecretList {
			// 목록의 ID 도 요청 경로에 들어가므로 직접 받은 ID 와 같은 규칙으로 확인한다. "..", "a/b" 같은
			// 값이 다른 API 경로를 가리키지 않게 한다.
			if !secretIDPattern.MatchString(s.SecretID) {

				return nil, false, fmt.Errorf("ncp sm: list secrets: entry %q has an invalid secret id", s.SecretName)
			}
			// 같은 ID 를 두 번 봐도 seen 과 names 에는 한 번만 들어간다.
			seen[s.SecretID] = true
			if s.SecretStatus == statusRevoked {

				continue
			}

			if prev, dup := names[s.SecretName]; dup && prev.id != s.SecretID {

				names[s.SecretName] = listedSecret{}
			} else if !dup {

				names[s.SecretName] = listedSecret{id: s.SecretID, status: s.SecretStatus}
			}
		}

		if len(out.Data.SecretList) == 0 || (out.Data.TotalPageNo > 0 && page >= out.Data.TotalPageNo) {

			break
		}
	}

	// totalCount 가 없는 응답(0)이면 확인할 기준이 없으므로 읽은 대로 쓴다.
	if total > 0 && len(seen) != total {

		return nil, false, nil
	}

	return names, true, nil
}

type detailResponse struct {
	Code string `json:"code"`
	Data struct {
		UpdateDate   int64 `json:"updateDate"`
		RegisterDate int64 `json:"registerDate"`
	} `json:"data"`
}

type valuesResponse struct {
	Code string `json:"code"`
	Data struct {
		DecryptedSecretChain map[string]*string `json:"decryptedSecretChain"`
	} `json:"data"`
}

// fetch 상세를 먼저 읽고 값을 읽는다. 그 사이에 교체되면 버전은 옛것, 값은 새것이 되고 다음 조회에서
// 버전이 따라온다. 반대 순서면 새 버전에 옛 값이 묶여, 다음 조회에서 값이 바뀌어도 버전이 그대로라
// 교체가 status 에 드러나지 않는다.
func (p *Provider) fetch(ctx context.Context, id string) (secretEntry, error) {

	key, err := p.keys.Key(ctx)
	if err != nil {

		return secretEntry{}, apierr.NotSent(fmt.Errorf("ncp sm: %w", err))
	}

	var detail detailResponse
	if err := p.getJSON(ctx, key, id, secretPath(id), nil, &detail); err != nil {

		return secretEntry{}, err
	}
	if detail.Code != codeSuccess {

		return secretEntry{}, fmt.Errorf("ncp sm: secret %q: unexpected detail response code %q", id, detail.Code)
	}

	changed := detail.Data.UpdateDate
	if changed <= 0 {

		changed = detail.Data.RegisterDate
	}
	if changed <= 0 {

		return secretEntry{}, fmt.Errorf("ncp sm: secret %q: detail response has neither updateDate nor registerDate", id)
	}

	var values valuesResponse
	if err := p.getJSON(ctx, key, id, append(secretPath(id), "values"), nil, &values); err != nil {

		return secretEntry{}, err
	}
	if values.Code != codeSuccess {

		return secretEntry{}, fmt.Errorf("ncp sm: secret %q: unexpected response code %q", id, values.Code)
	}

	chain := make(map[string]string, len(values.Data.DecryptedSecretChain))
	for k, v := range values.Data.DecryptedSecretChain {
		if v != nil {

			chain[strings.ToLower(k)] = *v
		}
	}

	return secretEntry{chain: chain, version: time.UnixMilli(changed).UTC().Format(versionLayout)}, nil
}

// secretsPath 목록 API 의 경로 조각.
var secretsPath = []string{"api", "v1", "secrets"}

// secretPath 시크릿 상세 API 의 경로 조각. 새 슬라이스라 뒤에 붙여도 secretsPath 를 바꾸지 않는다.
func secretPath(id string) []string {
	return append(slices.Clone(secretsPath), id)
}

// getJSON 엔드포인트 경로 뒤에 segments(이스케이프하지 않은 경로 조각)와 query 를 붙여 서명해 GET 하고 200
// 응답을 out 에 푼다. id 는 에러에 쓸 시크릿 ID 다(목록 조회면 빈 값). 값 응답 본문에는 평문 시크릿이 들어
// 있으므로, 어떤 에러 메시지에도 본문을 넣지 않는다.
//
// 조각은 하나씩 한 번만 이스케이프해 RawPath(보낼 형태)로 두고, Path 에는 풀린 형태를 둔다. 이스케이프한 값을
// Path 에 넣으면 URL 이 보낼 때 다시 이스케이프해(% 가 %25 가 된다) 다른 경로로 나간다. 서명도 보낸 그대로의
// RequestURI 로 한다.
func (p *Provider) getJSON(ctx context.Context, key signer.Key, id string, segments []string, query url.Values,
	out any) error {

	u := *p.endpoint
	var escaped strings.Builder
	for _, s := range segments {
		u.Path += "/" + s
		escaped.WriteString("/" + url.PathEscape(s))
	}
	path := escaped.String()
	u.RawPath = p.endpoint.EscapedPath() + path
	u.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {

		return fmt.Errorf("ncp sm: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	signer.Sign(req, key, p.now())

	resp, err := p.http.Do(req)
	if err != nil {

		// *url.Error 는 URL 과 접속한 주소를 담아 시도마다 문구가 다르다. 요약만 status 로 가게 한다.
		return fmt.Errorf("ncp sm: GET %s: %w", path, apierr.Transport(err))
	}
	defer httpbody.DrainAndClose(resp.Body)

	// 오류 응답은 크기와 관계없이 APIError 로 분류한다. 분류에 필요한 error 필드만 보면 되므로 앞부분만 읽는다.
	if resp.StatusCode != http.StatusOK {

		body, _ := io.ReadAll(io.LimitReader(resp.Body, httpbody.MaxErrorBytes))
		apiErr := newAPIError(id, resp.StatusCode, body)
		// 키를 버려서 다음 요청이 다른 키를 쓰면(교체된 임시 키, 바뀐 키 파일) 키가 바뀌는 사이의 401 이라 일시적이다.
		// 여기서 다시 요청하지 않는다. 컨트롤러가 일시적 실패의 backoff 로 곧 다시 부른다. 그 키도 한 번도
		// 받아들여지지 않고 거절되면 Invalidate 가 false 라 영구 실패다(잘못된 키, 어긋난 시계).
		if apiErr.AuthenticationFailed() {

			apiErr.keyReplaced = p.keys.Invalidate(key)
		}

		// 일시적인지는 apierr 의 규칙 하나로 정한다(408, 429, 5xx). errors.As 로 APIError 를 꺼낼 수 있다.
		temporary := apierr.TemporaryStatus(resp.StatusCode) || apiErr.keyReplaced

		return &apierr.Error{Msg: apiErr.Summary(), Temporary: temporary, Err: apiErr}
	}

	// 200 은 게이트웨이가 서명을 확인했다는 확실한 증거다. 다른 상태 코드는 인증 전에 게이트웨이가 줄 수도 있어
	// (예: 300 없는 API) 증거로 쓰지 않는다. 본문을 읽지 못해도 인증은 이미 통과했다.
	p.keys.Accepted(key)

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {

		return fmt.Errorf("ncp sm: read response for GET %s: %w", path, apierr.Transport(err))
	}
	if len(body) > MaxResponseBytes {

		return fmt.Errorf("ncp sm: response for GET %s exceeds %d bytes", path, MaxResponseBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {

		return fmt.Errorf("ncp sm: GET %s: response is not the expected JSON", path)
	}

	return nil
}
