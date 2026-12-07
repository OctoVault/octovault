// Package ncpsm NCP Secret Manager 에서 시크릿 값을 읽는다.
//
// 값은 GET /api/v1/secrets/{secretId}/values 로 읽고, 응답의 data.decryptedSecretChain 에서 스테이지
// (active/previous/pending)를 고른다. 문서에 있는 스테이지별 조회 API(/{secretId}/active)는
// ocapi-kr 엔드포인트에서 404 (API Gateway errorCode 300) 가 나서 쓰지 않는다(2026-12-07 실측).
// 체인 전체를 한 번에 받으므로 캐시 키는 secretId 하나다. 스테이지만 다른 참조가 있어도 조회는 한 번이다.
//
// NCP 는 값마다 버전 ID 를 주지 않는다. 그래서 값보다 먼저 시크릿 상세(GET /api/v1/secrets/{secretId})를
// 읽어 updateDate 를 버전으로 쓴다(Meta.VersionID). 교체(자동/수동)와 값 변경 때 바뀌므로, 같은 값으로
// 교체돼도 status.externalRefs 에 드러난다.
package ncpsm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/jsonkey"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ncp/signer"
)

const (
	// DefaultEndpoint 한국 리전, KMS 리전 격리 키. 새 시크릿은 격리 키로만 만들어진다.
	DefaultEndpoint = "https://ocapi-kr.ncloud.com/secretmanager"

	// StageActive, StagePrevious, StagePending 시크릿 체인의 스테이지.
	StageActive   = "active"
	StagePrevious = "previous"
	StagePending  = "pending"

	// MaxResponseBytes 응답 본문 상한. 시크릿 값 상한은 10,000 Bytes 다.
	MaxResponseBytes = 64 << 10

	// DefaultTimeout HTTP 요청 하나에 허용하는 시간.
	DefaultTimeout = 10 * time.Second

	// maxErrorBodyBytes 오류 응답에서 읽는 최대 크기. error.errorCode 와 error.message 만 본다.
	maxErrorBodyBytes = 4 << 10
)

// secretIDPattern 경로에 그대로 넣으므로 영문자와 숫자만 받는다. 실제 ID 는 64자 hex 다.
var secretIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,128}$`)

// Meta 조회한 값의 메타데이터.
type Meta struct {
	// Stage 응답에 쓰인 스테이지 이름(ACTIVE, PREVIOUS, PENDING).
	Stage string

	// VersionID 시크릿이 마지막으로 바뀐 시각(상세의 updateDate, 한 번도 바뀌지 않았으면 registerDate)을
	// RFC 3339(밀리초, UTC)로 쓴 것. NCP 에는 값 버전 ID 가 없어서 바뀌면 달라지는 이 값을 대신 쓴다.
	// 메모처럼 값이 아닌 속성을 고쳐도 바뀐다. 실제로 바뀐 것보다 덜 알리는 것보다는 낫다.
	VersionID string
}

// versionLayout Meta.VersionID 형식.
const versionLayout = "2006-01-02T15:04:05.000Z07:00"

// KeySource 요청마다 쓸 인증 키. credentials.Credentials 가 구현한다.
type KeySource interface {
	// Key 지금 쓸 키. 키를 새로 받아야 하면 ctx 가 끝날 때까지 기다린다.
	Key(ctx context.Context) (signer.Key, error)

	// Invalidate NCP 가 key 로 서명한 요청을 인증 실패로 거절했다. 다음 Key 에서 새로 받게 한다.
	Invalidate(key signer.Key)
}

// CacheOptions 조회 결과 캐시 설정.
type CacheOptions struct {
	// TTL 0 이하면 1분.
	TTL time.Duration

	// MaxEntries 0 이하면 ttlcache.DefaultMaxEntries.
	MaxEntries int
}

type Option func(*Provider)

// WithCache 캐시 설정.
func WithCache(o CacheOptions) Option {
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

// WithClock 서명 timestamp 에 쓸 시계(테스트용).
func WithClock(now func() time.Time) Option {
	return func(p *Provider) {
		p.now = now
	}
}

type Provider struct {
	endpoint  *url.URL
	keys      KeySource
	http      *http.Client
	now       func() time.Time
	cacheOpts CacheOptions
	cache     *ttlcache.Cache[secretEntry]
}

// secretEntry 캐시 항목. 스테이지 이름(소문자) -> 값, 그리고 그 체인을 읽을 때의 버전.
type secretEntry struct {
	chain   map[string]string
	version string
}

// New endpoint 는 https URL 이어야 한다(예: DefaultEndpoint). 경로 접두사(/secretmanager)도 서명에 들어간다.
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
	p.http = withoutRedirects(p.http)

	ttl := p.cacheOpts.TTL
	if ttl <= 0 {

		ttl = time.Minute
	}
	p.cache = ttlcache.New(ttl,
		ttlcache.WithMaxEntries[secretEntry](p.cacheOpts.MaxEntries),
		ttlcache.WithEvictHook[secretEntry](ovmetrics.CacheEvictHook(extsrc.ProviderNcpSecretManager)))

	return p, nil
}

// withoutRedirects c 를 복사해 리다이렉트를 따라가지 않게 한다. Go 의 http.Client 는 리다이렉트할 때
// Authorization 과 Cookie 외의 헤더는 그대로 다시 보낸다. 따라가면 서명 헤더가 다른 호스트나 http 로
// 나가고, 서명에는 호스트가 들어가지 않으므로 5분 안에 같은 경로로 재전송해 시크릿을 꺼낼 수 있다.
// 3xx 응답은 그대로 받아 오류로 처리한다.
func withoutRedirects(c *http.Client) *http.Client {

	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &cp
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

// GetSecret secretID 의 stage 값. stage 가 비면 active.
func (p *Provider) GetSecret(ctx context.Context, secretID, stage string) ([]byte, Meta, error) {

	id := strings.TrimSpace(secretID)
	if !secretIDPattern.MatchString(id) {

		return nil, Meta{}, fmt.Errorf("ncp sm: invalid secret id %q (letters and digits only)", secretID)
	}

	st, err := NormalizeStage(stage)
	if err != nil {

		return nil, Meta{}, fmt.Errorf("ncp sm: %w", err)
	}

	entry, err := p.cache.Get(ctx, id, func(ctx context.Context) (secretEntry, error) {
		return p.fetch(ctx, id)
	})
	if err != nil {

		return nil, Meta{}, err
	}

	// 빈 문자열도 값이 없는 것으로 본다. NCP 시크릿 값은 1~100 쌍의 JSON key-value 라서 빈 문자열은
	// 정상 값일 수 없다. 받아들이면 빈 Secret 을 조용히 만들게 된다.
	v, ok := entry.chain[st]
	if !ok || v == "" {

		return nil, Meta{}, fmt.Errorf("ncp sm: secret %q has no %s stage value", id, st)
	}

	return []byte(v), Meta{Stage: strings.ToUpper(st), VersionID: entry.version}, nil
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

		return secretEntry{}, fmt.Errorf("ncp sm: %w", err)
	}

	var detail detailResponse
	if err := p.getJSON(ctx, key, id, "", &detail); err != nil {

		return secretEntry{}, err
	}
	if detail.Code != "SUCCESS" {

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
	if err := p.getJSON(ctx, key, id, "/values", &values); err != nil {

		return secretEntry{}, err
	}
	if values.Code != "SUCCESS" {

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

// getJSON /api/v1/secrets/{id}{suffix} 를 서명해 GET 하고 200 응답을 out 에 푼다. 값 응답 본문에는 평문
// 시크릿이 들어 있으므로, 어떤 에러 메시지에도 본문을 넣지 않는다.
func (p *Provider) getJSON(ctx context.Context, key signer.Key, id, suffix string, out any) error {

	u := *p.endpoint
	u.Path = p.endpoint.Path + "/api/v1/secrets/" + url.PathEscape(id) + suffix

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {

		return fmt.Errorf("ncp sm: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	signer.Sign(req, key, p.now())

	resp, err := p.http.Do(req)
	if err != nil {

		return fmt.Errorf("ncp sm: get secret %q: %w", id, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// 오류 응답은 크기와 관계없이 APIError 로 분류한다. 분류에 필요한 error 필드만 보면 되므로 앞부분만 읽는다.
	if resp.StatusCode != http.StatusOK {

		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		apiErr := newAPIError(id, resp.StatusCode, body)
		if apiErr.AuthenticationFailed() {

			p.keys.Invalidate(key)
		}

		return apiErr
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {

		return fmt.Errorf("ncp sm: read response for %q: %w", id, err)
	}
	if len(body) > MaxResponseBytes {

		return fmt.Errorf("ncp sm: response for %q exceeds %d bytes", id, MaxResponseBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {

		return fmt.Errorf("ncp sm: secret %q: response is not the expected JSON", id)
	}

	return nil
}

// ExtractJSONKey NCP 시크릿 값은 평평한 JSON key-value 다(키와 값 모두 문자열). 그래서 jsonKey 를 먼저
// 최상위 키 이름 그대로 찾는다. "db.password" 같은 키도 꺼낼 수 있어야 하기 때문이다. 없으면 다른 provider
// 와 같은 점(.) 경로 규칙으로 찾는다.
func (p *Provider) ExtractJSONKey(value []byte, jsonKey string) ([]byte, error) {
	if strings.TrimSpace(jsonKey) == "" {

		return nil, errors.New("jsonKey required")
	}

	var flat map[string]json.RawMessage
	if err := json.Unmarshal(value, &flat); err == nil {
		if raw, ok := flat[jsonKey]; ok {

			return jsonkey.Extract(wrapValue(raw), "v")
		}
	}

	return jsonkey.Extract(value, jsonKey)
}

// wrapValue raw 를 {"v": raw} 로 감싼다. 값 타입별 변환(문자열은 그대로, 그 외는 JSON)을 jsonkey 와
// 똑같이 하기 위해서다.
func wrapValue(raw json.RawMessage) []byte {

	b := make([]byte, 0, len(raw)+6)
	b = append(b, `{"v":`...)
	b = append(b, raw...)

	return append(b, '}')
}
