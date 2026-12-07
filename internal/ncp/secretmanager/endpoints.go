package ncpsm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// 엔드포인트 이름. 시크릿은 KMS 키 격리 유형에 맞는 엔드포인트에서만 보인다.
const (
	// EndpointKR 한국 리전, 리전 격리 키(새 시크릿의 기본).
	EndpointKR = "kr"

	// EndpointKRGlobal 한국 리전, 글로벌 키로 만든 시크릿.
	EndpointKRGlobal = "kr-global"

	// EndpointJP 일본 리전(리전 격리 키만 있다). 실측하지 않았다.
	EndpointJP = "jp"
)

// endpointURLs 엔드포인트 이름 -> URL. values.yaml 에서는 이 이름만 고를 수 있고 URL 은 받지 않는다.
// 서명에 호스트가 들어가지 않아서, 다른 호스트로 보낸 서명 요청을 5분 안에 NCP 로 재전송하면 시크릿을
// 꺼낼 수 있기 때문이다.
var endpointURLs = map[string]string{
	EndpointKR:       DefaultEndpoint,
	EndpointKRGlobal: "https://secretmanager.apigw.ntruss.com",
	EndpointJP:       "https://ocapi-jp.ncloud.com/secretmanager",
}

// ErrEndpointNotAllowed 컨트롤러가 허용하지 않은 엔드포인트를 골랐다(NCP_SM_ALLOWED_ENDPOINTS).
var ErrEndpointNotAllowed = errors.New("ncp sm: endpoint not allowed")

// EndpointNames 고를 수 있는 엔드포인트 이름(정렬).
func EndpointNames() []string {

	names := make([]string, 0, len(endpointURLs))
	for n := range endpointURLs {
		names = append(names, n)
	}
	sort.Strings(names)

	return names
}

// NormalizeEndpoint 엔드포인트 이름을 소문자로 바꾸고 알려진 이름인지 확인한다. 빈 값은 그대로 둔다
// (Router 의 기본 엔드포인트).
func NormalizeEndpoint(name string) (string, error) {

	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {

		return "", nil
	}
	if _, ok := endpointURLs[n]; !ok {

		return "", fmt.Errorf("unknown NCP endpoint %q (want one of %s)", name, strings.Join(EndpointNames(), ", "))
	}

	return n, nil
}

// SecretRef 읽을 시크릿.
type SecretRef struct {
	// Endpoint 엔드포인트 이름. 비우면 Router 의 기본 엔드포인트.
	Endpoint string

	// Secret 시크릿 이름(3~15자) 또는 ID(64자 hex). 길이로 구분한다.
	Secret string

	// Stage 비우면 active.
	Stage string
}

// Router 엔드포인트별 Provider. 엔드포인트마다 캐시가 따로 있고, CacheOptions.MaxEntries 도 엔드포인트마다
// 적용된다(엔드포인트마다 시크릿 ID 공간이 달라 나누어 쓸 수 없다).
type Router struct {
	def       string
	providers map[string]*Provider
}

// RouterConfig def 는 기본 엔드포인트 이름, allowed 는 그 밖에 고를 수 있는 이름이다. 기본은 늘 허용된다.
type RouterConfig struct {
	Default string
	Allowed []string
}

// NewRouter 허용한 엔드포인트마다 Provider 를 만든다. 키(keys)와 opts 는 모두 같이 쓴다.
func NewRouter(cfg RouterConfig, keys KeySource, opts ...Option) (*Router, error) {
	return newRouter(cfg, endpointURLs, keys, opts...)
}

func newRouter(cfg RouterConfig, urls map[string]string, keys KeySource, opts ...Option) (*Router, error) {

	def, err := NormalizeEndpoint(cfg.Default)
	if err != nil {

		return nil, err
	}
	if def == "" {

		def = EndpointKR
	}

	r := &Router{def: def, providers: map[string]*Provider{}}
	for _, name := range append([]string{def}, cfg.Allowed...) {
		n, err := NormalizeEndpoint(name)
		if err != nil {

			return nil, err
		}
		if n == "" || r.providers[n] != nil {

			continue
		}

		p, err := New(urls[n], keys, opts...)
		if err != nil {

			return nil, err
		}
		r.providers[n] = p
	}

	return r, nil
}

// Default 기본 엔드포인트 이름.
func (r *Router) Default() string {
	return r.def
}

// Endpoints 허용한 엔드포인트 이름(정렬).
func (r *Router) Endpoints() []string {

	names := make([]string, 0, len(r.providers))
	for n := range r.providers {
		names = append(names, n)
	}
	slices.Sort(names)

	return names
}

// GetSecret ref.Endpoint 의 Provider 로 읽는다. 허용하지 않은 엔드포인트면 ErrEndpointNotAllowed.
func (r *Router) GetSecret(ctx context.Context, ref SecretRef) ([]byte, Meta, error) {

	name, err := NormalizeEndpoint(ref.Endpoint)
	if err != nil {

		return nil, Meta{}, fmt.Errorf("ncp sm: %w", err)
	}
	if name == "" {

		name = r.def
	}

	p := r.providers[name]
	if p == nil {

		return nil, Meta{}, fmt.Errorf("%w: %q (allowed: %s)", ErrEndpointNotAllowed, name, strings.Join(r.Endpoints(), ", "))
	}

	return p.GetSecret(ctx, ref.Secret, ref.Stage)
}

// ExtractJSONKey Provider.ExtractJSONKey 와 같다.
func (r *Router) ExtractJSONKey(value []byte, jsonKey string) ([]byte, error) {
	return ExtractJSONKey(value, jsonKey)
}
