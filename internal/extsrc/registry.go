package extsrc

import (
	"fmt"
)

// Middleware Source 를 감싼다. 조회 전 정책 확인(예: OctoRepository 별 허용 목록)처럼 모든 외부 소스에
// 같은 규칙을 걸 때 쓴다. spec 으로 어떤 소스인지 알 수 있다. 정책으로 거부하려면 Fetch 에서 *DeniedError 를
// 돌려준다.
type Middleware func(spec Spec, next Source) Source

// SourceProvider Lookup 때마다 지금 설정된 Source 를 돌려준다. 설정되지 않았으면 nil.
type SourceProvider func() Source

// Registry values.yaml data.type 이름으로 외부 소스를 찾는다.
//
// middleware 는 만들 때 정하고 바꿀 수 없다. 등록은 쓰기 전에 끝낸다. 그 뒤에는 Lookup 만 하므로 동시에 읽어도
// 안전하다. Source 는 등록 때가 아니라 Lookup 때 SourceProvider 로 얻으므로, provider 설정이 나중에 바뀌어도
// 그대로 따른다.
type Registry struct {
	byType      map[string]*entry
	middlewares []Middleware
}

type entry struct {
	spec   Spec
	source SourceProvider
}

// NewRegistry 빈 Registry. Lookup 이 돌려주는 모든 Source 를 mw 로 감싼다. 앞의 것이 바깥이다.
func NewRegistry(mw ...Middleware) *Registry {
	return &Registry{byType: map[string]*entry{}, middlewares: mw}
}

// Register spec 의 모든 type 이름으로 source 를 등록한다. source 가 nil 을 돌려주면 "설정되지 않음"으로 보아,
// 그 타입 항목은 Reasons.NotConfigured 로 실패한다. spec 이 불완전하거나 type 이름이 겹치면 프로그래밍
// 오류이므로 panic 한다.
func (r *Registry) Register(spec Spec, source SourceProvider) {

	if err := spec.validate(); err != nil {

		panic(err)
	}
	if source == nil {

		panic(fmt.Sprintf("extsrc: %s: nil SourceProvider", spec.Provider))
	}

	e := &entry{spec: spec, source: source}
	for _, t := range spec.Types {

		k := normalizeType(t)
		if prev, dup := r.byType[k]; dup {

			panic(fmt.Sprintf("extsrc: type %q registered by both %s and %s", k, prev.spec.Provider, spec.Provider))
		}
		r.byType[k] = e
	}
}

// Lookup typ(대소문자, 앞뒤 공백 무시)의 spec 과 Source. 모르는 타입이면 ok 가 false 다.
// 설정되지 않은 소스는 Source 가 nil 이며, middleware 로 감싸지 않는다.
func (r *Registry) Lookup(typ string) (spec Spec, source Source, ok bool) {

	e, ok := r.byType[normalizeType(typ)]
	if !ok {

		return Spec{}, nil, false
	}

	source = e.source()
	if source != nil {
		for i := len(r.middlewares) - 1; i >= 0; i-- {

			source = r.middlewares[i](e.spec, source)
		}
	}

	return e.spec, source, true
}
