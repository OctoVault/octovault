// Package ttlcache 외부 호출 결과를 위한 크기 제한 TTL 캐시. 외부 시크릿 소스(AWS, NCP)의 조회 결과와 GitHub
// 자격증명 검증 결과를 캐시한다.
//
// 같은 키를 동시에 조회하면 외부 호출은 한 번만 나간다(singleflight). 여러 OctoVault 가
// 같은 시크릿을 참조할 때 TTL 만료 직후 요청이 몰려 throttling 되는 것을 막는다. 결과마다 캐시할 기간을
// 정할 수 있고 실패도 캐시할 수 있어(Fetch), 호출자가 실패의 재시도 간격을 따로 기억하지 않는다.
//
// 만료된 항목은 조회할 때 쓰지 않고, 다시 조회하지 않는 항목도 Start 가 주기적으로 지운다. 복호화된 시크릿 값이
// 참조가 사라진 뒤에도 프로세스가 살아 있는 동안 메모리에 남지 않게 한다.
package ttlcache

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/octovault/octovault/internal/lru"
)

const (
	// DefaultMaxEntries 기본 최대 항목 수. 가득 차면 가장 오래 쓰이지 않은 항목부터 지운다.
	DefaultMaxEntries = lru.DefaultEntries

	// DefaultLoadTimeout 한 번의 load 에 허용하는 시간.
	DefaultLoadTimeout = 30 * time.Second

	// DefaultTTL Config.TTL 이 0 이하일 때의 TTL.
	DefaultTTL = time.Minute

	// maxSweepInterval, minSweepInterval 만료된 항목을 지우는 주기(TTL/4)의 범위. 만료된 항목은 만료 뒤 이 주기
	// 안에 메모리에서 지워진다.
	maxSweepInterval = time.Minute
	minSweepInterval = time.Second
)

// Config 외부 소스 provider 들이 함께 쓰는 캐시 설정. provider 마다 같은 필드와 기본값 규칙을 따로 두지 않는다.
type Config struct {
	// TTL 0 이하면 DefaultTTL.
	TTL time.Duration

	// MaxEntries 0 이하면 DefaultMaxEntries.
	MaxEntries int

	// Now 만료 판단에 쓰는 시계. nil 이면 time.Now(테스트에서 시간을 직접 움직일 때 쓴다).
	Now func() time.Time
}

// EffectiveTTL c.TTL, 0 이하면 DefaultTTL.
func (c Config) EffectiveTTL() time.Duration {
	if c.TTL <= 0 {

		return DefaultTTL
	}

	return c.TTL
}

// NewFromConfig c 로 캐시를 만든다. opts 는 c 다음에 적용된다.
func NewFromConfig[V any](c Config, opts ...Option[V]) *Cache[V] {

	base := []Option[V]{WithMaxEntries[V](c.MaxEntries)}
	if c.Now != nil {

		base = append(base, WithClock[V](c.Now))
	}

	return New(c.EffectiveTTL(), append(base, opts...)...)
}

// entry 캐시한 결과 하나. 실패도 load 가 기간을 주면 캐시한다(Fetch).
type entry[V any] struct {
	value V
	err   error
	exp   time.Time

	// refresh 이 시각부터는 값을 돌려주면서 뒤에서 다시 읽는다(WithRefreshAhead). 0 이면 다시 읽지 않는다.
	refresh time.Time

	// seq 이 결과를 읽은 load 가 시작한 순번(Cache.seq). 먼저 시작한 load 의 결과는 나중에 시작한 load 의 결과를
	// 대신하지 못한다(settle).
	seq uint64
}

// LoadFunc 값을 읽어, 그 결과(값 또는 에러)를 캐시할 기간과 함께 돌려준다. 기간이 0 이하면 캐시하지 않는다.
// 결과마다 기간을 달리 줄 수 있다(예: 성공은 길게, 확정적인 거절은 짧게, rate limit 은 캐시하지 않음).
type LoadFunc[V any] func(context.Context) (V, time.Duration, error)

// result singleflight 로 나눠 받는 load 결과. exp 는 저장한 항목의 만료 시각이다(저장하지 않았으면 0).
type result[V any] struct {
	value V
	exp   time.Time
}

type Cache[V any] struct {
	ttl         time.Duration
	max         int
	loadTimeout time.Duration
	entries     *lru.Cache[entry[V]]
	now         func() time.Time
	onEvict     func(n int)
	onLookup    func(hit bool)
	onLoad      func(elapsed time.Duration, err error)
	revalidate  func(v V, err error) bool
	clone       func(V) V

	// refreshAfter 성공한 결과를 저장한 뒤 이만큼 지나면 뒤에서 다시 읽는다(WithRefreshAhead). 0 이면 하지 않는다.
	refreshAfter time.Duration

	// sweepEvery 만료된 항목을 지우는 주기(Start).
	sweepEvery time.Duration

	// fills, refreshes 빈 자리 채우기(loadMissing)와 refresh-ahead(refreshDue)의 singleflight. 종류마다 그룹을
	// 따로 두어, 어떤 키든 다른 종류의 load 에 합류하지 않는다. 한 그룹에서 키 앞에 표시를 붙여 나누면 키가 그 표시로
	// 시작할 때 겹친다(키에는 NUL 도 들어간다, github.tokenFingerprint.scopedKey).
	fills     singleflight.Group
	refreshes singleflight.Group

	// seq load 가 시작할 때마다 하나씩 늘리는 순번. 저장할 결과를 고를 때 쓴다(entry.seq).
	seq atomic.Uint64

	// mu 저장할지 확인하고 저장하는 일(settle, postponeRefresh)을 한 번에 하나씩 하게 한다.
	mu sync.Mutex
}

// Option Cache 생성 옵션.
type Option[V any] func(*Cache[V])

// WithMaxEntries 최대 항목 수. 0 이하면 DefaultMaxEntries.
func WithMaxEntries[V any](n int) Option[V] {
	return func(c *Cache[V]) {

		c.max = n
	}
}

// WithLoadTimeout load 한 번에 허용하는 시간. 0 이하면 DefaultLoadTimeout.
func WithLoadTimeout[V any](d time.Duration) Option[V] {
	return func(c *Cache[V]) {
		if d > 0 {

			c.loadTimeout = d
		}
	}
}

// WithEvictHook 크기 한도 때문에 아직 유효한 항목이 밀려날 때마다 그 수와 함께 호출된다(지표용).
// 이미 만료된 항목이 밀려난 것은 세지 않는다.
func WithEvictHook[V any](fn func(n int)) Option[V] {
	return func(c *Cache[V]) {

		c.onEvict = fn
	}
}

// WithLookupHook Get 과 Fetch 가 캐시를 볼 때마다, 캐시한 결과를 썼는지(hit)와 함께 호출된다(지표용).
// 진행 중인 load 에 합류한 호출자는 miss 다.
func WithLookupHook[V any](fn func(hit bool)) Option[V] {
	return func(c *Cache[V]) {

		c.onLookup = fn
	}
}

// WithLoadHook load 를 실행할 때마다(빈 자리를 채울 때, Reload, refresh-ahead) 걸린 시간과 결과로 호출된다
// (지표용). 캐시한 결과(실패 포함)를 돌려준 조회와 진행 중인 load 에 합류한 호출자는 load 를 실행하지 않으므로
// 부르지 않는다. 그래서 이 훅이 본 수와 시간은 캐시 뒤의 외부 호출 그대로다.
func WithLoadHook[V any](fn func(elapsed time.Duration, err error)) Option[V] {
	return func(c *Cache[V]) {

		c.onLoad = fn
	}
}

// WithRevalidate fn 이 true 를 돌려주는 캐시 결과는 만료 전이라도 쓰지 않고 다시 읽는다. 캐시 밖에서 그 결과를 더
// 믿을 수 없다는 것을 알 때 쓴다(예: 토큰 게이트가 막는 토큰의 성공한 검증). 다시 읽은 결과가 그 항목을 대신하고,
// 다시 읽은 결과를 캐시하지 않으면(기간 0) 그 항목도 지운다.
func WithRevalidate[V any](fn func(v V, err error) bool) Option[V] {
	return func(c *Cache[V]) {

		c.revalidate = fn
	}
}

// WithRefreshAhead 성공한 결과를 저장한 지 after 가 지나면, Get 과 Fetch 는 그 값을 그대로 돌려주면서 뒤에서
// 다시 읽는다(Reload 와 같은 규칙: 성공하면 바꾸고, 실패하면 있던 값을 둔다). 만료(TTL)는 그대로 적용되므로 다시
// 읽기가 TTL 까지 계속 실패하면 값은 지워지고, 다음 조회는 기다려서 새로 읽는다.
//
// 만료 직전에 다시 읽어 두므로 조회가 이어지는 동안에는 만료 때문에 기다리지 않고, 다시 읽기가 한 번 실패해도 아직
// 맞는 값을 버리지 않는다. 실패한 다시 읽기는 load 가 그 실패에 준 기간이 지나야 다시 시도한다. 기간 0 이면 다음
// 조회에서 바로 다시 시도한다. after 가 TTL 이상이면 다시 읽기 전에 만료된다.
//
// 값이 낡아도 되는 동안에만 쓴다(예: 이름 -> ID 맵). 복호화된 시크릿 값처럼 만료되면 메모리에서 바로 지워야 하는
// 캐시에는 쓰지 않는다.
func WithRefreshAhead[V any](after time.Duration) Option[V] {
	return func(c *Cache[V]) {

		c.refreshAfter = after
	}
}

// WithClone 돌려줄 때마다 값을 복사하는 함수. 값이 슬라이스나 맵을 담으면 준다. 주지 않으면 캐시가 가진 값과
// 같은 슬라이스/맵이 호출자에게 가고, 한 호출자가 고친 내용이 다른 호출자와 캐시에 그대로 보인다(singleflight 로
// 결과를 나눠 받은 호출자끼리도 마찬가지다). 복사를 provider 마다 반환하는 곳에서 하면 필드 하나를 빠뜨리기 쉽다.
func WithClone[V any](fn func(V) V) Option[V] {
	return func(c *Cache[V]) {

		c.clone = fn
	}
}

// WithClock 테스트용 시계.
func WithClock[V any](now func() time.Time) Option[V] {
	return func(c *Cache[V]) {

		c.now = now
	}
}

func New[V any](ttl time.Duration, opts ...Option[V]) *Cache[V] {

	c := &Cache[V]{
		ttl:         ttl,
		loadTimeout: DefaultLoadTimeout,
		now:         time.Now,
		sweepEvery:  min(max(ttl/4, minSweepInterval), maxSweepInterval),
	}
	for _, opt := range opts {
		opt(c)
	}

	c.entries = lru.New[entry[V]](c.max)

	return c
}

// Start ctx 가 끝날 때까지 만료된 항목을 주기적으로 지운다(manager.Runnable). 만료된 항목은 조회할 때도 지우지만,
// 다시 조회하지 않는 키(참조하던 OctoVault 가 지워졌거나 값이 바뀐 경우)는 그것만으로는 지워지지 않고 크기 한도에
// 밀려날 때까지 남는다. 항목 수 한도는 개수만 제한할 뿐 기간은 제한하지 않는다.
//
// 캐시를 만든 쪽이 manager 에 붙여 그 수명에 묶는다. 고루틴을 New 가 띄우면 멈출 곳이 없다.
func (c *Cache[V]) Start(ctx context.Context) error {

	t := time.NewTicker(c.sweepEvery)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			c.sweep()
		}
	}
}

// StartAll caches 의 Start 를 함께 돌리고 모두 돌아오면 돌아온다. 캐시를 둘 이상 가진 쪽의 Start 가 쓴다.
func StartAll(ctx context.Context, caches ...interface{ Start(context.Context) error }) error {

	var wg sync.WaitGroup
	for _, c := range caches {

		wg.Go(func() { _ = c.Start(ctx) })
	}
	wg.Wait()

	return nil
}

// sweep 만료된 항목을 모두 지운다. 크기 한도 때문에 밀려난 것이 아니므로 eviction 훅에 세지 않는다.
func (c *Cache[V]) sweep() {

	now := c.now()
	c.entries.DropWhere(func(e entry[V]) bool { return !e.exp.After(now) })
}

// Get 캐시에 유효한 값이 있으면 돌려주고, 없으면 load 로 채운다. 실패는 캐시하지 않는다.
//
// 같은 키에 대한 동시 호출은 load 를 한 번만 실행하고 결과를 공유한다. load 는 어느 한 호출자의
// ctx 에 묶이지 않는다. 처음 요청한 reconcile 이 취소돼도 기다리던 다른 호출자까지 실패하지
// 않도록, 호출자 ctx 의 값만 물려받고 취소는 끊은 ctx 에 loadTimeout 을 걸어 실행한다.
// 각 호출자는 자기 ctx 가 끝나면 결과를 기다리지 않고 바로 돌아간다.
func (c *Cache[V]) Get(ctx context.Context, key string, load func(context.Context) (V, error)) (V, error) {

	v, _, err := c.Fetch(ctx, key, c.fixedTTL(load))

	return v, err
}

// Fetch Get 과 같되, 결과를 캐시할 기간을 load 가 결과마다 정하고(LoadFunc) 실패도 그 기간 동안 캐시한다. 캐시한
// 실패는 만료될 때까지 load 를 부르지 않고 같은 에러를 돌려준다.
//
// 돌려준 결과가 캐시에서 만료되는 시각도 돌려준다(캐시하지 않은 결과면 0). 호출자는 이것으로 다시 시도할 때까지의
// 시간을 지금 기준으로 계산한다. 처음 계산한 대기 시간을 그대로 쓰면 결과가 캐시에 오래 있을수록 만료를 넘겨서까지 기다린다.
func (c *Cache[V]) Fetch(ctx context.Context, key string, load LoadFunc[V]) (V, time.Time, error) {

	e, ok := c.lookup(key)
	c.counted(ok)
	if ok {
		if e.err != nil {

			return e.value, e.exp, e.err
		}

		if !e.refresh.IsZero() && !c.now().Before(e.refresh) {

			c.refreshAhead(ctx, key, load)
		}

		return c.copyOf(e.value), e.exp, nil
	}

	// 이미 끝난 호출자 때문에 최대 loadTimeout 동안 도는 조회를 새로 시작하지 않는다.
	if err := ctx.Err(); err != nil {

		var zero V
		return zero, time.Time{}, err
	}

	return c.await(ctx, c.flight(ctx, key, loadMissing, load))
}

// Reload key 를 load 로 다시 읽어, 성공하면 바꾸고 실패하면 있던 항목을 그대로 둔다. 캐시한 값이 낡았다는 신호는
// 있지만 대부분은 아직 맞을 때(예: 이름 -> ID 맵에서 한 이름만 바뀐 경우) 쓴다. 항목을 지우고 다시 읽는 것과 달리,
// 다시 읽는 동안에도 다른 호출자는 이전 값을 쓰고, 다시 읽기가 실패해도 이전 값이 남는다.
//
// 언제나 새로 읽는다. 부르기 전에 시작한 load(빈 자리 채우기, refresh-ahead, 다른 Reload)에는 합류하지 않는다. 그
// load 는 호출자가 낡았다고 본 값을 다시 읽었을 수 있다. 그 load 가 늦게 끝나도 이 Reload 의 결과를 덮어쓰지
// 않는다(settle). 그래서 동시에 부른 Reload 도 각각 읽는다. 자주 부를 수 있는 호출자는 스스로 횟수를 제한한다.
// Get 처럼 load 는 호출자 ctx 의 취소에 묶이지 않는다.
func (c *Cache[V]) Reload(ctx context.Context, key string, load func(context.Context) (V, error)) (V, error) {
	if err := ctx.Err(); err != nil {

		var zero V
		return zero, err
	}

	v, _, err := c.await(ctx, c.flight(ctx, key, reloadAlways, c.fixedTTL(load)))

	return v, err
}

// refreshAhead key 를 뒤에서 다시 읽기 시작한다(WithRefreshAhead). 결과를 기다리지 않는다. singleflight 의 결과
// 채널은 버퍼가 있어 아무도 받지 않아도 고루틴이 남지 않는다. 이미 다시 읽는 중이면 그 읽기에 합류한다.
func (c *Cache[V]) refreshAhead(ctx context.Context, key string, load LoadFunc[V]) {

	_ = c.flight(ctx, key, refreshDue, load)
}

// fixedTTL 성공은 캐시의 TTL 동안 캐시하고 실패는 캐시하지 않는 LoadFunc. Get 과 Reload 의 규칙이다.
func (c *Cache[V]) fixedTTL(load func(context.Context) (V, error)) LoadFunc[V] {
	return func(ctx context.Context) (V, time.Duration, error) {

		v, err := load(ctx)
		if err != nil {

			return v, 0, err
		}

		return v, c.ttl, nil
	}
}

// flightKind flight 가 무엇 때문에 읽는지.
type flightKind int

const (
	// loadMissing Get, Fetch: 쓸 수 있는 결과가 없다. 앞선 호출이 그사이 채웠으면 그것을 쓴다.
	loadMissing flightKind = iota

	// reloadAlways Reload: 있는 값을 바꾸려고 읽는다. 다른 load 에 합류하지 않는다.
	reloadAlways

	// refreshDue refresh-ahead: 값을 다시 읽을 때가 됐다. 그 사이 다른 다시 읽기가 값을 바꿨으면 읽지 않는다.
	refreshDue
)

// launch kind 의 load 를 시작하고 그 결과 채널을 돌려준다. 빈 자리 채우기는 빈 자리 채우기끼리(c.fills),
// refresh-ahead 는 refresh-ahead 끼리(c.refreshes) 같은 키의 진행 중인 load 에 합류한다. Reload 는 어디에도 합류하지
// 않으므로 singleflight 를 거치지 않고 따로 돈다. 결과 채널은 singleflight.DoChan 처럼 버퍼가 있어 아무도 받지
// 않아도 고루틴이 남지 않는다.
func (c *Cache[V]) launch(key string, kind flightKind, fn func() (any, error)) <-chan singleflight.Result {

	switch kind {
	case reloadAlways:
		ch := make(chan singleflight.Result, 1)
		go func() {

			v, err := fn()
			ch <- singleflight.Result{Val: v, Err: err}
		}()

		return ch
	case refreshDue:
		return c.refreshes.DoChan(key, fn)
	default:
		return c.fills.DoChan(key, fn)
	}
}

// flight key 를 load 로 읽어 저장하는 일을 kind 에 맞게 시작하고(launch) 그 결과 채널을 돌려준다. Get, Fetch, Reload 와
// refresh-ahead 가 함께 쓴다. Reload 와 refresh-ahead 는 실패하면 있던 값을 둔다.
//
// load 는 호출자 ctx 의 값만 물려받고 취소는 끊은 ctx 에 loadTimeout 을 걸어 실행한다. load 를 시작할 때 순번을
// 받고, 그보다 나중에 시작한 load 가 이미 저장했으면 결과를 저장하지 않는다(settle).
func (c *Cache[V]) flight(ctx context.Context, key string, kind flightKind,
	load LoadFunc[V]) <-chan singleflight.Result {

	reload := kind != loadMissing

	return c.launch(key, kind, func() (v any, err error) {
		// 이 함수는 따로 띄운 고루틴에서 돈다(launch). 여기서 난 panic 은 controller-runtime 의
		// reconcile recover 가 잡지 못하고 프로세스를 죽이므로, load 뿐 아니라 저장과 eviction 훅까지
		// 이 함수 전체의 panic 을 에러로 바꾼다. 이전처럼 해당 reconcile 만 실패한다.
		defer func() {
			if r := recover(); r != nil {

				err = fmt.Errorf("lookup panicked: %v", r)
			}
		}()

		// 앞선 호출이 방금 채웠거나 다시 읽었을 수 있다. Reload 는 있는 값을 바꾸려고 부르므로 쓰지 않는다. prev 는 이
		// load 의 결과가 대신할 항목이다(settle).
		prev, ok := c.lookup(key)
		fresh := kind == loadMissing || (kind == refreshDue && c.now().Before(prev.refresh))
		if ok && fresh {

			return result[V]{value: prev.value, exp: prev.exp}, prev.err
		}

		seq := c.seq.Add(1)

		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()

		start := time.Now()
		loaded, ttl, err := load(lctx)
		c.loaded(time.Since(start), err)

		return result[V]{value: loaded, exp: c.settle(key, seq, reload, prev, loaded, ttl, err)}, err
	})
}

// await ch 의 결과를 복사해 돌려준다. ctx 가 먼저 끝나면 기다리지 않는다.
func (c *Cache[V]) await(ctx context.Context, ch <-chan singleflight.Result) (V, time.Time, error) {

	select {
	case <-ctx.Done():
		var zero V
		return zero, time.Time{}, ctx.Err()
	case res := <-ch:
		r, _ := res.Val.(result[V])
		if res.Err != nil {

			return r.value, r.exp, res.Err
		}

		return c.copyOf(r.value), r.exp, nil
	}
}

// counted WithLookupHook 이 있으면 알린다.
func (c *Cache[V]) counted(hit bool) {
	if c.onLookup != nil {

		c.onLookup(hit)
	}
}

// loaded WithLoadHook 이 있으면 알린다.
func (c *Cache[V]) loaded(elapsed time.Duration, err error) {
	if c.onLoad != nil {

		c.onLoad(elapsed, err)
	}
}

// copyOf WithClone 이 있으면 v 의 복사본, 없으면 v.
func (c *Cache[V]) copyOf(v V) V {
	if c.clone == nil {

		return v
	}

	return c.clone(v)
}

func (c *Cache[V]) store(key string, e entry[V], now time.Time) {

	evicted := c.entries.Put(key, e)

	// 이미 만료된 항목이 밀려난 것은 용량 부족이 아니다. 아직 유효했던 항목만 세야
	// "한도를 올리라"는 판단의 근거가 된다.
	live := 0
	for _, e := range evicted {
		if e.exp.After(now) {

			live++
		}
	}

	if live > 0 && c.onEvict != nil {

		c.onEvict(live)
	}
}

// settle load 의 결과를 캐시에 반영하고, 저장했으면 그 만료 시각을 돌려준다. seq 는 그 load 가 시작한 순번이다.
//
// 이 load 보다 나중에 시작한 load 가 이미 저장했으면 반영하지 않는다. 먼저 시작한 load 는 낡은 값을 읽었을 수
// 있다(Reload 를 부르게 한 값, refresh-ahead 가 다시 읽기 전의 값). 끝난 순서가 아니라 시작한 순서로 고르므로, 늦게
// 끝난 낡은 결과가 새 결과를 덮어쓰지 않는다. 확인과 반영은 c.mu 안에서 한 번에 한다. 비교 대상은 캐시에 남은
// 항목이라, 나중에 시작한 load 의 결과가 그사이 만료되어 지워졌다면 먼저 시작한 load 의 결과를 저장한다. 그러려면
// 먼저 시작한 load 가 TTL 보다 오래 걸려야 한다(loadTimeout 이 그보다 짧으면 일어나지 않는다).
//
// ttl 동안 캐시할 결과는 저장한다. 단 Reload 의 실패는 저장하지 않고 있던 항목을 그대로 둔다(그 실패에 기간이
// 있으면 그동안은 뒤에서 다시 읽지 않는다, WithRefreshAhead). 캐시하지 않을
// 결과(ttl 0 이하)면 이 load 가 대신하려던 항목(prev, WithRevalidate 가 거절한 항목)을 지운다. 그 사이 다른 load 가
// 새로 저장한 항목은 남긴다.
func (c *Cache[V]) settle(key string, seq uint64, reload bool, prev entry[V], v V, ttl time.Duration,
	err error) time.Time {

	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.entries.Get(key); ok && cur.seq > seq {

		return time.Time{}
	}

	now := c.now()
	if reload && err != nil {
		if ttl > 0 {

			c.postponeRefresh(key, now.Add(ttl), now)
		}

		return time.Time{}
	}

	if ttl <= 0 {
		if !prev.exp.IsZero() {

			c.dropIfUnchanged(key, prev)
		}

		return time.Time{}
	}

	e := entry[V]{value: v, err: err, exp: now.Add(ttl), seq: seq}
	if err == nil && c.refreshAfter > 0 {

		e.refresh = now.Add(c.refreshAfter)
	}
	c.store(key, e, now)

	return e.exp
}

// postponeRefresh 다시 읽기가 실패했다. 있던 값은 두고, 다음 다시 읽기를 at 까지 미룬다. 미루지 않으면 실패하는
// 동안 조회할 때마다 다시 읽는다. c.mu 를 잡고 부른다.
func (c *Cache[V]) postponeRefresh(key string, at, now time.Time) {

	e, ok := c.entries.Get(key)
	if !ok || e.err != nil || e.refresh.IsZero() || !e.exp.After(now) {

		return
	}

	e.refresh = at
	c.entries.Put(key, e)
}

// Len 현재 항목 수.
func (c *Cache[V]) Len() int {
	return c.entries.Len()
}

// lookup key 의 항목과, 그 결과를 쓸 수 있는지. 만료된 항목은 발견 즉시 지운다. 더 이상 참조하지 않는 복호화된
// 값이 메모리에 남지 않게 한다. WithRevalidate 가 거절한 항목은 쓸 수 없다고 하되 지우지 않고 돌려준다. 그 자리는
// 다시 읽은 결과가 대신한다(settle).
func (c *Cache[V]) lookup(key string) (entry[V], bool) {

	e, ok := c.entries.Get(key)
	if !ok {

		return entry[V]{}, false
	}

	if !e.exp.After(c.now()) {

		c.dropIfUnchanged(key, e)
		return entry[V]{}, false
	}

	if c.revalidate != nil && c.revalidate(e.value, e.err) {

		return e, false
	}

	return e, true
}

// dropIfUnchanged 읽어 온 항목이 그대로 있을 때만 지운다. 확인한 뒤 새 load 가 저장했다면(순번이 다르다) 그 값은
// 남긴다. 그렇지 않으면 방금 채운 값을 지워 외부 호출이 다시 몰린다. 만료 시각으로 비교하지 않는다. 같은 시계 값에
// 저장한 두 항목은 만료 시각이 같다.
func (c *Cache[V]) dropIfUnchanged(key string, seen entry[V]) {
	c.entries.DropIf(key, func(cur entry[V]) bool {
		return cur.seq == seen.seq
	})
}
