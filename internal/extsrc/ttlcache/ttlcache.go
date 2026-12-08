// Package ttlcache 외부 시크릿 소스(AWS, NCP 등) 조회 결과를 위한 크기 제한 TTL 캐시.
//
// 같은 키를 동시에 조회하면 외부 호출은 한 번만 나간다(singleflight). 여러 OctoVault 가
// 같은 시크릿을 참조할 때 TTL 만료 직후 요청이 몰려 throttling 되는 것을 막는다.
package ttlcache

import (
	"context"
	"fmt"
	"sync"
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

type entry[V any] struct {
	value V
	exp   time.Time
}

type Cache[V any] struct {
	ttl         time.Duration
	max         int
	loadTimeout time.Duration
	entries     *lru.Cache[entry[V]]
	group       singleflight.Group
	now         func() time.Time
	onEvict     func(n int)
	clone       func(V) V

	// flights 진행 중인 load. Delete 가 진행 중인 load 를 무효로 표시할 수 있게 key 마다 하나를 둔다.
	// load 가 끝나면 지우므로 동시에 도는 load 수만큼만 남는다.
	mu      sync.Mutex
	flights map[string]*flight
}

// flight 진행 중인 load 하나. stale 이면 Delete 이후에 끝난 것이므로 결과를 저장하지 않는다.
type flight struct {
	stale bool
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
		flights:     map[string]*flight{},
	}
	for _, opt := range opts {
		opt(c)
	}

	c.entries = lru.New[entry[V]](c.max)

	return c
}

// Get 캐시에 유효한 값이 있으면 돌려주고, 없으면 load 로 채운다. 실패는 캐시하지 않는다.
//
// 같은 키에 대한 동시 호출은 load 를 한 번만 실행하고 결과를 공유한다. load 는 어느 한 호출자의
// ctx 에 묶이지 않는다. 처음 요청한 reconcile 이 취소돼도 기다리던 다른 호출자까지 실패하지
// 않도록, 호출자 ctx 의 값만 물려받고 취소는 끊은 ctx 에 loadTimeout 을 걸어 실행한다.
// 각 호출자는 자기 ctx 가 끝나면 결과를 기다리지 않고 바로 돌아간다.
func (c *Cache[V]) Get(ctx context.Context, key string, load func(context.Context) (V, error)) (V, error) {
	if v, ok := c.lookup(key); ok {

		return c.copyOf(v), nil
	}

	// 이미 끝난 호출자 때문에 최대 loadTimeout 동안 도는 조회를 새로 시작하지 않는다.
	if err := ctx.Err(); err != nil {

		var zero V
		return zero, err
	}

	ch := c.group.DoChan(key, func() (v any, err error) {
		// 이 함수는 singleflight 가 따로 띄운 고루틴에서 돈다. 여기서 난 panic 은 controller-runtime 의
		// reconcile recover 가 잡지 못하고 프로세스를 죽이므로, load 뿐 아니라 저장과 eviction 훅까지
		// 이 함수 전체의 panic 을 에러로 바꾼다. 이전처럼 해당 reconcile 만 실패한다.
		defer func() {
			if r := recover(); r != nil {

				err = fmt.Errorf("lookup panicked: %v", r)
			}
		}()

		// 앞선 호출이 방금 채웠을 수 있다.
		if cached, ok := c.lookup(key); ok {

			return cached, nil
		}

		f := c.begin(key)
		defer c.end(key, f)

		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()

		loaded, err := load(lctx)
		if err == nil {

			c.storeUnlessStale(key, f, loaded)
		}

		return loaded, err
	})

	return c.await(ctx, ch)
}

// Reload key 를 load 로 다시 읽어, 성공하면 바꾸고 실패하면 있던 항목을 그대로 둔다. 캐시한 값이 낡았다는 신호는
// 있지만 대부분은 아직 맞을 때(예: 이름 -> ID 맵에서 한 이름만 바뀐 경우) 쓴다. Delete 뒤에 Get 하는 것과 달리,
// 다시 읽는 동안에도 다른 호출자는 이전 값을 쓰고, 다시 읽기가 실패해도 이전 값이 남는다.
//
// 동시에 부른 Reload 는 load 를 한 번만 실행한다. Get 처럼 load 는 호출자 ctx 의 취소에 묶이지 않는다. 진행 중에
// Delete 되면 결과를 저장하지 않는다.
func (c *Cache[V]) Reload(ctx context.Context, key string, load func(context.Context) (V, error)) (V, error) {
	if err := ctx.Err(); err != nil {

		var zero V
		return zero, err
	}

	fkey := reloadKey(key)
	ch := c.group.DoChan(fkey, func() (v any, err error) {
		defer func() {
			if r := recover(); r != nil {

				err = fmt.Errorf("lookup panicked: %v", r)
			}
		}()

		f := c.begin(fkey)
		defer c.end(fkey, f)

		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()

		loaded, err := load(lctx)
		if err == nil {

			c.storeUnlessStale(key, f, loaded)
		}

		return loaded, err
	})

	return c.await(ctx, ch)
}

// reloadKey Reload 의 singleflight/flight 키. Get 의 load 와 섞이지 않게 키 공간을 나눈다(키에 NUL 은 쓰지 않는다).
func reloadKey(key string) string { return "\x00reload\x00" + key }

// await ch 의 결과를 복사해 돌려준다. ctx 가 먼저 끝나면 기다리지 않는다.
func (c *Cache[V]) await(ctx context.Context, ch <-chan singleflight.Result) (V, error) {

	select {
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	case res := <-ch:
		v, _ := res.Val.(V)
		if res.Err != nil {

			return v, res.Err
		}

		return c.copyOf(v), nil
	}
}

// copyOf WithClone 이 있으면 v 의 복사본, 없으면 v.
func (c *Cache[V]) copyOf(v V) V {
	if c.clone == nil {

		return v
	}

	return c.clone(v)
}

func (c *Cache[V]) store(key string, v V) {

	now := c.now()
	evicted := c.entries.Put(key, entry[V]{value: v, exp: now.Add(c.ttl)})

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

// Delete key 의 항목을 지운다. 캐시한 값이 틀렸다는 것을 알았을 때(예: 가리키던 대상이 사라짐) 쓴다.
//
// 진행 중인 load 도 무효로 만든다. 그 load 는 Delete 전에 시작했으므로 같은 틀린 값을 읽었을 수 있다.
// 그 결과는 저장하지 않고(이미 기다리던 호출자에게만 돌아간다), Delete 뒤의 Get 은 그 load 에 합류하지
// 않고 새로 읽는다(singleflight.Forget).
func (c *Cache[V]) Delete(key string) {

	c.mu.Lock()
	for _, k := range []string{key, reloadKey(key)} {
		if f, ok := c.flights[k]; ok {

			f.stale = true
			delete(c.flights, k)
		}
		c.group.Forget(k)
	}
	c.entries.DropIf(key, func(entry[V]) bool { return true })
	c.mu.Unlock()
}

// begin key 의 load 를 진행 중으로 등록한다.
func (c *Cache[V]) begin(key string) *flight {

	f := &flight{}
	c.mu.Lock()
	c.flights[key] = f
	c.mu.Unlock()

	return f
}

// end load 가 끝났다. Delete 뒤에 같은 key 의 새 load 가 등록됐으면 그것은 남긴다.
func (c *Cache[V]) end(key string, f *flight) {

	c.mu.Lock()
	if c.flights[key] == f {

		delete(c.flights, key)
	}
	c.mu.Unlock()
}

// storeUnlessStale load 가 끝날 때까지 Delete 되지 않았으면 저장한다. 확인과 저장을 Delete 와 같은 잠금
// 안에서 해, 확인한 직후 Delete 가 끼어들어 지운 뒤 틀린 값이 저장되는 일이 없게 한다.
func (c *Cache[V]) storeUnlessStale(key string, f *flight, v V) {

	c.mu.Lock()
	defer c.mu.Unlock()
	if f.stale {

		return
	}

	c.store(key, v)
}

// Len 현재 항목 수.
func (c *Cache[V]) Len() int {
	return c.entries.Len()
}

// lookup 만료된 항목은 발견 즉시 지운다. 더 이상 참조하지 않는 복호화된 값이 메모리에 남지 않게 한다.
func (c *Cache[V]) lookup(key string) (V, bool) {

	var zero V
	e, ok := c.entries.Get(key)
	if !ok {

		return zero, false
	}

	if !e.exp.After(c.now()) {

		c.dropIfUnchanged(key, e)
		return zero, false
	}

	return e.value, true
}

// dropIfUnchanged 읽어 온 만료 항목이 그대로 있을 때만 지운다. 확인한 뒤 singleflight 로 새 값이
// 들어왔다면(만료 시각이 다르다) 그 값은 남긴다. 그렇지 않으면 방금 채운 값을 지워 외부 호출이
// 다시 몰린다.
func (c *Cache[V]) dropIfUnchanged(key string, seen entry[V]) {
	c.entries.DropIf(key, func(cur entry[V]) bool {
		return cur.exp.Equal(seen.exp)
	})
}
