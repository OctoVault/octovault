// Package lru 크기 제한이 있는 스레드 안전 LRU 캐시.
package lru

import (
	"container/list"
	"sync"
)

// DefaultEntries 기본 최대 항목 수.
const DefaultEntries = 1024

// Cache 크기 제한이 있는 스레드 안전 LRU.
// MaxConcurrentReconciles > 1 이면 여러 reconcile 이 동시에 접근하므로 락이 필요하다.
//
// 항목 수 상한은 늘 있다. 값의 크기가 크게 다르면(작은 설정 파일과 1MB 파일) 항목 수만으로는 메모리를 정할 수 없으므로
// WithMaxCost 로 항목 비용의 합에도 상한을 둔다. 둘 중 하나라도 넘으면 가장 오래 쓰지 않은 항목부터 밀어낸다.
type Cache[V any] struct {
	mu      sync.Mutex
	max     int
	maxCost int64                       // 0 이면 비용 상한이 없다
	costOf  func(key string, v V) int64 // maxCost 가 있을 때만 쓴다
	cost    int64                       // 지금 항목들의 비용 합
	entries map[string]*list.Element
	order   *list.List // front = 가장 최근 사용
}

type record[V any] struct {
	key   string
	value V
	cost  int64
}

// Option New 의 선택 설정.
type Option[V any] func(*Cache[V])

// WithMaxCost 항목 비용의 합을 maxCost 이하로 지킨다. 비용은 cost(key, value) 이고, 값을 넣을 때 한 번 계산한다.
// 혼자서 maxCost 를 넘는 값은 넣지 않는다. 넣으면 다른 항목을 모두 밀어내고도 상한을 넘는다. maxCost 가 0 이하면
// 비용 상한을 두지 않는다.
func WithMaxCost[V any](maxCost int64, cost func(key string, v V) int64) Option[V] {

	return func(c *Cache[V]) {
		if maxCost > 0 && cost != nil {

			c.maxCost, c.costOf = maxCost, cost
		}
	}
}

// New max 가 0 이하면 DefaultEntries.
func New[V any](max int, opts ...Option[V]) *Cache[V] {
	if max <= 0 {

		max = DefaultEntries
	}

	// max 는 상한일 뿐이다. map 을 그 크기로 미리 잡으면 큰 값을 설정했을 때 시작하자마자 메모리를 다 쓴다.
	c := &Cache[V]{
		max:     max,
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}
	for _, opt := range opts {

		opt(c)
	}

	return c
}

func (c *Cache[V]) Get(key string) (V, bool) {
	var zero V
	if c == nil {

		return zero, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok {

		return zero, false
	}

	c.order.MoveToFront(el)

	return el.Value.(*record[V]).value, true
}

// Put 값을 넣는다. 크기를 넘어 밀려난 값들을 반환한다. 호출자는 이를 보고 지표를 남기거나
// (예: 아직 유효했던 값만 세기) 무시할 수 있다. 같은 키의 이전 값은 새 값이 대신한 것이라 밀려난 값이 아니다.
//
// 혼자서 비용 상한을 넘는 값은 넣지 않고, 같은 키의 이전 값도 지운다. 새 값이 이미 그 값을 대신했으므로 남겨 두면
// 낡은 값을 돌려준다.
func (c *Cache[V]) Put(key string, value V) []V {
	if c == nil {

		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var cost int64
	if c.costOf != nil {

		cost = c.costOf(key, value)
	}

	el, exists := c.entries[key]
	if c.maxCost > 0 && cost > c.maxCost {
		if exists {

			c.remove(el)
		}

		return nil
	}

	if exists {

		rec := el.Value.(*record[V])
		c.cost += cost - rec.cost
		rec.value, rec.cost = value, cost
		c.order.MoveToFront(el)
	} else {

		c.entries[key] = c.order.PushFront(&record[V]{key: key, value: value, cost: cost})
		c.cost += cost
	}

	// 방금 넣은 값은 맨 앞에 있고 혼자서는 두 상한 안에 들므로 밀려나지 않는다.
	var evicted []V
	for c.order.Len() > c.max || (c.maxCost > 0 && c.cost > c.maxCost) {

		oldest := c.order.Back()
		if oldest == nil {

			break
		}

		evicted = append(evicted, c.remove(oldest).value)
	}

	return evicted
}

// remove el 을 지우고 그 비용을 뺀다. c.mu 를 쥔 채로 부른다.
func (c *Cache[V]) remove(el *list.Element) *record[V] {

	rec := el.Value.(*record[V])
	c.order.Remove(el)
	delete(c.entries, rec.key)
	c.cost -= rec.cost

	return rec
}

func (c *Cache[V]) Drop(key string) {
	if c == nil {

		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok {

		return
	}

	c.remove(el)
}

// DropIf key 의 현재 값이 pred 를 만족할 때만 지운다. 확인과 삭제를 한 락 안에서 하므로,
// 값을 읽은 뒤 다른 고루틴이 새 값을 넣었다면 그 새 값은 지우지 않는다. 지웠으면 true.
func (c *Cache[V]) DropIf(key string, pred func(V) bool) bool {
	if c == nil {

		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok || !pred(el.Value.(*record[V]).value) {

		return false
	}

	c.remove(el)

	return true
}

// DropWhere pred 를 만족하는 항목을 모두 지운다. 지운 수를 돌려준다. 항목 수만큼 걸리므로 주기적인 정리에만 쓴다.
func (c *Cache[V]) DropWhere(pred func(V) bool) int {
	if c == nil {

		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	n := 0
	for el := c.order.Front(); el != nil; {

		next := el.Next()
		if pred(el.Value.(*record[V]).value) {

			c.remove(el)
			n++
		}
		el = next
	}

	return n
}

// Len 현재 항목 수.
func (c *Cache[V]) Len() int {
	if c == nil {

		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.order.Len()
}

// Cost 현재 항목들의 비용 합. WithMaxCost 를 쓰지 않았으면 0 이다.
func (c *Cache[V]) Cost() int64 {
	if c == nil {

		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.cost
}
