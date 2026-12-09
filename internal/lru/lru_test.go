package lru

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLRU_EvictsOldestBeyondCapacity(t *testing.T) {

	c := New[string](2)
	c.Put("a", "1")
	c.Put("b", "2")
	c.Put("c", "3")

	_, ok := c.Get("a")
	require.False(t, ok, "가장 오래된 항목이 축출돼야 한다")

	for _, k := range []string{"b", "c"} {
		_, ok := c.Get(k)
		require.True(t, ok, fmt.Sprintf("%s 는 남아있어야 한다", k))
	}
}

func TestLRU_DropIf(t *testing.T) {

	c := New[int](4)
	c.Put("a", 1)

	require.False(t, c.DropIf("a", func(v int) bool { return v == 2 }), "a different value must be kept")
	_, ok := c.Get("a")
	require.True(t, ok)

	require.True(t, c.DropIf("a", func(v int) bool { return v == 1 }))
	_, ok = c.Get("a")
	require.False(t, ok)

	require.False(t, c.DropIf("missing", func(int) bool { return true }))
}

func TestLRU_PutReportsEvictions(t *testing.T) {

	c := New[int](2)
	require.Empty(t, c.Put("a", 1))
	require.Empty(t, c.Put("b", 2))
	require.Empty(t, c.Put("a", 3), "updating an existing key evicts nothing")
	require.Equal(t, []int{2}, c.Put("c", 4), "b is the least recently used")
}

func TestLRU_MaxCostEvictsLeastRecentlyUsed(t *testing.T) {

	c := New[string](10, WithMaxCost(5, func(_ string, v string) int64 { return int64(len(v)) }))
	require.Empty(t, c.Put("a", "12"))
	require.Empty(t, c.Put("b", "12"))
	require.Equal(t, int64(4), c.Cost())

	_, ok := c.Get("a")
	require.True(t, ok)
	require.Equal(t, []string{"12"}, c.Put("c", "123"), "b is the least recently used")
	require.Equal(t, int64(5), c.Cost())

	require.Equal(t, []string{"12"}, c.Put("c", "1234"), "a larger value for the same key pushes out a")
	require.Equal(t, int64(4), c.Cost())
	require.Equal(t, 1, c.Len())

	c.Drop("c")
	require.Zero(t, c.Cost())
}

// 혼자서 한도를 넘는 값은 넣지 않는다. 넣으면 다른 항목을 모두 밀어내고도 한도를 넘는다. 같은 키의 이전 값은 새 값이
// 대신했으므로 지운다(304 에 낡은 값을 돌려주지 않는다).
func TestLRU_RejectsValueOverMaxCost(t *testing.T) {

	c := New[string](10, WithMaxCost(5, func(_ string, v string) int64 { return int64(len(v)) }))
	c.Put("a", "1")
	c.Put("b", "22")

	require.Empty(t, c.Put("b", "666666"))
	_, ok := c.Get("b")
	require.False(t, ok, "the replaced value is gone")
	_, ok = c.Get("a")
	require.True(t, ok, "other entries are kept")
	require.Equal(t, int64(1), c.Cost())
}

func TestLRU_DropIfReleasesCost(t *testing.T) {

	c := New[string](10, WithMaxCost(5, func(_ string, v string) int64 { return int64(len(v)) }))
	c.Put("a", "123")
	require.True(t, c.DropIf("a", func(string) bool { return true }))
	require.Zero(t, c.Cost())
}

func TestDropWhere(t *testing.T) {

	c := New[int](10, WithMaxCost[int](100, func(_ string, v int) int64 { return int64(v) }))
	for i, k := range []string{"a", "b", "c", "d"} {

		c.Put(k, i+1)
	}

	require.Equal(t, 2, c.DropWhere(func(v int) bool { return v%2 == 0 }))
	require.Equal(t, 2, c.Len())
	require.EqualValues(t, 1+3, c.Cost())
	_, ok := c.Get("b")
	require.False(t, ok)
	_, ok = c.Get("c")
	require.True(t, ok)

	var nilCache *Cache[int]
	require.Zero(t, nilCache.DropWhere(func(int) bool { return true }))
}
