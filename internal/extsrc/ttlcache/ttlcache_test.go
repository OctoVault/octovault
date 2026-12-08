package ttlcache

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCache_HitMissAndExpiry(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Minute, WithClock[string](func() time.Time { return now }))

	loads := 0
	load := func(context.Context) (string, error) {
		loads++

		return "v" + strconv.Itoa(loads), nil
	}

	v, err := c.Get(ctx, "k", load)
	require.NoError(t, err)
	require.Equal(t, "v1", v)

	v, _ = c.Get(ctx, "k", load)
	require.Equal(t, "v1", v, "cached within TTL")

	now = now.Add(61 * time.Second)
	v, _ = c.Get(ctx, "k", load)
	require.Equal(t, "v2", v, "reloaded after TTL")
}

func TestCache_ExpiredEntryIsDroppedOnLookup(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Minute, WithClock[string](func() time.Time { return now }))

	_, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "secret", nil })
	require.NoError(t, err)
	require.Equal(t, 1, c.Len())

	now = now.Add(2 * time.Minute)
	_, err = c.Get(ctx, "k", func(context.Context) (string, error) { return "", errors.New("gone") })
	require.Error(t, err)
	require.Equal(t, 0, c.Len(), "an expired value must not stay in memory")
}

func TestCache_ErrorsAreNotCached(t *testing.T) {

	ctx := context.Background()
	c := New[string](time.Minute)

	_, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "", errors.New("boom") })
	require.Error(t, err)

	v, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "ok", nil })
	require.NoError(t, err)
	require.Equal(t, "ok", v)
}

func TestCache_IsBoundedAndEvictsLeastRecentlyUsed(t *testing.T) {

	ctx := context.Background()
	c := New(time.Minute, WithMaxEntries[int](3))
	put := func(k string, v int) {
		_, err := c.Get(ctx, k, func(context.Context) (int, error) { return v, nil })
		require.NoError(t, err)
	}

	put("a", 1)
	put("b", 2)
	put("c", 3)
	put("a", -1) // 적중: a 가 가장 최근에 쓰인 항목이 된다
	put("d", 4)  // b 가 가장 오래 쓰이지 않았으므로 축출된다

	require.Equal(t, 3, c.Len())

	reloaded := false
	_, _ = c.Get(ctx, "b", func(context.Context) (int, error) { reloaded = true; return 2, nil })
	require.True(t, reloaded, "b must have been evicted")

	v, _ := c.Get(ctx, "a", func(context.Context) (int, error) { return -1, nil })
	require.Equal(t, 1, v, "a must have survived")
}

func TestCache_ConcurrentMissesLoadOnce(t *testing.T) {

	ctx := context.Background()
	c := New[string](time.Minute)

	var loads atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	const callers = 20
	results := make(chan error, callers)
	get := func() {
		v, err := c.Get(ctx, "k", func(context.Context) (string, error) {
			if loads.Add(1) == 1 {

				close(started)
			}

			<-release

			return "v", nil
		})
		if err == nil && v != "v" {

			err = errors.New("unexpected value " + v)
		}

		results <- err
	}

	// 결과가 타이밍과 무관하게 정해지는 이유: 첫 호출은 release 전까지 load 안에서 막혀 있다.
	// 나머지 호출은 (a) 그 진행 중인 호출에 합류하거나, (b) release 뒤에 도착하면 이미 저장된
	// 값을 lookup 또는 DoChan 안의 재확인에서 읽는다. 값은 진행 중인 호출이 끝나기 전에 저장되므로
	// 어느 경로든 load 는 다시 실행되지 않는다. 그래서 loads 는 항상 1 이다.
	go get()
	<-started
	var wg sync.WaitGroup
	for range callers - 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()

			get()
		}()
	}

	close(release)
	wg.Wait()
	for range callers {
		assert.NoError(t, <-results)
	}

	assert.Equal(t, int32(1), loads.Load())
}

// 처음 요청한 쪽이 취소돼도, 함께 기다리던 다른 호출자는 결과를 받아야 한다.
func TestCache_FirstCallerCancellationDoesNotFailOthers(t *testing.T) {

	c := New[string](time.Minute)

	started := make(chan struct{})
	release := make(chan struct{})
	load := func(ctx context.Context) (string, error) {
		close(started)
		select {
		case <-release:
			return "v", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstErr := make(chan error, 1)
	go func() {
		_, err := c.Get(firstCtx, "k", load)
		firstErr <- err
	}()
	<-started

	secondDone := make(chan error, 1)
	go func() {
		v, err := c.Get(context.Background(), "k", load)
		if err == nil && v != "v" {

			err = errors.New("unexpected value " + v)
		}

		secondDone <- err
	}()

	cancelFirst()
	require.ErrorIs(t, <-firstErr, context.Canceled, "the cancelled caller returns immediately")

	close(release)
	require.NoError(t, <-secondDone, "the other caller still gets the result")
}

// 기다리는 쪽 ctx 가 끝나면 load 가 끝나기를 기다리지 않고 바로 돌아간다.
func TestCache_WaiterReturnsWhenItsContextEnds(t *testing.T) {

	c := New[string](time.Minute)
	release := make(chan struct{})
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := c.Get(ctx, "k", func(context.Context) (string, error) {
		<-release

		return "v", nil
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestCache_LoadHasItsOwnTimeout(t *testing.T) {

	c := New(time.Minute, WithLoadTimeout[string](20*time.Millisecond))

	_, err := c.Get(context.Background(), "k", func(ctx context.Context) (string, error) {
		<-ctx.Done()

		return "", ctx.Err()
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// 만료 항목을 읽은 뒤 지우기 전에 새 값이 들어오면, 새 값은 지워지지 않아야 한다.
func TestCache_ExpiredDropKeepsFreshlyStoredValue(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Minute, WithClock[string](func() time.Time { return now }))

	_, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "old", nil })
	require.NoError(t, err)
	stale, ok := c.entries.Get("k")
	require.True(t, ok)

	// 만료 후 다른 호출이 새 값을 넣은 상황을 만든다.
	now = now.Add(2 * time.Minute)
	c.entries.Put("k", entry[string]{value: "fresh", exp: now.Add(time.Minute)})

	// 앞서 읽어 둔 만료 항목 기준으로 지우려 해도 새 값은 남아야 한다.
	c.dropIfUnchanged("k", stale)

	v, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "reloaded", nil })
	require.NoError(t, err)
	require.Equal(t, "fresh", v)
}

func TestCache_EvictHookCountsEvictions(t *testing.T) {

	ctx := context.Background()
	evicted := 0
	c := New(time.Minute, WithMaxEntries[int](3), WithEvictHook[int](func(n int) { evicted += n }))

	for i := range 5 {
		_, err := c.Get(ctx, strconv.Itoa(i), func(context.Context) (int, error) { return i, nil })
		require.NoError(t, err)
	}

	require.Equal(t, 3, c.Len())
	require.Equal(t, 2, evicted)
}

// 조회 중 panic 은 프로세스를 죽이지 않고 호출자에게 에러로 돌아와야 한다.
func TestCache_LoadPanicBecomesError(t *testing.T) {

	c := New[string](time.Minute)

	_, err := c.Get(context.Background(), "k", func(context.Context) (string, error) {
		panic("boom")
	})
	require.ErrorContains(t, err, "lookup panicked: boom")
	require.Equal(t, 0, c.Len())
}

// 호출자 ctx 가 이미 끝났으면 새 조회를 시작하지 않는다.
func TestCache_DoneContextDoesNotStartLoad(t *testing.T) {

	c := New[string](time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	called := false
	_, err := c.Get(ctx, "k", func(context.Context) (string, error) {
		called = true

		return "v", nil
	})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, called)
}

// 이미 만료된 항목이 밀려난 것은 용량 부족이 아니므로 세지 않는다.
func TestCache_EvictHookIgnoresExpiredEntries(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	evicted := 0
	c := New(time.Minute,
		WithMaxEntries[int](1),
		WithClock[int](func() time.Time { return now }),
		WithEvictHook[int](func(n int) { evicted += n }))

	_, err := c.Get(ctx, "old", func(context.Context) (int, error) { return 1, nil })
	require.NoError(t, err)

	now = now.Add(2 * time.Minute) // old 는 만료됐다
	_, err = c.Get(ctx, "new", func(context.Context) (int, error) { return 2, nil })
	require.NoError(t, err)
	require.Equal(t, 0, evicted, "an expired entry pushed out is not a capacity eviction")

	_, err = c.Get(ctx, "newer", func(context.Context) (int, error) { return 3, nil })
	require.NoError(t, err)
	require.Equal(t, 1, evicted, "a still-valid entry pushed out is")
}

// eviction 훅에서 난 panic 도 프로세스를 죽이지 않고 에러로 돌아와야 한다.
func TestCache_EvictHookPanicBecomesError(t *testing.T) {

	ctx := context.Background()
	c := New(time.Minute, WithMaxEntries[int](1), WithEvictHook[int](func(int) { panic("hook boom") }))

	_, err := c.Get(ctx, "a", func(context.Context) (int, error) { return 1, nil })
	require.NoError(t, err)

	_, err = c.Get(ctx, "b", func(context.Context) (int, error) { return 2, nil })
	require.ErrorContains(t, err, "lookup panicked: hook boom")
}

func TestDelete(t *testing.T) {

	c := New[int](time.Minute)
	loads := 0
	load := func(context.Context) (int, error) {

		loads++

		return loads, nil
	}

	v, err := c.Get(context.Background(), "k", load)
	require.NoError(t, err)
	require.Equal(t, 1, v)

	c.Delete("k")
	c.Delete("missing")

	v, err = c.Get(context.Background(), "k", load)
	require.NoError(t, err)
	require.Equal(t, 2, v)
}

// Delete 전에 시작한 load 는 같은 틀린 값을 읽었을 수 있다. 그 결과는 저장하지 않고, Delete 뒤의 Get 은
// 그 load 에 합류하지 않고 새로 읽는다.
func TestDelete_InvalidatesInFlightLoad(t *testing.T) {

	c := New[string](time.Minute)
	ctx := context.Background()

	started, release := make(chan struct{}), make(chan struct{})
	staleDone := make(chan string, 1)
	go func() {

		v, _ := c.Get(ctx, "k", func(context.Context) (string, error) {

			close(started)
			<-release

			return "stale", nil
		})
		staleDone <- v
	}()
	<-started

	c.Delete("k")

	v, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "fresh", nil })
	require.NoError(t, err)
	assert.Equal(t, "fresh", v, "a Get after Delete must not join the earlier load")

	close(release)
	assert.Equal(t, "stale", <-staleDone, "callers already waiting still get their result")

	v, err = c.Get(ctx, "k", func(context.Context) (string, error) { return "reloaded", nil })
	require.NoError(t, err)
	assert.Equal(t, "fresh", v, "the earlier load must not overwrite the value read after Delete")
	assert.Equal(t, 1, c.Len())
}

// Delete 가 없으면 load 결과는 평소대로 저장되고, 진행 중 기록도 남지 않는다.
func TestCache_FlightsAreForgottenAfterLoad(t *testing.T) {

	c := New[string](time.Minute)
	_, err := c.Get(context.Background(), "k", func(context.Context) (string, error) { return "v", nil })
	require.NoError(t, err)

	c.mu.Lock()
	defer c.mu.Unlock()
	assert.Empty(t, c.flights)
}
