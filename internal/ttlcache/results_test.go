package ttlcache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 결과마다 캐시할 기간이 다르다. 실패도 load 가 기간을 주면 그동안 load 없이 같은 에러를 돌려준다.
func TestFetch_CachesEachResultForItsOwnTTL(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Hour, WithClock[string](func() time.Time { return now }))
	boom := errors.New("boom")

	loads := 0
	load := func(v string, ttl time.Duration, err error) LoadFunc[string] {
		return func(context.Context) (string, time.Duration, error) {
			loads++

			return v, ttl, err
		}
	}

	_, _, err := c.Fetch(ctx, "k", load("", 10*time.Second, boom))
	require.ErrorIs(t, err, boom)

	now = now.Add(9 * time.Second)
	_, _, err = c.Fetch(ctx, "k", load("unused", time.Minute, nil))
	require.ErrorIs(t, err, boom, "a failure is cached for its own TTL")
	require.Equal(t, 1, loads)

	now = now.Add(time.Second)
	v, _, err := c.Fetch(ctx, "k", load("ok", time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, "ok", v)
	require.Equal(t, 2, loads)

	now = now.Add(59 * time.Second)
	v, _, _ = c.Fetch(ctx, "k", load("unused", time.Minute, nil))
	require.Equal(t, "ok", v, "the success is cached for its TTL, not the cache's")
	require.Equal(t, 2, loads)

	now = now.Add(time.Second)
	_, _, _ = c.Fetch(ctx, "k", load("again", time.Minute, nil))
	require.Equal(t, 3, loads)
}

// 기간이 0 이하인 결과는 캐시하지 않는다.
func TestFetch_ZeroTTLIsNotCached(t *testing.T) {

	ctx := context.Background()
	c := New[string](time.Hour)

	loads := 0
	load := func(context.Context) (string, time.Duration, error) {
		loads++

		return "v", 0, errors.New("rate limited")
	}

	for range 3 {
		_, exp, err := c.Fetch(ctx, "k", load)
		require.Error(t, err)
		require.True(t, exp.IsZero(), "an uncached result has no expiry")
	}
	require.Equal(t, 3, loads)
	require.Equal(t, 0, c.Len())
}

// Fetch 는 결과가 캐시에서 만료되는 시각을 돌려준다. 캐시에서 꺼낸 결과도 처음 저장한 만료 시각이다. 호출자는 이것으로
// 다시 시도할 때까지의 시간을 지금 기준으로 다시 계산한다.
func TestFetch_ReturnsTheExpiry(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Hour, WithClock[string](func() time.Time { return now }))
	load := func(context.Context) (string, time.Duration, error) { return "", time.Minute, errors.New("transient") }

	_, exp, err := c.Fetch(ctx, "k", load)
	require.Error(t, err)
	want := now.Add(time.Minute)
	require.Equal(t, want, exp)

	now = now.Add(40 * time.Second)
	_, exp, err = c.Fetch(ctx, "k", load)
	require.Error(t, err)
	require.Equal(t, want, exp)
	require.Equal(t, 20*time.Second, exp.Sub(now))
}

// 캐시한 실패도 만료되면 지운다.
func TestFetch_ExpiredFailureIsDropped(t *testing.T) {

	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	c := New(time.Hour, WithClock[string](func() time.Time { return now }))

	_, _, err := c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		return "", time.Minute, errors.New("denied")
	})
	require.Error(t, err)
	require.Equal(t, 1, c.Len())

	now = now.Add(time.Minute)
	_, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		return "", 0, errors.New("still denied")
	})
	require.ErrorContains(t, err, "still denied")
	require.Equal(t, 0, c.Len())
}

// WithRevalidate 가 거절한 결과는 만료 전이라도 쓰지 않고 다시 읽는다. 다시 읽은 결과를 캐시하지 않으면 거절한 항목도
// 지운다. 남겨 두면 거절할 이유가 사라진 뒤 그 낡은 결과를 다시 쓴다.
func TestWithRevalidate_RejectedResultIsReplaced(t *testing.T) {

	ctx := context.Background()
	var distrust bool
	c := New(time.Hour, WithRevalidate(func(v string, err error) bool { return distrust && err == nil }))

	v, _, err := c.Fetch(ctx, "k",
		func(context.Context) (string, time.Duration, error) { return "trusted", time.Hour, nil })
	require.NoError(t, err)
	require.Equal(t, "trusted", v)

	distrust = true
	_, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		return "", 0, errors.New("refused")
	})
	require.ErrorContains(t, err, "refused", "the rejected result is not used")

	distrust = false
	v, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) { return "fresh", time.Hour, nil })
	require.NoError(t, err)
	assert.Equal(t, "fresh", v, "the uncached result removed the rejected entry")

	// 거절한 결과는 캐시한 실패로도 대신할 수 있다.
	distrust = true
	_, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		return "", time.Hour, errors.New("denied")
	})
	require.ErrorContains(t, err, "denied")
	_, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		return "", 0, errors.New("must not load")
	})
	require.ErrorContains(t, err, "denied", "a cached failure is not revalidated by this predicate")
}

// WithLookupHook 은 캐시를 볼 때마다 hit 여부를 알린다.
func TestWithLookupHook_ReportsHitsAndMisses(t *testing.T) {

	ctx := context.Background()
	var hits, misses int
	c := New(time.Hour, WithLookupHook[string](func(hit bool) {
		if hit {

			hits++
			return
		}

		misses++
	}))
	load := func(context.Context) (string, error) { return "v", nil }

	_, _ = c.Get(ctx, "k", load)
	_, _ = c.Get(ctx, "k", load)
	_, _, _ = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) { return "v", time.Hour, nil })
	assert.Equal(t, 2, hits)
	assert.Equal(t, 1, misses)
}

// Delete 는 진행 중인 Fetch 의 결과도 저장하지 않게 한다. 실패를 캐시하는 load 도 마찬가지다.
func TestFetch_DeletedWhileLoadingIsNotStored(t *testing.T) {

	c := New[string](time.Hour)
	ctx := context.Background()
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() {

		_, _, err := c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
			close(started)
			<-release
			return "", time.Hour, errors.New("stale failure")
		})
		done <- err
	}()

	<-started
	c.Delete("k")
	close(release)
	require.Error(t, <-done)
	assert.Equal(t, 0, c.Len())
}
