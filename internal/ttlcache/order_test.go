package ttlcache

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingLoad started 를 닫고 release 가 닫힐 때까지 기다린 뒤 v 를 돌려주는 load.
func blockingLoad(v string, started, release chan struct{}) LoadFunc[string] {
	return func(context.Context) (string, time.Duration, error) {

		close(started)
		<-release

		return v, time.Minute, nil
	}
}

// Reload 는 "지금 다시 읽기"다. 부르기 전에 시작한 refresh-ahead 는 Reload 를 부르게 한 낡은 값을 다시 읽었을 수
// 있으므로 거기 합류하지 않는다. 그 refresh-ahead 가 늦게 끝나도 Reload 의 결과를 덮어쓰지 않는다.
// (NCP: 시크릿을 지우고 다시 만들어 ID 가 바뀌면 이름 맵을 Reload 한다. 합류하면 옛 ID 를 받고 다시 실패한다.)
func TestReload_DoesNotJoinARefreshThatStartedBefore(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v-old", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(30 * time.Second)
	started, release := make(chan struct{}), make(chan struct{})
	v, _, err := c.Fetch(ctx, "k", blockingLoad("v-refresh-started-before", started, release))
	require.NoError(t, err)
	require.Equal(t, "v-old", v)
	<-started

	// Reload 가 refresh 에 합류하면 release 전까지 돌아오지 않는다. 기다리지 않고 실패하게 기한을 둔다.
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var reloads atomic.Int32
	v, err = c.Reload(rctx, "k", func(context.Context) (string, error) {
		reloads.Add(1)
		return "v-new", nil
	})
	require.NoError(t, err)
	assert.Equal(t, "v-new", v)
	assert.EqualValues(t, 1, reloads.Load(), "Reload reads even while a refresh is running")

	close(release)
	waitIdle(t, c)

	v, _, err = c.Fetch(ctx, "k", fixed(&loads, "unused", time.Minute, nil))
	require.NoError(t, err)
	assert.Equal(t, "v-new", v, "the refresh that started earlier does not overwrite the Reload")
}

// 먼저 시작한 load 의 결과는 나중에 시작한 load 가 저장한 결과를 대신하지 못한다. 끝난 순서가 아니라 시작한 순서다.
func TestFetch_EarlierLoadDoesNotOverwriteALaterOne(t *testing.T) {

	ctx := context.Background()
	c := New[string](time.Minute)

	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan string)
	go func() {

		v, _, _ := c.Fetch(ctx, "k", blockingLoad("v-early", started, release))
		done <- v
	}()
	<-started

	v, err := c.Reload(ctx, "k", func(context.Context) (string, error) { return "v-late", nil })
	require.NoError(t, err)
	require.Equal(t, "v-late", v)

	close(release)
	assert.Equal(t, "v-early", <-done, "callers already waiting still get their result")

	var loads atomic.Int32
	v, _, err = c.Fetch(ctx, "k", fixed(&loads, "unused", time.Minute, nil))
	require.NoError(t, err)
	assert.Equal(t, "v-late", v)
	assert.Zero(t, loads.Load())
}

// 다시 조회하지 않는 키도 만료되면 메모리에서 지운다. 조회할 때만 지우면 참조가 사라진 복호화된 값이 크기 한도에 밀려날
// 때까지(사실상 프로세스가 살아 있는 동안) 남는다.
func TestSweep_DropsExpiredEntriesThatAreNeverReadAgain(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	evicted := 0
	c := New(time.Minute, WithClock[string](clk.Now), WithEvictHook[string](func(n int) { evicted += n }))

	var loads atomic.Int32
	for _, k := range []string{"gone", "kept"} {

		_, _, err := c.Fetch(ctx, k, fixed(&loads, "secret", time.Minute, nil))
		require.NoError(t, err)
	}

	clk.Add(40 * time.Second)
	_, err := c.Reload(ctx, "kept", func(context.Context) (string, error) { return "secret", nil })
	require.NoError(t, err)

	clk.Add(30 * time.Second)
	c.sweep()

	assert.Equal(t, 1, c.Len(), "only the entry that has not expired is left")
	_, ok := c.entries.Get("gone")
	assert.False(t, ok)
	assert.Zero(t, evicted, "expiry is not an eviction for lack of room")
}

// Start 는 ctx 가 끝날 때까지 주기적으로 쓸고, 끝나면 돌아온다.
func TestStart_SweepsUntilTheContextEnds(t *testing.T) {

	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now))
	c.sweepEvery = time.Millisecond

	var loads atomic.Int32
	_, _, err := c.Fetch(context.Background(), "k", fixed(&loads, "secret", time.Minute, nil))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- c.Start(ctx) }()

	clk.Add(time.Minute)
	require.Eventually(t, func() bool { return c.Len() == 0 }, 5*time.Second, time.Millisecond)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after the context ended")
	}
}

func TestNew_SweepInterval(t *testing.T) {

	for ttl, want := range map[time.Duration]time.Duration{
		time.Second:      minSweepInterval,
		time.Minute:      15 * time.Second,
		10 * time.Minute: maxSweepInterval,
	} {
		assert.Equal(t, want, New[string](ttl).sweepEvery, ttl)
	}
}
