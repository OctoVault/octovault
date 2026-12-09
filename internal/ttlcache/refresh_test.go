package ttlcache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clock 테스트용 시계. 뒤에서 다시 읽는 고루틴도 읽으므로 잠근다.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *clock) Add(d time.Duration) {

	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// fixed 기간 ttl 로 v 를 돌려주는 LoadFunc. 부를 때마다 n 을 센다.
func fixed(n *atomic.Int32, v string, ttl time.Duration, err error) LoadFunc[string] {
	return func(context.Context) (string, time.Duration, error) {
		n.Add(1)

		return v, ttl, err
	}
}

// 저장한 지 refresh-ahead 기간이 지나면 기다리지 않고 지금 값을 돌려주고, 뒤에서 다시 읽어 바꾼다.
func TestRefreshAhead_ServesTheValueAndReloadsInBackground(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(30 * time.Second)
	release := make(chan struct{})
	slow := func(context.Context) (string, time.Duration, error) {
		loads.Add(1)
		<-release

		return "v2", time.Minute, nil
	}
	v, exp, err := c.Fetch(ctx, "k", slow)
	require.NoError(t, err)
	assert.Equal(t, "v1", v, "the caller does not wait for the refresh")
	assert.Equal(t, clk.Now().Add(30*time.Second), exp)

	// 다시 읽는 동안의 조회는 새로 다시 읽지 않는다.
	v, _, _ = c.Fetch(ctx, "k", slow)
	assert.Equal(t, "v1", v)

	close(release)
	require.Eventually(t, func() bool {
		v, _, _ := c.Fetch(ctx, "k", fixed(&loads, "unused", time.Minute, nil))
		return v == "v2"
	}, 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 2, loads.Load(), "one background reload")
}

// 뒤에서 다시 읽기가 실패하면 있던 값을 두고, 그 실패의 기간이 지날 때까지 다시 시도하지 않는다.
func TestRefreshAhead_FailedReloadKeepsTheValue(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(30 * time.Second)
	failing := fixed(&loads, "", 10*time.Second, errors.New("list failed"))
	v, _, err := c.Fetch(ctx, "k", failing)
	require.NoError(t, err)
	assert.Equal(t, "v1", v)
	require.Eventually(t, func() bool { return loads.Load() == 2 }, 5*time.Second, 10*time.Millisecond)
	waitIdle(t, c)

	clk.Add(5 * time.Second)
	v, _, err = c.Fetch(ctx, "k", failing)
	require.NoError(t, err)
	assert.Equal(t, "v1", v, "the failed refresh kept the value")
	waitIdle(t, c)
	assert.EqualValues(t, 2, loads.Load(), "not retried within the failure's TTL")

	clk.Add(5 * time.Second)
	_, _, _ = c.Fetch(ctx, "k", failing)
	require.Eventually(t, func() bool { return loads.Load() == 3 }, 5*time.Second, 10*time.Millisecond)
}

// 실패한 다시 읽기는 그 load 가 실패에 준 기간이 지나야 다시 시도한다. 그 전의 조회가 다시 읽기를 시작했는지는
// 같은 키의 Reload 로 확인한다. Reload 는 진행 중인 다시 읽기에 합류하므로, 다시 읽기가 (막혀) 진행 중이면 자기 load 를
// 부르지 못한다. 시간 창으로 "일어나지 않음"을 기다리지 않는다.
func TestRefreshAhead_FailedReloadIsRetriedAfterItsTTL(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	// Fetch 가 refresh-ahead 로 시작하는 것과 같은 다시 읽기를 직접 돌려, 저장(settle)까지 끝난 뒤에 이어 간다.
	clk.Add(30 * time.Second)
	res := <-c.flight(ctx, "k", refreshDue, fixed(&loads, "", 10*time.Second, errors.New("list failed")))
	require.ErrorContains(t, res.Err, "list failed")

	// 실패의 기간(10s) 안: 조회는 있던 값을 돌려주고 다시 읽기를 시작하지 않는다. 잘못 시작했다면 그 load 는 release
	// 전까지 끝나지 않으므로 뒤이은 Reload 가 그 load 에 합류해 probe 를 부르지 못한다.
	clk.Add(5 * time.Second)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	blocked := func(context.Context) (string, time.Duration, error) {
		<-release

		return "", 10 * time.Second, errors.New("list failed")
	}
	v, _, err := c.Fetch(ctx, "k", blocked)
	require.NoError(t, err)
	assert.Equal(t, "v1", v)

	errProbe := errors.New("probe")
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err = c.Reload(probeCtx, "k", func(context.Context) (string, error) { return "", errProbe })
	require.ErrorIs(t, err, errProbe, "no refresh may start within the failed reload's TTL")

	// 기간이 지나면 다음 조회가 다시 읽기를 시작한다.
	clk.Add(5 * time.Second)
	started := make(chan struct{}, 1)
	v, _, err = c.Fetch(ctx, "k", func(context.Context) (string, time.Duration, error) {
		started <- struct{}{}

		return "v2", time.Minute, nil
	})
	require.NoError(t, err)
	assert.Equal(t, "v1", v)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh must be retried once the failed reload's TTL has passed")
	}
}

// 다시 읽기가 계속 실패해도 TTL 이 지나면 값은 지워지고, 다음 조회는 기다려서 새로 읽는다.
func TestRefreshAhead_TTLStillDropsTheValue(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(time.Minute)
	_, _, err = c.Fetch(ctx, "k", fixed(&loads, "", 0, errors.New("list failed")))
	require.ErrorContains(t, err, "list failed", "an expired value is not served")
	assert.Equal(t, 0, c.Len())
}

// refresh-ahead 를 켜지 않은 캐시는 만료 전에 다시 읽지 않는다.
func TestRefreshAhead_OffByDefault(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(59 * time.Second)
	_, _, _ = c.Fetch(ctx, "k", fixed(&loads, "v2", time.Minute, nil))
	waitIdle(t, c)
	assert.EqualValues(t, 1, loads.Load())
}

// 앞선 다시 읽기가 이미 값을 바꿨으면, 그 전에 낡은 값을 본 조회가 시작한 다시 읽기는 읽지 않는다. 다시 읽기가
// 끝나는 것과 조회가 낡은 값을 본 것이 엇갈리면 같은 값을 연달아 두 번 읽는다.
func TestRefreshAhead_SkipsWhenAlreadyRefreshed(t *testing.T) {

	ctx := context.Background()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	c := New(time.Minute, WithClock[string](clk.Now), WithRefreshAhead[string](30*time.Second))

	var loads atomic.Int32
	_, _, err := c.Fetch(ctx, "k", fixed(&loads, "v1", time.Minute, nil))
	require.NoError(t, err)

	clk.Add(30 * time.Second)
	_, err = c.Reload(ctx, "k", func(context.Context) (string, error) { return "v2", nil })
	require.NoError(t, err)

	// 다시 읽기 전에 v1 을 본 조회가 시작한 다시 읽기.
	res := <-c.flight(ctx, "k", refreshDue, fixed(&loads, "v3", time.Minute, nil))
	require.NoError(t, res.Err)
	assert.EqualValues(t, 1, loads.Load(), "the entry is no longer due")
	v, _, _ := c.Fetch(ctx, "k", fixed(&loads, "unused", time.Minute, nil))
	assert.Equal(t, "v2", v)
}

// waitIdle 키 "k" 를 뒤에서 다시 읽는 load 가 끝날 때까지 기다린다.
func waitIdle(t *testing.T, c *Cache[string]) {
	t.Helper()

	// 진행 중인 다시 읽기가 있으면 합류해 끝나기를 기다린다. 없으면 아무것도 하지 않는 함수가 돈다.
	select {
	case <-c.refreshes.DoChan("k", func() (any, error) { return nil, nil }):
	case <-time.After(5 * time.Second):
		t.Fatal("the background reload did not finish")
	}
}

// 빈 자리 채우기와 refresh-ahead 는 키가 무엇이든 서로의 load 에 합류하지 않는다. 한 singleflight 그룹에서 키 앞에
// 표시를 붙여 종류를 나누면, 그 표시로 시작하는 키(키에는 NUL 도 들어간다)의 load 가 다른 키의 다른 종류 load 에
// 합류해 그 값을 받거나, 그 load 가 끝날 때까지 자기 키를 읽지 않는다.
func TestFlight_KindsNeverJoinEachOther(t *testing.T) {

	const due = "k"

	// marked 한 그룹에서 refresh-ahead 의 키로 쓰던 형태 그대로인 키.
	marked := "\x00refresh\x00" + due

	tests := []struct {
		name      string
		first     flightKind
		firstKey  string
		second    flightKind
		secondKey string
	}{
		{name: "a fill does not join a refresh-ahead", first: refreshDue, firstKey: due, second: loadMissing,
			secondKey: marked},
		{name: "a refresh-ahead does not join a fill", first: loadMissing, firstKey: marked, second: refreshDue,
			secondKey: due},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			ctx := context.Background()
			c := New[string](time.Minute)

			release := make(chan struct{})
			blocked := func(context.Context) (string, time.Duration, error) {
				<-release

				return tt.firstKey, time.Minute, nil
			}
			first := c.flight(ctx, tt.firstKey, tt.first, blocked)

			var loads atomic.Int32
			second := c.flight(ctx, tt.secondKey, tt.second, fixed(&loads, tt.secondKey, time.Minute, nil))
			select {
			case res := <-second:
				require.NoError(t, res.Err)
				r, _ := res.Val.(result[string])
				assert.Equal(t, tt.secondKey, r.value, "the value of its own key")
			case <-time.After(2 * time.Second):
				t.Fatal("joined the load of another key")
			}
			assert.EqualValues(t, 1, loads.Load(), "its own load ran")

			close(release)
			<-first
		})
	}
}
