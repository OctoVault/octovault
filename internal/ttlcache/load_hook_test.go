package ttlcache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadRecord WithLoadHook 이 받은 것.
type loadRecord struct {
	elapsed time.Duration
	err     error
}

func recordLoads() (func(time.Duration, error), func() []loadRecord) {

	var mu sync.Mutex
	var got []loadRecord

	return func(elapsed time.Duration, err error) {

			mu.Lock()
			defer mu.Unlock()
			got = append(got, loadRecord{elapsed, err})
		}, func() []loadRecord {

			mu.Lock()
			defer mu.Unlock()

			return append([]loadRecord(nil), got...)
		}
}

// load 훅은 load 를 실행할 때마다 한 번, 걸린 시간과 결과로 불린다. 캐시한 결과를 돌려준 조회는 load 가 없으므로
// 부르지 않는다. 실패는 캐시하지 않으므로(Get) 다음 조회가 다시 load 한다.
func TestWithLoadHook_CalledOncePerLoad(t *testing.T) {

	ctx := context.Background()
	hook, loads := recordLoads()
	c := New(time.Minute, WithLoadHook[string](hook))
	boom := errors.New("boom")

	_, err := c.Get(ctx, "bad", func(context.Context) (string, error) { return "", boom })
	require.ErrorIs(t, err, boom)
	_, err = c.Get(ctx, "bad", func(context.Context) (string, error) { return "", boom })
	require.ErrorIs(t, err, boom)

	slow := func(context.Context) (string, error) {

		time.Sleep(20 * time.Millisecond)

		return "v", nil
	}
	_, err = c.Get(ctx, "good", slow)
	require.NoError(t, err)
	_, err = c.Get(ctx, "good", slow)
	require.NoError(t, err)

	got := loads()
	require.Len(t, got, 3, "two failed loads and one successful load; the cache hit is not a load")
	assert.ErrorIs(t, got[0].err, boom)
	assert.ErrorIs(t, got[1].err, boom)
	assert.NoError(t, got[2].err)
	assert.GreaterOrEqual(t, got[2].elapsed, 20*time.Millisecond)
}

// Reload 와 Fetch 가 캐시한 실패도 같은 규칙이다. 다시 읽으면 load 이고, 캐시한 실패를 돌려준 것은 load 가 아니다.
func TestWithLoadHook_ReloadAndCachedFailures(t *testing.T) {

	ctx := context.Background()
	hook, loads := recordLoads()
	c := New(time.Minute, WithLoadHook[string](hook))
	boom := errors.New("boom")

	failFor := func(context.Context) (string, time.Duration, error) { return "", time.Minute, boom }
	_, _, err := c.Fetch(ctx, "k", failFor)
	require.ErrorIs(t, err, boom)
	_, _, err = c.Fetch(ctx, "k", failFor)
	require.ErrorIs(t, err, boom)
	require.Len(t, loads(), 1, "the cached failure is returned without a load")

	_, err = c.Reload(ctx, "k", func(context.Context) (string, error) { return "v", nil })
	require.NoError(t, err)
	require.Len(t, loads(), 2)
	assert.NoError(t, loads()[1].err)
}
