package ttlcache

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewFromConfig_Defaults(t *testing.T) {

	assert.Equal(t, DefaultTTL, Config{}.EffectiveTTL())
	assert.Equal(t, DefaultTTL, Config{TTL: -time.Second}.EffectiveTTL())
	assert.Equal(t, time.Hour, Config{TTL: time.Hour}.EffectiveTTL())

	now := time.Unix(1_800_000_000, 0)
	c := NewFromConfig[int](Config{MaxEntries: 1, Now: func() time.Time { return now }})
	assert.Equal(t, DefaultTTL, c.ttl)
	assert.Equal(t, 1, c.max)

	load := func(v int) func(context.Context) (int, error) {
		return func(context.Context) (int, error) { return v, nil }
	}
	ctx := context.Background()
	_, _ = c.Get(ctx, "a", load(1))
	now = now.Add(DefaultTTL)
	got, err := c.Get(ctx, "a", load(2))
	require.NoError(t, err)
	assert.Equal(t, 2, got, "the clock from Config decides expiry")
}

// WithClone 이 있으면 호출자마다 사본을 받는다. 한 호출자가 고친 내용이 캐시와 다른 호출자에게 보이지 않는다.
func TestWithClone_CallersGetCopies(t *testing.T) {

	c := NewFromConfig[[]string](Config{}, WithClone(slices.Clone[[]string]))
	ctx := context.Background()
	load := func(context.Context) ([]string, error) { return []string{"AWSCURRENT"}, nil }

	first, err := c.Get(ctx, "k", load)
	require.NoError(t, err)
	first[0] = "changed by a caller"

	second, err := c.Get(ctx, "k", load)
	require.NoError(t, err)
	assert.Equal(t, []string{"AWSCURRENT"}, second)

	second[0] = "changed again"
	reloaded, err := c.Reload(ctx, "k", load)
	require.NoError(t, err)
	reloaded[0] = "and again"
	third, err := c.Get(ctx, "k", load)
	require.NoError(t, err)
	assert.Equal(t, []string{"AWSCURRENT"}, third)
}

func TestReload_ReplacesOnSuccessKeepsOnFailure(t *testing.T) {

	c := New[string](time.Hour)
	ctx := context.Background()
	// load 는 singleflight 의 고루틴에서 돈다. 거기서 t.Fatal 하면 Get 이 결과를 받지 못하고 멈추므로 에러로 알린다.
	never := func(context.Context) (string, error) { return "", errors.New("Get must use the cached value") }

	_, err := c.Get(ctx, "k", func(context.Context) (string, error) { return "old", nil })
	require.NoError(t, err)

	_, err = c.Reload(ctx, "k", func(context.Context) (string, error) { return "", errors.New("list failed") })
	require.ErrorContains(t, err, "list failed")
	got, err := c.Get(ctx, "k", never)
	require.NoError(t, err)
	assert.Equal(t, "old", got, "a failed reload keeps the previous value")

	got, err = c.Reload(ctx, "k", func(context.Context) (string, error) { return "new", nil })
	require.NoError(t, err)
	assert.Equal(t, "new", got)
	got, err = c.Get(ctx, "k", never)
	require.NoError(t, err)
	assert.Equal(t, "new", got)
}

// Reload 중에 Delete 되면 결과를 저장하지 않는다(Get 의 load 와 같은 규칙).
func TestReload_DeletedWhileLoadingIsNotStored(t *testing.T) {

	c := New[string](time.Hour)
	ctx := context.Background()
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() {

		_, err := c.Reload(ctx, "k", func(context.Context) (string, error) {
			close(started)
			<-release
			return "stale", nil
		})
		done <- err
	}()

	<-started
	c.Delete("k")
	close(release)
	require.NoError(t, <-done)
	assert.Equal(t, 0, c.Len())
}
