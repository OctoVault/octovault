package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

func TestPollIntervalOf(t *testing.T) {

	of := func(v string) time.Duration {
		return pollIntervalOf(&octovaultv1alpha1.OctoVault{Spec: octovaultv1alpha1.OctoVaultSpec{PollInterval: v}})
	}

	assert.Equal(t, DefaultPollInterval, of(""))
	assert.Equal(t, 90*time.Second, of("90s"))
	assert.Equal(t, 90*time.Minute, of("1h30m"))
	assert.Equal(t, MinPollInterval, of("5s"), "values below the minimum are raised")
	assert.Equal(t, DefaultPollInterval, of("0s"), "0 means unset, as before")
	assert.Equal(t, DefaultPollInterval, of("0m"))
	assert.Equal(t, MinPollInterval, of("1s"), "anything above 0 but below the minimum is raised")
	assert.Equal(t, DefaultPollInterval, of("garbage"))
}

// 해석할 수 없는 pollInterval 은 reconcile 마다가 아니라 한 번만 로그로 남긴다.
func TestOctoVault_UnparsablePollInterval_IsLoggedOnce(t *testing.T) {

	var lines []string
	ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) {
		if strings.Contains(args, "spec.pollInterval cannot be parsed") {

			lines = append(lines, args)
		}
	}, funcr.Options{}))

	const path = "values/poll.yaml"
	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	current.Spec.PollInterval = "9999999999h"
	require.NoError(t, cl.Update(ctx, &current))

	for range 3 {
		res, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.NoError(t, err)
		assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)
	}

	assert.Len(t, lines, 1)

	recorder := rec.Recorder.(*events.FakeRecorder)
	warnings := 0
	for len(recorder.Events) > 0 {
		if e := <-recorder.Events; strings.HasPrefix(e, "Warning InvalidPollInterval") {

			warnings++
		}
	}
	assert.Equal(t, 1, warnings, "a Warning event is emitted once as well")

	// 값이 정상으로 돌아오면 기록을 지운다. 다시 잘못된 값이 되면 다시 알린다.
	require.NoError(t, cl.Get(ctx, key, &current))
	current.Spec.PollInterval = "5m"
	require.NoError(t, cl.Update(ctx, &current))
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var warned string
	rec.states.update(key, current.UID, func(s *objectState) { warned = s.warnedPollInterval })
	assert.Empty(t, warned, "a fixed value must not stay recorded")

	require.NoError(t, cl.Get(ctx, key, &current))
	current.Spec.PollInterval = "9999999999h"
	require.NoError(t, cl.Update(ctx, &current))
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	assert.Len(t, lines, 2)
}
