package controller

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// lastSyncedTime 은 지금의 결과를 처음 기록한 시각이다. 같은 결과를 다시 확인한 poll 에서는 바뀌지 않고
// (status 를 쓰지 않는다), 결과가 바뀌면 새로 찍힌다.
func TestOctoVault_LastSyncedTimeMarksTheCurrentResult(t *testing.T) {

	ctx := context.Background()
	const path = "values/last-synced.yaml"
	fetcher := &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"}
	fx := newFixture(t, withFetcher(path, fetcher))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKeyFromObject(ov)

	reconcileOnce := func() octovaultv1alpha1.OctoVault {

		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.NoError(t, err)

		var got octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &got))

		return got
	}

	first := reconcileOnce()
	require.NotNil(t, first.Status.LastSyncedTime)

	// 시각을 옛날로 돌려 두면 바뀌었는지 초 단위 정밀도와 무관하게 볼 수 있다.
	old := metav1.NewTime(first.Status.LastSyncedTime.Add(-time.Hour))
	first.Status.LastSyncedTime = &old
	require.NoError(t, cl.Status().Update(ctx, &first))

	same := reconcileOnce()
	assert.True(t, old.Equal(same.Status.LastSyncedTime), "an unchanged result keeps its time")

	fetcher.files[path] = updateV2ConfigMapYAML
	fetcher.rev = UpdateRevAfter
	changed := reconcileOnce()
	assert.True(t, changed.Status.LastSyncedTime.After(old.Time), "a new result gets a new time")
}
