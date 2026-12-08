package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 같은 이름으로 다시 만든 OctoVault(UID 가 다름)는 이전 객체의 기록을 물려받지 않는다.
func TestObjectStates_NewUIDStartsEmpty(t *testing.T) {

	var s objectStates
	key := types.NamespacedName{Namespace: "ns", Name: "ov"}
	s.update(key, "uid-1", func(st *objectState) {

		st.migrated = true
		st.targetConflicts = 2
		st.warnedPollInterval = "bad"
	})

	var got objectState
	s.update(key, "uid-2", func(st *objectState) { got = *st })
	assert.Equal(t, objectState{uid: "uid-2"}, got)
}

func TestWarnChanged(t *testing.T) {

	var last string
	assert.False(t, warnChanged(&last, ""), "nothing to report")
	assert.True(t, warnChanged(&last, "a"))
	assert.False(t, warnChanged(&last, "a"), "the same value is reported once")
	assert.True(t, warnChanged(&last, "b"))
	assert.False(t, warnChanged(&last, ""), "cleared")
	assert.True(t, warnChanged(&last, "b"), "reported again after it was cleared")
}

// 이미 없는 OctoVault 를 reconcile 하면 그 이름의 기록을 지운다. 지우지 않으면 지워진 OctoVault 마다
// 항목이 프로세스가 끝날 때까지 남는다.
func TestOctoVault_NotFound_ForgetsState(t *testing.T) {

	const path = "values/state.yaml"
	rec, _, _ := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})

	gone := types.NamespacedName{Namespace: "devops", Name: "gone"}
	rec.states.update(gone, "old-uid", func(st *objectState) { st.migrated = true })

	_, err := rec.Reconcile(context.Background(), reconcile.Request{NamespacedName: gone})
	require.NoError(t, err)

	assert.NotContains(t, rec.states.m, gone)
}

// 삭제 처리를 마친 OctoVault 의 기록도 지운다.
func TestOctoVault_Deleted_ForgetsState(t *testing.T) {

	const path = "values/state.yaml"
	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	ctx := context.Background()
	key := client.ObjectKeyFromObject(ov)

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	require.Contains(t, rec.states.m, key, "a reconciled OctoVault has state")

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	require.NoError(t, cl.Delete(ctx, &current))

	// 한 번의 reconcile 로 삭제 처리를 마친다. 그 뒤의 NotFound 에 기대지 않는다.
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	require.True(t, apierrors.IsNotFound(cl.Get(ctx, key, &current)), "deletion finished")

	assert.NotContains(t, rec.states.m, key)
}
