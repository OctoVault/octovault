package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/tools/record"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// status.observedGeneration 과 Ready condition 의 observedGeneration 은 상태를 계산한 generation 을 따른다.
// 성공과 실패 모두 같다.
func TestOctoVault_ObservedGeneration(t *testing.T) {

	ctx := context.Background()
	const path = "values/generation.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	var cur octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &cur))
	cur.Generation = 7
	require.NoError(t, cl.Update(ctx, &cur))
	require.NoError(t, cl.Get(ctx, key, &cur))

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &got))
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase)
	assert.Equal(t, cur.Generation, got.Status.ObservedGeneration)
	assert.Equal(t, cur.Generation, meta.FindStatusCondition(got.Status.Conditions, CondReady).ObservedGeneration)

	// 실패도 같은 generation 을 남긴다.
	rec.Git = &staticFetcher{files: map[string][]byte{path: []byte("metadata:\n  type: Nope\n")}, rev: "rev2"}
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	require.NoError(t, cl.Get(ctx, key, &got))
	require.Equal(t, octovaultv1alpha1.OVPhaseFailed, got.Status.Phase)
	assert.Equal(t, cur.Generation, got.Status.ObservedGeneration)
	assert.Equal(t, cur.Generation, meta.FindStatusCondition(got.Status.Conditions, CondReady).ObservedGeneration)
}

func TestOctoRepository_ObservedGeneration(t *testing.T) {

	ctx := context.Background()
	scheme := schemeForRepoTests(t)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "devops"},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo", Generation: 4},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "creds", Namespace: "devops"},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(orepo).WithObjects(sec, orepo).Build()
	r := &OctoRepositoryReconciler{Client: cl, Scheme: scheme, Recorder: record.NewFakeRecorder(64), Checker: fixedChecker{}}

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseSynced, got.Status.Phase)
	assert.Equal(t, got.Generation, got.Status.ObservedGeneration)
	assert.NotZero(t, got.Status.ObservedGeneration)
	assert.Equal(t, got.Generation, meta.FindStatusCondition(got.Status.Conditions, CondReady).ObservedGeneration)
}
