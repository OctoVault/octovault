package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

func TestSpecOrRequestChanged(t *testing.T) {

	obj := func(gen int64, requested string) *octovaultv1alpha1.OctoVault {

		o := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "ov", Generation: gen}}
		if requested != "" {

			o.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: requested}
		}

		return o
	}
	p := specOrRequestChanged()
	update := func(old, cur *octovaultv1alpha1.OctoVault) bool {

		return p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: cur})
	}

	assert.True(t, update(obj(1, ""), obj(2, "")), "a spec change reconciles")
	assert.True(t, update(obj(1, ""), obj(1, "1")), "a new request reconciles")
	assert.True(t, update(obj(1, "1"), obj(1, "2")), "a changed request reconciles")
	assert.False(t, update(obj(1, "1"), obj(1, "1")), "status writes and other metadata changes do not")
	assert.False(t, update(obj(1, "1"), obj(1, "")), "removing the request does not")
	assert.True(t, p.Create(event.CreateEvent{Object: obj(1, "")}))
}

func TestOctoVault_RecordsHandledReconcileRequest(t *testing.T) {

	ctx := context.Background()
	const path = "values/request.yaml"
	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKeyFromObject(ov)

	var current octovaultv1alpha1.OctoVault
	for _, requested := range []string{"1700000000", "1700000060"} {
		require.NoError(t, cl.Get(ctx, key, &current))
		current.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: requested}
		require.NoError(t, cl.Update(ctx, &current))

		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.NoError(t, err)

		require.NoError(t, cl.Get(ctx, key, &current))
		assert.Equal(t, requested, current.Status.LastHandledReconcileAt)
	}
}

func TestOctoRepository_RecordsHandledReconcileRequest(t *testing.T) {

	ctx := context.Background()
	scheme := schemeForRepoTests(t)
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "orepo",
			Annotations: map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1700000000"},
		},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "octovault", // 실패한 reconcile 도 요청을 처리한 것이다.
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "creds", Namespace: "devops"},
		},
	}
	cl := fakeClientRepo(t, scheme, orepo)
	r := &OctoRepositoryReconciler{Client: cl, Scheme: scheme, Recorder: record.NewFakeRecorder(64)}

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	assert.Equal(t, "1700000000", got.Status.LastHandledReconcileAt)
	assert.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
}
