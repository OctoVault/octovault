package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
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
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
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

// drainEvents 지금까지 쌓인 이벤트를 꺼낸다.
func drainEvents(rec record.EventRecorder) []string {

	fr := rec.(*record.FakeRecorder)
	var out []string
	for {
		select {
		case e := <-fr.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// countSynced events 중 Synced 이벤트 수.
func countSynced(events []string) int {

	return countEvents(events, "Normal Synced")
}

// countEvents prefix("타입 reason")로 시작하는 이벤트 수.
func countEvents(events []string, prefix string) int {

	n := 0
	for _, e := range events {
		if strings.HasPrefix(e, prefix) {

			n++
		}
	}

	return n
}

// 상태를 계산하지 못한 일시적 실패(조용히 다시 시도하는 대상 conflict)는 observedGeneration 을 올리지 않는다.
// 올리면 kubectl wait 나 Argo 처럼 generation 과 observedGeneration 을 비교하는 도구가 적용되지 않은 spec 을
// 처리됐다고 본다. 그 기록에 Synced 이벤트도 남기지 않는다.
func TestOctoVault_ObservedGeneration_NotAdvancedByTransientFailure(t *testing.T) {

	ctx := context.Background()
	const path = "values/generation.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var cur octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &cur))
	synced := cur.Status.ObservedGeneration
	cur.Generation = synced + 1
	cur.Spec.TargetName = "renamed"
	require.NoError(t, cl.Update(ctx, &cur))
	drainEvents(rec.Recorder)

	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "renamed", errors.New("modified"))
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok {

				return conflict
			}

			return c.Create(ctx, obj, opts...)
		},
	})

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.Error(t, err, "a tolerated conflict is retried by the rate limiter")

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &got))
	assert.Equal(t, synced, got.Status.ObservedGeneration, "the new generation was not processed")
	assert.Zero(t, countSynced(drainEvents(rec.Recorder)))
}

// observedGeneration 만 바뀐 기록(동기화 결과가 같은 spec 변경)은 새 동기화가 아니므로 Synced 이벤트를 남기지 않는다.
func TestOctoVault_SyncedEvent_NotForGenerationOnlyChange(t *testing.T) {

	ctx := context.Background()
	const path = "values/generation.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	assert.Equal(t, 1, countSynced(drainEvents(rec.Recorder)), "the first sync is announced")

	var cur octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &cur))
	cur.Generation++
	cur.Spec.PollInterval = "10m"
	require.NoError(t, cl.Update(ctx, &cur))

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &got))
	assert.Equal(t, cur.Generation, got.Status.ObservedGeneration)
	assert.Zero(t, countSynced(drainEvents(rec.Recorder)), "nothing new was synced")
}

// OctoRepository 도 같다: 자격증명 Secret 을 읽지 못한 일시적 실패는 observedGeneration 을 올리지 않고,
// observedGeneration 만 바뀐 기록은 이벤트를 남기지 않는다.
func TestOctoRepository_ObservedGeneration_TransientAndGenerationOnly(t *testing.T) {

	ctx := context.Background()
	scheme := schemeForRepoTests(t)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo", Generation: 4},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "creds", Namespace: "devops"},
		},
	}
	base := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(orepo).WithObjects(sec, orepo).Build()
	failSecret := false
	cl := interceptor.NewClient(base, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && failSecret {

				return apierrors.NewInternalError(errors.New("etcd unavailable"))
			}

			return c.Get(ctx, key, obj, opts...)
		},
	})
	r := &OctoRepositoryReconciler{Client: cl, Scheme: scheme, Recorder: record.NewFakeRecorder(64), Checker: fixedChecker{}}
	req := reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.NotZero(t, countEvents(drainEvents(r.Recorder), "Normal Accessible"))

	bumpGeneration := func() int64 {

		var cur octovaultv1alpha1.OctoRepository
		require.NoError(t, base.Get(ctx, req.NamespacedName, &cur))
		cur.Generation++
		cur.Spec.AllowedNamespaces = append(cur.Spec.AllowedNamespaces, "ns"+string(rune('a'+cur.Generation)))
		require.NoError(t, base.Update(ctx, &cur))

		return cur.Generation
	}

	gen := bumpGeneration()
	failSecret = true
	_, err = r.Reconcile(ctx, req)
	require.Error(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, base.Get(ctx, req.NamespacedName, &got))
	assert.Equal(t, gen-1, got.Status.ObservedGeneration, "a transient Secret read failure must not claim the new generation")
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionUnknown, ready.Status, "the failure is visible in the status, not only in the logs")
	assert.Equal(t, octovaultv1alpha1.ReasonReconcileError, ready.Reason)
	assert.Equal(t, gen-1, ready.ObservedGeneration)
	assert.Equal(t, 1, countEvents(drainEvents(r.Recorder), "Warning "+octovaultv1alpha1.ReasonReconcileError))

	failSecret = false
	_, err = r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.NoError(t, base.Get(ctx, req.NamespacedName, &got))
	assert.Equal(t, gen, got.Status.ObservedGeneration)
	assert.Equal(t, 1, countEvents(drainEvents(r.Recorder), "Normal Accessible"), "recovering from the failure is a new result")
}
