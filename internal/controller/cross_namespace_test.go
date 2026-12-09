package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// cross-namespace OwnerReference는 Kubernetes에서 허용되지 않으므로
// targetNamespace != ov.Namespace 이면 Reconcile을 즉시 실패 처리한다.

func TestOctoVault_CrossNamespace_IsRejected(t *testing.T) {
	// cross-namespace targetNamespace가 설정된 경우 Reconcile이 Failed 상태로 전환됨

	ctx := context.Background()
	const path = "values/cross-ns.yaml"

	fetcher := &staticFetcher{
		files: map[string][]byte{path: sampleConfigMapYAML},
		rev:   "rev1",
	}
	fx := newFixture(t, withNamespace("app-ns"), withTargetNamespace("other-ns"), withFetcher(path, fetcher))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	counting := &countingFetcher{GitFetcher: fetcher}
	rec.Git = counting

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))

	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	assert.Equal(t, "InvalidTargetNamespace", updated.Status.Conditions[0].Reason)
	assert.Zero(t, counting.calls, "a spec that cannot be applied is rejected before fetching from GitHub")

	// ConfigMap이 생성되지 않았음을 확인
	var cm corev1.ConfigMap
	err = cl.Get(ctx, client.ObjectKey{Namespace: "other-ns", Name: "target-resource"}, &cm)
	assert.True(t, client.IgnoreNotFound(err) == nil && err != nil, "ConfigMap must not be created in other-ns")
}

func TestOctoVault_SameNamespace_IsAllowed(t *testing.T) {
	// targetNamespace == ov.Namespace 이면 정상 동작

	ctx := context.Background()
	const path = "values/cross-ns.yaml"

	fetcher := &staticFetcher{
		files: map[string][]byte{path: sampleConfigMapYAML},
		rev:   "rev1",
	}
	fx := newFixture(t, withNamespace("app-ns"), withTargetNamespace("app-ns"), withFetcher(path, fetcher))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}

func TestOctoVault_EmptyTargetNamespace_IsAllowed(t *testing.T) {
	// targetNamespace가 비어 있으면 ov.Namespace로 기본 설정되어 정상 동작

	ctx := context.Background()
	const path = "values/cross-ns.yaml"

	fetcher := &staticFetcher{
		files: map[string][]byte{path: sampleConfigMapYAML},
		rev:   "rev1",
	}
	fx := newFixture(t, withNamespace("app-ns"), withFetcher(path, fetcher))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}
