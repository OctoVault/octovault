package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// __analysis/2_METADATA.md > Red Task List > 3. ConfigMap 생성 - 사용자 labels/annotations 반영

var sampleConfigMapWithMetaYAML = []byte(`
metadata:
  type: ConfigMap
  labels:
    team: backend
    env: production
  annotations:
    foo: bar
    owner: devops-team
spec:
  data:
    - key: setting
      value: value1
`)

var sampleConfigMapWithSystemKeyOverrideYAML = []byte(`
metadata:
  type: ConfigMap
  labels:
    app.kubernetes.io/managed-by: evil-override
    octovault.it/owner-ns: injected-ns
    custom-label: allowed
  annotations:
    octovault.it/owner: injected-owner
    reconcile.octovault.it/data-hash: fake-hash
    safe-anno: allowed-value
spec:
  data:
    - key: k
      value: v
`)

func TestOctoVault_ConfigMap_UserLabels_AreIncluded(t *testing.T) {
	// __analysis/2_METADATA.md > Red Task List > 3. ConfigMap 생성 - 사용자 labels/annotations 반영
	// values.yaml에 metadata.labels가 있을 때 생성된 ConfigMap의 ObjectMeta.Labels에 포함됨

	ctx := context.Background()
	fx := newFixture(t, withValues("values/cm-meta.yaml", sampleConfigMapWithMetaYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ov.Namespace, Name: ov.Spec.TargetName}, &cm))

	assert.Equal(t, "backend", cm.Labels["team"], "user label 'team' should be in ConfigMap labels")
	assert.Equal(t, "production", cm.Labels["env"], "user label 'env' should be in ConfigMap labels")
}

func TestOctoVault_ConfigMap_UserAnnotations_AreIncluded(t *testing.T) {
	// __analysis/2_METADATA.md > Red Task List > 3. ConfigMap 생성 - 사용자 labels/annotations 반영
	// values.yaml에 metadata.annotations가 있을 때 생성된 ConfigMap의 ObjectMeta.Annotations에 포함됨

	ctx := context.Background()
	fx := newFixture(t, withValues("values/cm-meta.yaml", sampleConfigMapWithMetaYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ov.Namespace, Name: ov.Spec.TargetName}, &cm))

	assert.Equal(t, "bar", cm.Annotations["foo"], "user annotation 'foo' should be in ConfigMap annotations")
	assert.Equal(t, "devops-team", cm.Annotations["owner"], "user annotation 'owner' should be in ConfigMap annotations")
}

func TestOctoVault_ConfigMap_SystemLabels_AlwaysPresent(t *testing.T) {
	// __analysis/2_METADATA.md > Red Task List > 3. ConfigMap 생성 - 사용자 labels/annotations 반영
	// 시스템 labels(app.kubernetes.io/managed-by, octovault.it/*)는 사용자 값과 무관하게 항상 존재함

	ctx := context.Background()
	fx := newFixture(t, withValues("values/cm-meta.yaml", sampleConfigMapWithMetaYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ov.Namespace, Name: ov.Spec.TargetName}, &cm))

	assert.Equal(t, "octovault", cm.Labels[LabelManagedBy], "system label 'app.kubernetes.io/managed-by' must always be present")
	assert.NotEmpty(t, cm.Labels[LabelOVOwnerNS], "system label 'octovault.it/owner-ns' must always be present")
	assert.NotEmpty(t, cm.Labels[LabelOVOwnerName], "system label 'octovault.it/owner-name' must always be present")
}

func TestOctoVault_ConfigMap_SystemLabels_NotOverriddenByUser(t *testing.T) {
	// __analysis/2_METADATA.md > Red Task List > 3. ConfigMap 생성 - 사용자 labels/annotations 반영
	// 사용자가 시스템 키와 동일한 키를 지정해도 시스템 값이 유지됨

	ctx := context.Background()
	fx := newFixture(t, withValues("values/cm-meta.yaml", sampleConfigMapWithSystemKeyOverrideYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace},
	})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ov.Namespace, Name: ov.Spec.TargetName}, &cm))

	// 시스템 값이 유지되어야 함 (사용자가 덮어쓰기 시도해도)
	assert.Equal(t, "octovault", cm.Labels[LabelManagedBy], "system label must not be overridden by user")
	assert.NotEqual(t, "injected-ns", cm.Labels[LabelOVOwnerNS], "user must not override octovault.it/owner-ns")
	assert.NotEqual(t, "injected-owner", cm.Annotations[AnnoOVOwnerFull], "user must not override octovault.it/owner annotation")
	assert.NotEqual(t, "fake-hash", cm.Annotations["reconcile.octovault.it/data-hash"], "user must not override reconcile annotation")

	// 예약되지 않은 사용자 키는 포함되어야 함
	assert.Equal(t, "allowed", cm.Labels["custom-label"], "non-reserved user label should be included")
	assert.Equal(t, "allowed-value", cm.Annotations["safe-anno"], "non-reserved user annotation should be included")
}
