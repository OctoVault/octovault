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

// 업데이트 시나리오의 1차/2차 reconcile 리비전
const (
	UpdateRevBefore = "rev1"
	UpdateRevAfter  = "rev2"
)

// --- 업데이트 시나리오용 metadata (values.yaml 은 userMetaYAML 로 종류마다 만든다) ---

const updateV1Meta = `  labels:
    version: v1
    team: alpha
  annotations:
    release: first
`

const updateV2Meta = `  labels:
    version: v2
    team: beta
  annotations:
    release: second
`

// updateNoMeta labels, annotations 가 모두 없는 metadata.
const updateNoMeta = ""

// updateV2ConfigMapYAML sampleConfigMapYAML 과 다른 결과를 내는 ConfigMap values.yaml(lastSyncedTime 테스트가 쓴다).
var updateV2ConfigMapYAML = userMetaYAML(configMapKind{}, updateV2Meta)

// reconcileMetaChange before 로 대상을 만든 뒤 values.yaml 을 after 로 바꿔 한 번 더 reconcile 한다. check 는 1차
// reconcile 뒤의 대상을 받아 전제를 확인하고, 돌려준 값은 2차 reconcile 뒤의 대상이다.
func reconcileMetaChange(t *testing.T, kind targetKind, before, after string,
	check func(first client.Object)) client.Object {
	t.Helper()

	const path = "values/meta-update.yaml"

	fetcher := &staticFetcher{
		files: map[string][]byte{path: userMetaYAML(kind, before)},
		rev:   UpdateRevBefore,
	}
	fx := newFixture(t, withFetcher(path, fetcher))

	// 1차 Reconcile
	fx.reconcileOV(t)

	first := kind.newObject()
	fx.getTarget(t, first)
	check(first)

	// values.yaml 변경
	fetcher.files[path] = userMetaYAML(kind, after)
	fetcher.rev = UpdateRevAfter

	// 2차 Reconcile
	fx.reconcileOV(t)

	updated := kind.newObject()
	fx.getTarget(t, updated)

	return updated
}

func TestOctoVault_Target_Labels_AreUpdated_OnNextReconcile(t *testing.T) {
	// values.yaml의 metadata.labels가 변경된 후 Reconcile 시 기존 대상의 labels가 갱신됨

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			updated := reconcileMetaChange(t, kind, updateV1Meta, updateV2Meta, func(first client.Object) {

				require.Equal(t, "v1", first.GetLabels()["version"])
				require.Equal(t, "alpha", first.GetLabels()["team"])
			})

			assert.Equal(t, "v2", updated.GetLabels()["version"], "label 'version' should be updated to v2")
			assert.Equal(t, "beta", updated.GetLabels()["team"], "label 'team' should be updated to beta")
			assert.Equal(t, "second", updated.GetAnnotations()["release"], "annotation 'release' should be updated")
		})
	}
}

func TestOctoVault_Target_UserLabels_RemovedWhenNotInValues(t *testing.T) {
	// values.yaml에서 metadata.labels 전체 제거 후 Reconcile 시 이전 사용자 labels가 제거됨 (시스템 labels 유지)

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			updated := reconcileMetaChange(t, kind, updateV1Meta, updateNoMeta, func(first client.Object) {

				require.Equal(t, "v1", first.GetLabels()["version"],
					"precondition: v1 label should exist after first reconcile")
			})

			// 사용자 labels 제거됨
			assert.NotContains(t, updated.GetLabels(), "version", "removed user label 'version' must not persist")
			assert.NotContains(t, updated.GetLabels(), "team", "removed user label 'team' must not persist")

			// 시스템 labels 유지됨
			assert.Equal(t, "octovault", updated.GetLabels()[LabelManagedBy],
				"system label must be preserved after user labels removal")
			assert.NotEmpty(t, updated.GetLabels()[LabelOVOwnerNS], "system label owner-ns must be preserved")
		})
	}
}

func TestOctoVault_Target_UserAnnotations_RemovedWhenNotInValues(t *testing.T) {
	// values.yaml에서 metadata.annotations 전체 제거 후 Reconcile 시 이전 사용자 annotations가 제거됨 (시스템 annotations 유지)

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			updated := reconcileMetaChange(t, kind, updateV1Meta, updateNoMeta, func(first client.Object) {

				require.Equal(t, "first", first.GetAnnotations()["release"],
					"precondition: annotation should exist after first reconcile")
			})

			// 사용자 annotations 제거됨
			assert.NotContains(t, updated.GetAnnotations(), "release", "removed user annotation 'release' must not persist")

			// 시스템 annotations 유지됨
			assert.NotEmpty(t, updated.GetAnnotations()[AnnoOVOwnerFull],
				"system annotation octovault.it/owner must be preserved")
			assert.NotEmpty(t, updated.GetAnnotations()["reconcile.octovault.it/data-hash"],
				"system annotation data-hash must be preserved")
		})
	}
}

// 손으로 넣은 binaryData 는 지운다. watch 는 binaryData 변경에 반응하므로 실제로 되돌려야 한다.
func TestOctoVault_ConfigMap_BinaryData_IsRemoved(t *testing.T) {

	ctx := context.Background()
	const path = "values/binary.yaml"

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	req := reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}}

	_, err := rec.Reconcile(ctx, req)
	require.NoError(t, err)

	var cm corev1.ConfigMap
	key := client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}
	require.NoError(t, cl.Get(ctx, key, &cm))
	cm.BinaryData = map[string][]byte{"injected": {1, 2, 3}}
	require.NoError(t, cl.Update(ctx, &cm))

	_, err = rec.Reconcile(ctx, req)
	require.NoError(t, err)

	require.NoError(t, cl.Get(ctx, key, &cm))
	assert.Empty(t, cm.BinaryData)
	assert.Equal(t, "bar", cm.Data["foo"])
}
