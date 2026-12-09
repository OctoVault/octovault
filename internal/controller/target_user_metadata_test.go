package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 대상 종류(ConfigMap, Secret)마다 같은 사용자 메타데이터 시나리오를 돌린다. 종류 목록은 운영 코드와 같은 targetKinds 다.

// userMetaValues 사용자 labels/annotations 를 가진 metadata.
const userMetaValues = `  labels:
    team: backend
    env: production
  annotations:
    foo: bar
    owner: devops-team
`

// systemKeyOverrideValues 시스템 키를 덮어쓰려는 metadata 와 예약되지 않은 사용자 키.
const systemKeyOverrideValues = `  labels:
    app.kubernetes.io/managed-by: evil-override
    octovault.it/owner-ns: injected-ns
    octovault.it/owner-name: injected-name
    custom-label: allowed
  annotations:
    octovault.it/owner: injected-owner
    reconcile.octovault.it/data-hash: fake-hash
    safe-anno: allowed-value
`

// userMetaYAML kind 의 values.yaml. meta 는 metadata 아래 labels/annotations 블록(들여쓰기 포함)이다. data 항목은
// 두 종류 모두 받는 Text 하나다.
func userMetaYAML(kind targetKind, meta string) []byte {

	return []byte("metadata:\n  type: " + kind.name() + "\n" + meta + `spec:
  data:
    - key: setting
      type: Text
      value: initial
`)
}

// reconcileUserMeta meta 로 대상을 만들고 그 labels, annotations 를 돌려준다.
func reconcileUserMeta(t *testing.T, kind targetKind, meta string) (labels, annotations map[string]string) {
	t.Helper()

	fx := newFixture(t, withValues("values/meta.yaml", userMetaYAML(kind, meta)))
	fx.reconcileOV(t)

	obj := kind.newObject()
	fx.getTarget(t, obj)

	return obj.GetLabels(), obj.GetAnnotations()
}

func TestOctoVault_Target_UserLabels_AreIncluded(t *testing.T) {
	// values.yaml에 metadata.labels가 있을 때 생성된 대상의 ObjectMeta.Labels에 포함됨

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			labels, _ := reconcileUserMeta(t, kind, userMetaValues)

			assert.Equal(t, "backend", labels["team"], "user label 'team' should be in target labels")
			assert.Equal(t, "production", labels["env"], "user label 'env' should be in target labels")
		})
	}
}

func TestOctoVault_Target_UserAnnotations_AreIncluded(t *testing.T) {
	// values.yaml에 metadata.annotations가 있을 때 생성된 대상의 ObjectMeta.Annotations에 포함됨

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			_, annotations := reconcileUserMeta(t, kind, userMetaValues)

			assert.Equal(t, "bar", annotations["foo"], "user annotation 'foo' should be in target annotations")
			assert.Equal(t, "devops-team", annotations["owner"], "user annotation 'owner' should be in target annotations")
		})
	}
}

func TestOctoVault_Target_SystemLabels_AlwaysPresent(t *testing.T) {
	// 시스템 labels(app.kubernetes.io/managed-by, octovault.it/*)와 annotation 은 사용자 값과 무관하게 항상 존재함

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			labels, annotations := reconcileUserMeta(t, kind, userMetaValues)

			assert.Equal(t, "octovault", labels[LabelManagedBy],
				"system label 'app.kubernetes.io/managed-by' must always be present")
			assert.NotEmpty(t, labels[LabelOVOwnerNS], "system label 'octovault.it/owner-ns' must always be present")
			assert.NotEmpty(t, labels[LabelOVOwnerName], "system label 'octovault.it/owner-name' must always be present")
			assert.NotEmpty(t, annotations[AnnoOVOwnerFull], "system annotation 'octovault.it/owner' must always be present")
		})
	}
}

func TestOctoVault_Target_SystemLabels_NotOverriddenByUser(t *testing.T) {
	// 사용자가 시스템 키와 동일한 키를 지정해도 시스템 값이 유지됨

	for _, kind := range targetKinds {
		t.Run(kind.name(), func(t *testing.T) {

			labels, annotations := reconcileUserMeta(t, kind, systemKeyOverrideValues)
			require.NotNil(t, labels)

			// 시스템 값이 유지되어야 함 (사용자가 덮어쓰기 시도해도)
			assert.Equal(t, "octovault", labels[LabelManagedBy], "system label must not be overridden by user")
			assert.NotEqual(t, "injected-ns", labels[LabelOVOwnerNS], "user must not override octovault.it/owner-ns")
			assert.NotEqual(t, "injected-name", labels[LabelOVOwnerName], "user must not override octovault.it/owner-name")
			assert.NotEqual(t, "injected-owner", annotations[AnnoOVOwnerFull],
				"user must not override octovault.it/owner annotation")
			assert.NotEqual(t, "fake-hash", annotations["reconcile.octovault.it/data-hash"],
				"user must not override reconcile annotation")

			// 예약되지 않은 사용자 키는 포함되어야 함
			assert.Equal(t, "allowed", labels["custom-label"], "non-reserved user label should be included")
			assert.Equal(t, "allowed-value", annotations["safe-anno"], "non-reserved user annotation should be included")
		})
	}
}
