package controller

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

// 대상은 메타데이터만 watch 한다(ConfigMap, Secret 모두). 값은 보이지 않으므로 managedFields 로 판단한다.
func TestTargetChanged(t *testing.T) {

	ctrlTrue := true
	at := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	entry := func(manager string, op metav1.ManagedFieldsOperationType, fields string) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{
			Manager: manager, Operation: op, APIVersion: "v1", Time: &at, FieldsType: "FieldsV1",
			FieldsV1: metav1.NewFieldsV1(fields),
		}
	}
	ours := entry(FieldOwner, metav1.ManagedFieldsOperationApply, `{"f:data":{"f:k":{}},"f:metadata":{"f:labels":{}}}`)
	base := func() *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Labels:          map[string]string{LabelManagedBy: "octovault", LabelOVOwnerName: "app", "team": "a"},
				Annotations:     map[string]string{AnnoDataHash: "h1"},
				OwnerReferences: []metav1.OwnerReference{{UID: types.UID("ov"), Controller: &ctrlTrue}},
				ManagedFields:   []metav1.ManagedFieldsEntry{ours},
			},
		}
	}

	foreignLabel := base()
	foreignLabel.Labels["injected-by-webhook"] = "yes"
	foreignLabel.ManagedFields = append(foreignLabel.ManagedFields,
		entry("webhook", metav1.ManagedFieldsOperationUpdate, `{"f:metadata":{"f:labels":{"f:injected-by-webhook":{}}}}`))
	assert.False(t, targetChanged(base(), foreignLabel), "labels the controller does not own must not trigger a reconcile")

	foreignAnno := base()
	foreignAnno.Annotations["policy.example.com/checked"] = "passed"
	assert.False(t, targetChanged(base(), foreignAnno))

	sysLabel := base()
	sysLabel.Labels[LabelOVOwnerName] = "someone-else"
	assert.True(t, targetChanged(base(), sysLabel))

	sysAnno := base()
	sysAnno.Annotations[AnnoDataHash] = "h2"
	assert.True(t, targetChanged(base(), sysAnno))

	handEdit := base()
	handEdit.ManagedFields = append(handEdit.ManagedFields,
		entry("kubectl-edit", metav1.ManagedFieldsOperationUpdate, `{"f:data":{"f:k":{}}}`))
	assert.True(t, targetChanged(base(), handEdit), "a value written by another manager must trigger a reconcile")

	binary := base()
	binary.ManagedFields = append(binary.ManagedFields,
		entry("kubectl-edit", metav1.ManagedFieldsOperationUpdate, `{"f:binaryData":{"f:b":{}}}`))
	assert.True(t, targetChanged(base(), binary))

	// 같은 주체가 값을 다시 고치면 항목의 시각이 바뀐다.
	later := metav1.NewTime(at.Add(time.Minute))
	again := handEdit.DeepCopy()
	again.ManagedFields[1].Time = &later
	assert.True(t, targetChanged(handEdit, again))

	// 컨트롤러가 값을 되찾아도(다른 주체의 항목에서 값 필드가 빠진다) 한 번 더 확인할 뿐, 그 확인은 쓰지 않는다.
	reverted := base()
	assert.True(t, targetChanged(handEdit, reverted))

	ownWrite := base()
	ownWrite.ManagedFields[0] = entry(FieldOwner, metav1.ManagedFieldsOperationApply, `{"f:data":{"f:k":{},"f:k2":{}}}`)
	assert.False(t, targetChanged(base(), ownWrite), "the controller's own writes must not trigger a reconcile")

	orphaned := base()
	orphaned.OwnerReferences = nil
	assert.True(t, targetChanged(base(), orphaned))

	unmanaged := base()
	delete(unmanaged.Labels, LabelManagedBy)
	assert.True(t, targetChanged(base(), unmanaged))

	// managed-by 를 떼면 라벨로 범위를 좁힌 캐시에서는 삭제 이벤트로도 보이는데, 삭제는 항상 반응한다.
	assert.True(t, targetEventFilter[*metav1.PartialObjectMetadata]().Delete(event.TypedDeleteEvent[*metav1.PartialObjectMetadata]{Object: base()}),
		"deletes (including dropping out of the label-scoped cache) always reconcile")
}
