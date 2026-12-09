package controller

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

	// 이전 버전의 field manager 이름(manager)은 kubebuilder 로 만든 컨트롤러의 기본 이름이기도 하다. 그 이름으로 값을
	// 쓴 것도 다른 주체의 쓰기로 본다.
	otherController := base()
	otherController.ManagedFields = append(otherController.ManagedFields,
		entry(legacyFieldManager, metav1.ManagedFieldsOperationUpdate, `{"f:data":{"f:k":{}}}`))
	assert.True(t, targetChanged(base(), otherController),
		"a value written by a manager named manager must trigger a reconcile")

	// 그래서 이전 버전이 쓴 대상을 이관하면(upgradeManagedFields 가 그 항목을 Apply 항목으로 옮겨 비운다) 대상마다 한 번
	// 더 reconcile 한다. 그 reconcile 은 쓸 것이 없다.
	assert.True(t, targetChanged(otherController, base()),
		"the upgrade emptying the legacy entry costs one reconcile per target")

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
	deleted := event.TypedDeleteEvent[*metav1.PartialObjectMetadata]{Object: base()}
	assert.True(t, targetEventFilter[*metav1.PartialObjectMetadata](nil).Delete(deleted),
		"deletes (including dropping out of the label-scoped cache) always reconcile")
}

// 키를 지우기만 한 쓰기는 쓴 주체의 managedFields 항목에 남지 않고, 컨트롤러 항목에서 그 키가 빠지는 것으로만 드러난다
// (API 서버는 지워진 필드를 모든 주체의 소유에서 빼고, 얻은 필드가 없는 주체의 항목은 만들지 않는다).
func TestTargetChanged_RemovedValues(t *testing.T) {

	at := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	entry := func(op metav1.ManagedFieldsOperationType, fields string) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{
			Manager: FieldOwner, Operation: op, APIVersion: "v1", Time: &at, FieldsType: "FieldsV1",
			FieldsV1: metav1.NewFieldsV1(fields),
		}
	}
	target := func(entries ...metav1.ManagedFieldsEntry) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{ManagedFields: entries}}
	}
	const meta = `"f:metadata":{"f:labels":{".":{},"f:app.kubernetes.io/managed-by":{}}}`
	apply := entry(metav1.ManagedFieldsOperationApply, `{"f:data":{"f:a":{},"f:b":{}},"f:binaryData":{"f:c":{}},`+meta+`}`)
	created := entry(metav1.ManagedFieldsOperationUpdate, `{"f:data":{".":{},"f:a":{},"f:b":{}},`+meta+`}`)

	tests := []struct {
		name     string
		oldObj   *metav1.PartialObjectMetadata
		newObj   *metav1.PartialObjectMetadata
		expected bool
	}{
		{
			name:     "a key removed from the apply entry",
			oldObj:   target(apply),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":{"f:b":{}},"f:binaryData":{"f:c":{}},`+meta+`}`)),
			expected: true,
		},
		{
			name:     "every key removed: data leaves the apply entry",
			oldObj:   target(apply),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:binaryData":{"f:c":{}},`+meta+`}`)),
			expected: true,
		},
		{
			name:     "a binaryData key removed",
			oldObj:   target(apply),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":{"f:a":{},"f:b":{}},`+meta+`}`)),
			expected: true,
		},
		{
			name:     "a key removed from the update entry that Create left",
			oldObj:   target(created),
			newObj:   target(entry(metav1.ManagedFieldsOperationUpdate, `{"f:data":{".":{},"f:a":{}},`+meta+`}`)),
			expected: true,
		},
		{
			name:     "the update entry moved to the apply entry (upgradeManagedFields)",
			oldObj:   target(created),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":{".":{},"f:a":{},"f:b":{}},`+meta+`}`)),
			expected: false,
		},
		{
			name:     "the controller added a key",
			oldObj:   target(created),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":{".":{},"f:a":{},"f:b":{},"f:d":{}},`+meta+`}`)),
			expected: false,
		},
		{
			name:     "only the controller's metadata fields changed",
			oldObj:   target(apply),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":{"f:a":{},"f:b":{}},"f:binaryData":{"f:c":{}}}`)),
			expected: false,
		},
		{
			name:     "an unreadable entry",
			oldObj:   target(apply),
			newObj:   target(entry(metav1.ManagedFieldsOperationApply, `{"f:data":`)),
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			assert.Equal(t, tt.expected, targetChanged(tt.oldObj, tt.newObj))
		})
	}
}

// 대상 watch 에 거는 predicate 자체를 본다. Update 는 targetChanged 로 거르고 생성, 삭제, generic 은 항상 반응한다.
// cmd 의 TestDeletedTargetsAreRestoredByWatch 가 실제 watch 로 거칠게 보는 경우(다른 주체가 붙인 라벨, 손으로 고친 값)를
// 시간 창 없이 같은 모양의 old/new 객체로 본다.
func TestTargetEventFilter(t *testing.T) {

	at := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	entry := func(manager string, op metav1.ManagedFieldsOperationType, fields string) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{
			Manager: manager, Operation: op, APIVersion: "v1", Time: &at, FieldsType: "FieldsV1",
			FieldsV1: metav1.NewFieldsV1(fields),
		}
	}
	// 컨트롤러가 Server-Side Apply 로 쓴 대상.
	written := func() *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Name: "out-cm", Namespace: "ns",
				Labels:      map[string]string{LabelManagedBy: "octovault", LabelOVOwnerNS: "ns", LabelOVOwnerName: "out-cm"},
				Annotations: map[string]string{AnnoDataHash: "h1", AnnoOVOwnerUID: "ov-uid"},
				ManagedFields: []metav1.ManagedFieldsEntry{
					entry(FieldOwner, metav1.ManagedFieldsOperationApply,
						`{"f:data":{"f:a":{}},"f:metadata":{"f:labels":{},"f:annotations":{}}}`),
				},
			},
		}
	}

	p := targetEventFilter[*metav1.PartialObjectMetadata](nil)
	update := func(oldObj, newObj *metav1.PartialObjectMetadata) bool {
		return p.Update(event.TypedUpdateEvent[*metav1.PartialObjectMetadata]{ObjectOld: oldObj, ObjectNew: newObj})
	}

	// 다른 주체가 Update 로 라벨만 붙였다.
	labelled := written()
	labelled.Labels["injected-by-webhook"] = "yes"
	labelled.ManagedFields = append(labelled.ManagedFields,
		entry("webhook", metav1.ManagedFieldsOperationUpdate, `{"f:metadata":{"f:labels":{"f:injected-by-webhook":{}}}}`))
	assert.False(t, update(written(), labelled), "a foreign label must not trigger a reconcile")

	// 같은 주체가 이어서 값을 손으로 고쳤다.
	edited := labelled.DeepCopy()
	edited.ManagedFields[1] = entry("webhook", metav1.ManagedFieldsOperationUpdate,
		`{"f:data":{"f:a":{}},"f:metadata":{"f:labels":{"f:injected-by-webhook":{}}}}`)
	assert.True(t, update(labelled, edited), "a hand edit to managed data must trigger a reconcile")

	// 소유 표시를 바꾼 변경.
	taken := written()
	taken.Annotations[AnnoOVOwnerUID] = "other-uid"
	assert.True(t, update(written(), taken))

	assert.True(t, p.Create(event.TypedCreateEvent[*metav1.PartialObjectMetadata]{Object: written()}))
	assert.True(t, p.Delete(event.TypedDeleteEvent[*metav1.PartialObjectMetadata]{Object: written()}))
	assert.True(t, p.Generic(event.TypedGenericEvent[*metav1.PartialObjectMetadata]{Object: written()}))
}

// adopt 는 사용자가 붙여 claimTarget 의 판단을 바꾼다. adopt 를 요청하게 되는 변경에는 바로 반응한다(TargetNotOwned 는
// poll 주기에만 다시 본다). 요청을 거두는 변경(이어받은 뒤 cleanupTarget 이 지우는 것 포함)에는 반응하지 않는다.
// retained-from-uid 는 보지 않는다. 컨트롤러만 쓰고(놓아줄 때), 되가져오기는 그 OctoVault 의 spec 변경이 일으킨다.
func TestTargetChanged_Adopt(t *testing.T) {

	base := func(ann map[string]string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Annotations: ann}}
	}

	assert.True(t, targetChanged(base(nil), base(map[string]string{AnnoOVAdopt: AdoptTrue})),
		"adding adopt: \"true\" wakes the OctoVault that wants the target")
	assert.True(t,
		targetChanged(base(map[string]string{AnnoOVAdopt: "false"}), base(map[string]string{AnnoOVAdopt: AdoptTrue})))
	assert.False(t, targetChanged(base(map[string]string{AnnoOVAdopt: AdoptTrue}), base(nil)),
		"consuming adopt is the controller's own write")
	assert.False(t, targetChanged(base(nil), base(map[string]string{AnnoOVAdopt: "false"})), "a value that adopts nothing")

	assert.False(t, targetChanged(base(nil), base(map[string]string{AnnoOVRetainedFromUID: "ov-uid"})),
		"release writes it while the releasing OctoVault already targets another name")
	assert.False(t, targetChanged(base(map[string]string{AnnoOVRetainedFromUID: "ov-uid"}), base(nil)),
		"taking the target back removes it")
}

// 컨트롤러가 쓴 바로 그 버전의 이벤트는 거른다. 쓰고 나면 그 이벤트로 OctoVault 를 한 번 더 reconcile 해(GitHub 에
// 다시 묻고) 바뀐 것 없이 끝났다. 그 뒤 다른 주체가 쓴 버전은 평소대로 본다. 지워지면 기록을 지운다.
func TestTargetEventFilter_IgnoresTheControllersOwnWrite(t *testing.T) {

	var own ownWrites
	p := targetEventFilter[*metav1.PartialObjectMetadata](&own)
	version := func(rv string, labels map[string]string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
			Name: "t", Namespace: "ns", UID: "target-uid", ResourceVersion: rv, Labels: labels,
		}}
	}
	update := func(oldObj, newObj *metav1.PartialObjectMetadata) bool {
		return p.Update(event.TypedUpdateEvent[*metav1.PartialObjectMetadata]{ObjectOld: oldObj, ObjectNew: newObj})
	}

	before := version("1", map[string]string{LabelRevision: "a"})
	written := version("2", map[string]string{LabelRevision: "b"})
	require.True(t, update(before, written), "without a record, a revision change wakes the OctoVault")

	own.record(written)
	assert.False(t, update(before, written), "the controller's own write")
	assert.False(t, p.Create(event.TypedCreateEvent[*metav1.PartialObjectMetadata]{Object: written}),
		"the create event of a target the controller created")

	edited := version("3", map[string]string{LabelRevision: "x"})
	assert.True(t, update(written, edited), "a later write by someone else")

	assert.True(t, p.Delete(event.TypedDeleteEvent[*metav1.PartialObjectMetadata]{Object: written}))
	assert.False(t, own.ours(written), "deleting the target forgets it")
	assert.True(t, update(before, written))
}
