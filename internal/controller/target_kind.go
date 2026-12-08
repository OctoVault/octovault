package controller

import (
	"context"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// targetKind 대상 종류(ConfigMap, Secret)마다 다른 부분만 모은다. 값 풀기, 해시, 소유 확인, apply, 정리,
// 놓아주기, 이전 버전 이관은 한 경로가 두 종류를 함께 다룬다.
//
// data 는 두 종류 모두 map[string][]byte 로 다룬다. ConfigMap 값은 values.yaml 의 문자열이므로 바이트로
// 바꿔도 잃는 것이 없고, 해시도 같은 바이트로 계산하므로 이전과 같은 값이 나온다.
type targetKind interface {
	// name values.yaml 의 metadata.type 이자 status.resolvedType 값.
	name() string

	// newObject 빈 대상 객체.
	newObject() client.Object

	// newList 빈 대상 목록.
	newList() client.ObjectList

	// resolve values.yaml 항목 하나의 값. 외부 소스면 status.externalRefs 항목도 돌려준다.
	resolve(ctx context.Context, r *OctoVaultReconciler, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure)

	// build 새로 만들 대상.
	build(meta metav1.ObjectMeta, data map[string][]byte) client.Object

	// applyConfiguration Server-Side Apply 로 보낼 대상. existing 은 지금의 대상이다.
	applyConfiguration(name, ns string, labels, annotations map[string]string, data map[string][]byte, existing client.Object) any

	// dropUndeclared obj 에서 data 에 없는 키와 values.yaml 로 만들 수 없는 필드를 지운다. 지웠으면 true.
	dropUndeclared(obj client.Object, data map[string][]byte) bool

	// metadataCache 대상의 메타데이터만 담는 캐시. 없으면 nil(전체 객체를 r.Client 로 읽는다).
	// 대상의 전체 객체는 캐시하지 않으므로(r.Client 가 API 서버에서 읽는다), 매 reconcile 마다 하는 찾기는 이것을 쓴다.
	metadataCache(r *OctoVaultReconciler) client.Reader
}

// targetKinds 모든 대상 종류. 삭제 때 놓아주기와 이전 버전 이관은 종류와 상관없이 모두 본다.
var targetKinds = []targetKind{configMapKind{}, secretKind{}}

// targetKindOf metadata.type 에 맞는 종류. 모르는 이름이면 nil 이다. 문자열을 종류로 바꾸는 곳은 parseValues
// 하나이고, 그 뒤로는 targetKind 로 다룬다.
func targetKindOf(name string) targetKind {
	for _, k := range targetKinds {
		if k.name() == name {

			return k
		}
	}

	return nil
}

// otherTargetKinds metadata.type 이 바뀌었을 때 정리할 이전 종류들(kind 를 뺀 모든 종류). 종류 목록은
// targetKinds 하나뿐이다.
func otherTargetKinds(kind targetKind) []targetKind {

	out := make([]targetKind, 0, len(targetKinds)-1)
	for _, k := range targetKinds {
		if k.name() != kind.name() {

			out = append(out, k)
		}
	}

	return out
}

// lowerName 에러 메시지에 쓰는 이름(configmap, secret).
func lowerName(kind targetKind) string {

	return strings.ToLower(kind.name())
}

type configMapKind struct{}

func (configMapKind) name() string { return string(octovaultv1alpha1.OutputConfigMap) }

func (configMapKind) newObject() client.Object { return &corev1.ConfigMap{} }

func (configMapKind) newList() client.ObjectList { return &corev1.ConfigMapList{} }

func (configMapKind) resolve(_ context.Context, _ *OctoVaultReconciler, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	v, f := resolveConfigMapItem(key, it)
	if f != nil {

		return nil, nil, f
	}

	return []byte(v), nil, nil
}

func (configMapKind) build(meta metav1.ObjectMeta, data map[string][]byte) client.Object {

	return &corev1.ConfigMap{ObjectMeta: meta, Data: stringData(data)}
}

func (configMapKind) applyConfiguration(name, ns string, labels, annotations map[string]string, data map[string][]byte, _ client.Object) any {

	ac := corev1ac.ConfigMap(name, ns).WithLabels(labels).WithAnnotations(annotations)
	if len(data) > 0 {

		ac.WithData(stringData(data))
	}

	return ac
}

// dropUndeclared values.yaml 은 binaryData 를 만들지 않으므로, 손으로 넣은 binaryData 도 지운다(watch 가 반응하는
// 변경을 실제로 되돌리지 않으면 이벤트마다 reconcile 만 돈다).
func (configMapKind) dropUndeclared(obj client.Object, data map[string][]byte) bool {

	cm := obj.(*corev1.ConfigMap)
	changed := dropUndeclaredKeys(cm.Data, data) || len(cm.BinaryData) > 0
	cm.BinaryData = nil

	return changed
}

func (configMapKind) metadataCache(r *OctoVaultReconciler) client.Reader { return r.targetMetadata() }

type secretKind struct{}

func (secretKind) name() string { return string(octovaultv1alpha1.OutputSecret) }

func (secretKind) newObject() client.Object { return &corev1.Secret{} }

func (secretKind) newList() client.ObjectList { return &corev1.SecretList{} }

func (secretKind) resolve(ctx context.Context, r *OctoVaultReconciler, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	return r.resolveSecretItem(ctx, key, it)
}

func (secretKind) build(meta metav1.ObjectMeta, data map[string][]byte) client.Object {

	return &corev1.Secret{ObjectMeta: meta, Data: data, Type: corev1.SecretTypeOpaque}
}

// applyConfiguration type 은 바꿀 수 없는 필드다. 이어받은 Secret 의 type 을 그대로 선언해, 소유는 하되 바꾸지 않는다.
func (secretKind) applyConfiguration(name, ns string, labels, annotations map[string]string, data map[string][]byte, existing client.Object) any {

	secretType := existing.(*corev1.Secret).Type
	if secretType == "" {

		secretType = corev1.SecretTypeOpaque
	}

	ac := corev1ac.Secret(name, ns).WithLabels(labels).WithAnnotations(annotations).WithType(secretType)
	if len(data) > 0 {

		ac.WithData(data)
	}

	return ac
}

func (secretKind) dropUndeclared(obj client.Object, data map[string][]byte) bool {

	return dropUndeclaredKeys(obj.(*corev1.Secret).Data, data)
}

func (secretKind) metadataCache(r *OctoVaultReconciler) client.Reader { return r.targetMetadata() }

// stringData ConfigMap 의 data.
func stringData(data map[string][]byte) map[string]string {

	out := make(map[string]string, len(data))
	for k, v := range data {

		out[k] = string(v)
	}

	return out
}

// dropUndeclaredKeys have 에서 want 에 없는 키를 지운다. 지웠으면 true.
func dropUndeclaredKeys[V, W any](have map[string]V, want map[string]W) bool {

	changed := false
	for k := range have {
		if _, ok := want[k]; !ok {

			delete(have, k)
			changed = true
		}
	}

	return changed
}

// newMetadata kind 의 메타데이터만 담는 빈 객체.
func newMetadata(kind targetKind) *metav1.PartialObjectMetadata {

	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind(kind.name()))

	return m
}

// targetMetadata 대상 메타데이터 캐시. 없으면 nil 인터페이스(nil cache.Cache 를 감싸지 않는다).
func (r *OctoVaultReconciler) targetMetadata() client.Reader {
	if r.TargetMetadata == nil {

		return nil
	}

	return r.TargetMetadata
}
