package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"

	corev1 "k8s.io/api/core/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

func TestTargetKinds(t *testing.T) {

	cm := targetKindOf(string(octovaultv1alpha1.OutputConfigMap))
	sec := targetKindOf(string(octovaultv1alpha1.OutputSecret))
	assert.IsType(t, configMapKind{}, cm)
	assert.IsType(t, secretKind{}, sec)
	assert.Nil(t, targetKindOf("Nope"))

	assert.Equal(t, []targetKind{sec}, otherTargetKinds(cm))
	assert.Equal(t, []targetKind{cm}, otherTargetKinds(sec))
	assert.Equal(t, "configmap", lowerName(cm))
	assert.Equal(t, "secret", lowerName(sec))

	assert.IsType(t, &corev1.ConfigMap{}, cm.newObject())
	assert.IsType(t, &corev1.SecretList{}, sec.newList())
}

func TestTargetKinds_DropUndeclared(t *testing.T) {

	want := map[string][]byte{"keep": []byte("v")}

	cmObj := &corev1.ConfigMap{Data: map[string]string{"keep": "v"}, BinaryData: map[string][]byte{"bin": {1}}}
	assert.True(t, configMapKind{}.dropUndeclared(cmObj, want), "binaryData is never declared")
	assert.Nil(t, cmObj.BinaryData)
	assert.False(t, configMapKind{}.dropUndeclared(cmObj, want))

	secObj := &corev1.Secret{Data: map[string][]byte{"keep": []byte("v"), "extra": []byte("x")}}
	assert.True(t, secretKind{}.dropUndeclared(secObj, want))
	assert.Equal(t, want, secObj.Data)
}

// Secret 의 type 은 바꿀 수 없으므로 이어받은 Secret 의 type 을 그대로 선언한다. 없으면 Opaque.
func TestSecretKind_ApplyConfigurationKeepsType(t *testing.T) {

	ac := secretKind{}.applyConfiguration("n", "ns", nil, nil, nil, &corev1.Secret{Type: "example.com/custom"})
	assert.Equal(t, corev1.SecretType("example.com/custom"), *ac.(*corev1ac.SecretApplyConfiguration).Type)

	ac = secretKind{}.applyConfiguration("n", "ns", nil, nil, nil, &corev1.Secret{})
	assert.Equal(t, corev1.SecretTypeOpaque, *ac.(*corev1ac.SecretApplyConfiguration).Type)
}
