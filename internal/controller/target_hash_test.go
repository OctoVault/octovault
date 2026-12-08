package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// targetSecretDataHash ov 의 대상 Secret 에 기록된 data 해시(AnnoDataHash).
func targetSecretDataHash(t *testing.T, cl client.Client, ov *octovaultv1alpha1.OctoVault) string {
	t.Helper()

	var sec corev1.Secret
	require.NoError(t,
		cl.Get(context.Background(), client.ObjectKey{Namespace: ov.Namespace, Name: ov.Spec.TargetName}, &sec))

	return sec.Annotations[AnnoDataHash]
}
