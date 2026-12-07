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

// 앞뒤 공백을 뗀 키가 겹치면 뒤 항목이 앞 항목을 조용히 덮어썼다. values.yaml 을 고치기 전까지
// 결과가 같으므로 InvalidData 로 알리고 poll 주기로 물러나야 한다.

func TestValidateDataKeys(t *testing.T) {

	cases := []struct {
		name    string
		items   []valuesItem
		wantMsg string
	}{
		{name: "unique", items: []valuesItem{{Key: "a"}, {Key: "b"}}},
		{name: "empty", items: []valuesItem{{Key: "  "}}, wantMsg: "data.key must be non-empty"},
		{name: "duplicate", items: []valuesItem{{Key: "a"}, {Key: "a"}}, wantMsg: `duplicate data.key "a"`},
		{name: "duplicate after trim", items: []valuesItem{{Key: "a"}, {Key: " a "}}, wantMsg: `duplicate data.key "a"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			f := validateDataKeys(tc.items)
			if tc.wantMsg == "" {

				assert.Nil(t, f)
				return
			}

			require.NotNil(t, f)
			assert.Equal(t, "InvalidData", f.reason)
			assert.Equal(t, tc.wantMsg, f.message)
		})
	}
}

func TestOctoVault_DuplicateKey_RejectedWithInvalidData(t *testing.T) {

	cases := []struct {
		name   string
		yaml   string
		target client.Object
	}{
		{name: "ConfigMap", target: &corev1.ConfigMap{}, yaml: `
metadata:
  type: ConfigMap
spec:
  data:
    - key: dup
      value: first
    - key: " dup "
      value: second
`},
		{name: "Secret", target: &corev1.Secret{}, yaml: `
metadata:
  type: Secret
spec:
  data:
    - key: dup
      value: first
    - key: " dup "
      value: second
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/dup-key.yaml"

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: []byte(tc.yaml)}, rev: "rev1"})
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

			res, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			require.NoError(t, err)
			assert.Equal(t, DefaultPollInterval, res.RequeueAfter)

			var updated octovaultv1alpha1.OctoVault
			require.NoError(t, cl.Get(ctx, key, &updated))
			assert.Equal(t, "InvalidData", updated.Status.Conditions[0].Reason)
			assert.Contains(t, updated.Status.Message, `"dup"`)

			err = cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, tc.target)
			assert.True(t, client.IgnoreNotFound(err) == nil && err != nil, "target must not be applied")
		})
	}
}
