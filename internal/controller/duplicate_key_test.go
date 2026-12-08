package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// 앞뒤 공백을 뗀 키가 겹치면 뒤 항목이 앞 항목을 조용히 덮어썼다. API 서버가 받지 않는 키는 apply 가
// 매번 같은 이유로 실패했다. 둘 다 values.yaml 을 고치기 전까지 결과가 같으므로 parseValues 가
// InvalidData 로 알리고 poll 주기로 물러나야 한다.

func TestValidateDataKeys(t *testing.T) {

	cases := []struct {
		name    string
		items   []valuesItem
		wantMsg string
	}{
		{name: "unique", items: []valuesItem{{Key: "a"}, {Key: "b"}}},
		{name: "valid key characters", items: []valuesItem{{Key: "a.b_c-D9"}, {Key: " padded "}}},
		{name: "empty", items: []valuesItem{{Key: "a"}, {Key: "  "}}, wantMsg: "data[1].key must be non-empty"},
		{name: "space inside", items: []valuesItem{{Key: "my key"}}, wantMsg: `data[0].key "my key" is not a valid key`},
		{name: "slash", items: []valuesItem{{Key: "a/b"}}, wantMsg: `data[0].key "a/b" is not a valid key`},
		{name: "duplicate", items: []valuesItem{{Key: "a"}, {Key: "a"}}, wantMsg: `duplicate data.key "a": data[0].key "a" and data[1].key "a"`},
		{name: "duplicate after trim", items: []valuesItem{{Key: "a"}, {Key: "b"}, {Key: " a "}}, wantMsg: `duplicate data.key "a": data[0].key "a" and data[2].key " a "`},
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
			assert.Contains(t, f.msg, tc.wantMsg)
		})
	}
}

// parseValues 가 키를 검사하므로 그 결과를 쓰는 모든 곳이 검사된 문서를 받는다.
func TestParseValues_RejectsInvalidDataKeys(t *testing.T) {

	_, typ, f := parseValues([]byte(`
metadata:
  type: ConfigMap
spec:
  data:
    - key: dup
      value: first
    - key: dup
      value: second
`))
	require.NotNil(t, f)
	assert.Equal(t, "InvalidData", f.reason)
	assert.Empty(t, typ)
}

func TestOctoVault_InvalidDataKey_RejectedWithInvalidData(t *testing.T) {

	cases := []struct {
		name    string
		yaml    string
		target  client.Object
		wantMsg string
	}{
		{name: "ConfigMap duplicate", target: &corev1.ConfigMap{}, wantMsg: `duplicate data.key "dup"`, yaml: `
metadata:
  type: ConfigMap
spec:
  data:
    - key: dup
      value: first
    - key: " dup "
      value: second
`},
		{name: "Secret duplicate", target: &corev1.Secret{}, wantMsg: `duplicate data.key "dup"`, yaml: `
metadata:
  type: Secret
spec:
  data:
    - key: dup
      value: first
    - key: " dup "
      value: second
`},
		{name: "ConfigMap invalid key", target: &corev1.ConfigMap{}, wantMsg: `"my key" is not a valid key`, yaml: `
metadata:
  type: ConfigMap
spec:
  data:
    - key: my key
      value: v
`},
		{name: "Secret invalid key", target: &corev1.Secret{}, wantMsg: `"a/b" is not a valid key`, yaml: `
metadata:
  type: Secret
spec:
  data:
    - key: a/b
      value: v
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
			assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)

			var updated octovaultv1alpha1.OctoVault
			require.NoError(t, cl.Get(ctx, key, &updated))
			cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady)
			require.NotNil(t, cond)
			assert.Equal(t, "InvalidData", cond.Reason)
			assert.Contains(t, updated.Status.Message, tc.wantMsg)

			err = cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, tc.target)
			assert.True(t, client.IgnoreNotFound(err) == nil && err != nil, "target must not be applied")
		})
	}
}

// 키 검사는 값을 풀기 전에 한다. 잘못된 문서 때문에 외부 소스를 조회하면 조회가 헛일이고 throttling 을 부른다.
func TestOctoVault_DuplicateKey_DoesNotQueryExternalSources(t *testing.T) {

	ctx := context.Background()
	const path = "values/dup-key-external.yaml"
	yaml := `
metadata:
  type: Secret
spec:
  data:
    - key: dup
      type: NcpSecretManager
      name: id1
    - key: dup
      type: NcpSecretManager
      name: id2
`
	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: []byte(yaml)}, rev: "rev1"})
	ncp := &fakeNcpProvider{values: map[string]map[string]string{"id1": {"active": "a"}, "id2": {"active": "b"}}}
	rec.NcpSM = ncp
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))
	cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady)
	require.NotNil(t, cond)
	assert.Equal(t, "InvalidData", cond.Reason)
	assert.Empty(t, ncp.calls, "external sources must not be queried for an invalid document")
}
