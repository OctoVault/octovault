package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// fakeNcpProvider 받은 ref 를 기록한다. values 는 secret -> stage -> 값.
type fakeNcpProvider struct {
	calls   []ncpsm.SecretRef
	values  map[string]map[string]string
	version string
	err     error
}

func (p *fakeNcpProvider) GetSecret(_ context.Context, ref ncpsm.SecretRef) ([]byte, ncpsm.Meta, error) {

	p.calls = append(p.calls, ref)
	secretID, stage := ref.Secret, ref.Stage
	if p.err != nil {

		return nil, ncpsm.Meta{}, p.err
	}

	v, ok := p.values[secretID][stage]
	if !ok {

		return nil, ncpsm.Meta{}, errors.New("no such stage")
	}

	return []byte(v), ncpsm.Meta{
		Stage:     map[string]string{"active": "ACTIVE", "previous": "PREVIOUS", "pending": "PENDING"}[stage],
		VersionID: p.version,
	}, nil
}

func (p *fakeNcpProvider) ExtractJSONKey(value []byte, jsonKey string) ([]byte, error) {
	return ncpsm.ExtractJSONKey(value, jsonKey)
}

const ncpTestSecretID = "82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420"

var ncpSecretYAML = []byte(`
metadata:
  type: Secret
spec:
  data:
    - key: WHOLE
      type: NcpSecretManager
      name: 82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420
    - key: TEST_KEY
      type: NcpSecretManager
      name: 82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420
      jsonKey: test-key
    - key: OLD
      type: NcpSecretManager
      name: 82b4c373db2252e49d7bfc37e1b834ea641ec1732dd7e1b212c5181e2665b420
      stage: previous
      jsonKey: test-key
`)

func TestOctoVault_NcpSecretManager_SyncsValuesAndStatus(t *testing.T) {

	ctx := context.Background()
	const path = "values/ncp.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: ncpSecretYAML}, rev: "rev1"})
	ncp := &fakeNcpProvider{version: "2025-07-22T04:37:01.411Z", values: map[string]map[string]string{ncpTestSecretID: {
		"active":   `{"test-key":"test-value"}`,
		"previous": `{"test-key":"old-value"}`,
	}}}
	rec.NcpSM = ncp

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	// stage 를 생략하면 active 로 넘긴다.
	assert.Equal(t, []ncpsm.SecretRef{
		{Secret: ncpTestSecretID, Stage: "active"}, {Secret: ncpTestSecretID, Stage: "active"}, {Secret: ncpTestSecretID, Stage: "previous"},
	}, ncp.calls)

	var sec corev1.Secret
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &sec))
	assert.Equal(t, `{"test-key":"test-value"}`, string(sec.Data["WHOLE"]))
	assert.Equal(t, "test-value", string(sec.Data["TEST_KEY"]))
	assert.Equal(t, "old-value", string(sec.Data["OLD"]))

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
	require.Len(t, updated.Status.ExternalRefs, 3)
	// 사용자에게 보이는 값이므로 상수가 아니라 문자열로 고정한다.
	assert.Equal(t, octovaultv1alpha1.ExternalRefStatus{
		Provider: "NcpSecretManager", Name: ncpTestSecretID, VersionID: "2025-07-22T04:37:01.411Z", VersionStages: []string{"PREVIOUS"}, Key: "OLD",
	}, updated.Status.ExternalRefs[2])
	assert.Contains(t, updated.Status.ExternalRefsSummary, "TEST_KEY="+ncpTestSecretID+"@2025-07-22T04:37:01.411Z[ACTIVE]")
}

// 같은 값으로 교체돼도(데이터 해시는 그대로) 버전이 바뀌면 status.externalRefs 가 갱신돼야 한다.
func TestOctoVault_NcpSecretManager_RotationIsRecorded(t *testing.T) {

	ctx := context.Background()
	const path = "values/ncp.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: ncpSecretYAML}, rev: "rev1"})
	ncp := &fakeNcpProvider{version: "2025-07-22T04:37:01.411Z", values: map[string]map[string]string{ncpTestSecretID: {
		"active":   `{"test-key":"test-value"}`,
		"previous": `{"test-key":"old-value"}`,
	}}}
	rec.NcpSM = ncp
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	get := func() octovaultv1alpha1.OctoVault {

		var o octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &o))

		return o
	}

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	first := get()

	ncp.version = "2025-10-20T03:00:00.000Z"
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	second := get()

	assert.Equal(t, first.Status.AppliedDataHash, second.Status.AppliedDataHash)
	assert.Equal(t, "2025-10-20T03:00:00.000Z", second.Status.ExternalRefs[0].VersionID)
	assert.NotEqual(t, first.Status.ExternalRefsSummary, second.Status.ExternalRefsSummary)
}

func TestOctoVault_ConfigMap_RejectsExternalSource(t *testing.T) {

	ctx := context.Background()
	const path = "values/cm.yaml"
	yaml := []byte(`
metadata:
  type: ConfigMap
spec:
  data:
    - key: PLAIN
      value: v
    - key: TOKEN
      type: NcpSecretManager
      name: ` + ncpTestSecretID + "\n")

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: yaml}, rev: "rev1"})
	ncp := &fakeNcpProvider{values: map[string]map[string]string{ncpTestSecretID: {"active": "secret"}}}
	rec.NcpSM = ncp

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	require.NotNil(t, cond)
	assert.Equal(t, "UnsupportedDataType", cond.Reason)
	assert.Empty(t, ncp.calls)

	var cm corev1.ConfigMap
	assert.True(t, apierrors.IsNotFound(cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm)))
}

// ConfigMap 은 평문이므로 외부 시크릿 소스를 받지 않는다. 예전에는 빈 값으로 조용히 써졌다.
func TestResolveConfigMapItem(t *testing.T) {

	cases := []struct {
		name       string
		it         valuesItem
		want       string
		wantReason string
	}{
		{name: "text", it: valuesItem{Value: "v"}, want: "v"},
		{name: "explicit text", it: valuesItem{Type: " Text ", Value: "v"}, want: "v"},
		{name: "blank stage is not a stage", it: valuesItem{Value: "v", Stage: "  "}, want: "v"},
		{name: "stage", it: valuesItem{Value: "v", Stage: "active"}, wantReason: "InvalidData"},
		{name: "ncpEndpoint", it: valuesItem{Value: "v", NcpEndpoint: "kr"}, wantReason: "InvalidData"},
		{name: "ncp", it: valuesItem{Type: "NcpSecretManager", Name: "id1"}, wantReason: "UnsupportedDataType"},
		{name: "aws", it: valuesItem{Type: "AwsSecretManager", Name: "x"}, wantReason: "UnsupportedDataType"},
	}
	for _, tc := range cases {
		v, f := resolveConfigMapItem("K", tc.it)
		if tc.wantReason != "" {

			require.NotNil(t, f, tc.name)
			assert.Equal(t, tc.wantReason, f.reason, tc.name)
			continue
		}
		require.Nil(t, f, tc.name)
		assert.Equal(t, tc.want, v, tc.name)
	}
}

func TestOctoVault_NcpSecretManager_NotConfigured(t *testing.T) {

	ctx := context.Background()
	const path = "values/ncp.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: ncpSecretYAML}, rev: "rev1"})

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	require.NotNil(t, cond)
	assert.Equal(t, "NcpNotConfigured", cond.Reason)
}

// fakeAwsSM AwsSecretManager 경로가 리팩터 뒤에도 그대로인지 확인한다.
type fakeAwsSM struct {
	value string
	meta  awssm.Meta
	err   error
}

func (f *fakeAwsSM) GetSecret(context.Context, string) ([]byte, awssm.Meta, error) {
	return []byte(f.value), f.meta, f.err
}

func (f *fakeAwsSM) ExtractJSONKey(value []byte, jsonKey string) ([]byte, error) {
	return (&awssm.Provider{}).ExtractJSONKey(value, jsonKey)
}

func TestResolveSecretItem(t *testing.T) {

	ctx := context.Background()
	fetchErr := errors.New("boom")

	cases := []struct {
		name       string
		rec        *OctoVaultReconciler
		it         valuesItem
		wantVal    string
		wantRef    *octovaultv1alpha1.ExternalRefStatus
		wantReason string
		wantMsg    string
		noCall     bool
		wantCall   *ncpsm.SecretRef
	}{
		{name: "text", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v"}, wantVal: "v"},
		{name: "text with blank stage", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", Stage: " "}, wantVal: "v"},
		{name: "text rejects stage", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", Stage: "active"},
			wantReason: "InvalidData", wantMsg: "stage is only supported for NcpSecretManager"},
		{name: "unsupported type", rec: &OctoVaultReconciler{}, it: valuesItem{Type: "Vault"},
			wantReason: "UnsupportedDataType", wantMsg: `unsupported data.type "Vault"`},

		{name: "aws sm", rec: &OctoVaultReconciler{AwsSM: &fakeAwsSM{value: `{"a":"b"}`, meta: awssm.Meta{VersionID: "v1", VersionStages: []string{"AWSPREVIOUS", "AWSCURRENT"}}}},
			it: valuesItem{Type: "AwsSecretManager", Name: "prod/x", JSONKey: "a"}, wantVal: "b",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "AwsSecretsManager", Name: "prod/x", VersionID: "v1", VersionStages: []string{"AWSCURRENT", "AWSPREVIOUS"}, Key: "K"}},
		{name: "aws sm not configured", rec: &OctoVaultReconciler{}, it: valuesItem{Type: "AwsSecretManager", Name: "x"},
			wantReason: "AwsNotConfigured"},
		{name: "aws sm rejects stage", rec: &OctoVaultReconciler{AwsSM: &fakeAwsSM{value: "v"}}, it: valuesItem{Type: "AwsSecretManager", Name: "x", Stage: "active"},
			wantReason: "InvalidData", wantMsg: "stage is only supported for NcpSecretManager"},
		{name: "aws sm fetch error", rec: &OctoVaultReconciler{AwsSM: &fakeAwsSM{err: fetchErr}}, it: valuesItem{Type: "AwsSecretManager", Name: "x"},
			wantReason: "AwsSecretFetchFailed", wantMsg: "boom"},

		{name: "ncp missing name", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{}}, it: valuesItem{Type: "NcpSecretManager"},
			wantReason: "InvalidData", wantMsg: "missing 'name'", noCall: true},
		{name: "ncp invalid stage is rejected before calling", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{}}, it: valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "latest"},
			wantReason: "InvalidData", wantMsg: "unsupported stage", noCall: true},
		{name: "ncp fetch error", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{err: fetchErr}}, it: valuesItem{Type: "ncpsecretmanager", Name: "id1"},
			wantReason: "NcpSecretFetchFailed", wantMsg: "boom"},
		{name: "ncp jsonKey error", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{values: map[string]map[string]string{"id1": {"active": `{"a":"b"}`}}}},
			it: valuesItem{Type: "NcpSecretManager", Name: "id1", JSONKey: "missing"}, wantReason: "NcpSecretJSONKeyError"},
		{name: "ncp stage is case-insensitive", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{version: "v9", values: map[string]map[string]string{"id1": {"pending": "p"}}}},
			it: valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "PENDING"}, wantVal: "p",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "NcpSecretManager", Name: "id1", VersionID: "v9", VersionStages: []string{"PENDING"}, Key: "K"}},
		{name: "ncp blank stage is active", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{values: map[string]map[string]string{"id1": {"active": "a"}}}},
			it: valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "  "}, wantVal: "a",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "NcpSecretManager", Name: "id1", VersionStages: []string{"ACTIVE"}, Key: "K"}},
		{name: "ncp endpoint is passed normalized", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{values: map[string]map[string]string{"db-pass": {"active": "a"}}}},
			it: valuesItem{Type: "NcpSecretManager", Name: "db-pass", NcpEndpoint: " KR-Global "}, wantVal: "a", wantCall: &ncpsm.SecretRef{Endpoint: "kr-global", Secret: "db-pass", Stage: "active"},
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "NcpSecretManager", Name: "db-pass", VersionStages: []string{"ACTIVE"}, Key: "K"}},
		{name: "ncp unknown endpoint is rejected before calling", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{}},
			it: valuesItem{Type: "NcpSecretManager", Name: "id1", NcpEndpoint: "https://evil.example"}, wantReason: "InvalidData", wantMsg: "unknown NCP endpoint", noCall: true},
		{name: "ncp endpoint not allowed", rec: &OctoVaultReconciler{NcpSM: &fakeNcpProvider{err: fmt.Errorf("%w: \"kr-global\"", ncpsm.ErrEndpointNotAllowed)}},
			it: valuesItem{Type: "NcpSecretManager", Name: "id1", NcpEndpoint: "kr-global"}, wantReason: "NcpEndpointNotAllowed", wantMsg: "NCP_SM_ALLOWED_ENDPOINTS"},
		{name: "text rejects ncpEndpoint", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", NcpEndpoint: "kr"},
			wantReason: "InvalidData", wantMsg: "ncpEndpoint is only supported for NcpSecretManager"},
		{name: "aws rejects ncpEndpoint", rec: &OctoVaultReconciler{AwsSM: &fakeAwsSM{value: "v"}}, it: valuesItem{Type: "AwsSecretManager", Name: "x", NcpEndpoint: "kr"},
			wantReason: "InvalidData", wantMsg: "ncpEndpoint is only supported for NcpSecretManager"},
	}
	for _, tc := range cases {
		val, ref, f := tc.rec.resolveSecretItem(ctx, "K", tc.it)
		if tc.wantReason != "" {

			require.NotNil(t, f, tc.name)
			assert.Equal(t, tc.wantReason, f.reason, tc.name)
			assert.Contains(t, f.message, tc.wantMsg, tc.name)
			if tc.noCall {

				assert.Empty(t, tc.rec.NcpSM.(*fakeNcpProvider).calls, tc.name)
			}
			continue
		}

		require.Nil(t, f, tc.name)
		assert.Equal(t, tc.wantVal, string(val), tc.name)
		assert.Equal(t, tc.wantRef, ref, tc.name)
		if tc.wantCall != nil {

			assert.Equal(t, []ncpsm.SecretRef{*tc.wantCall}, tc.rec.NcpSM.(*fakeNcpProvider).calls, tc.name)
		}
	}
}
