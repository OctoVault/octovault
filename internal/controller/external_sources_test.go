package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/extsrc"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// fakeSource 테스트용 외부 소스. 받은 ref 를 모두 기록하고 fetch 의 결과를 돌려준다. provider 마다 가짜를 따로
// 두지 않는다. 컨트롤러가 provider 에 넘기는 것은 extsrc.Ref 하나뿐이다.
type fakeSource struct {
	refs  []extsrc.Ref
	fetch func(ref extsrc.Ref) (extsrc.Value, error)
}

func (f *fakeSource) Fetch(_ context.Context, ref extsrc.Ref) (extsrc.Value, error) {

	f.refs = append(f.refs, ref)

	return f.fetch(ref)
}

// last 마지막으로 받은 ref. 받은 것이 없으면 빈 값.
func (f *fakeSource) last() extsrc.Ref {
	if len(f.refs) == 0 {

		return extsrc.Ref{}
	}

	return f.refs[len(f.refs)-1]
}

// names 받은 ref 의 Name. 받은 것이 없으면 nil.
func (f *fakeSource) names() []string {
	if len(f.refs) == 0 {

		return nil
	}

	out := make([]string, 0, len(f.refs))
	for _, ref := range f.refs {
		out = append(out, ref.Name)
	}

	return out
}

// stages 받은 ref 의 (Name, Stage).
func (f *fakeSource) stages() [][2]string {

	out := make([][2]string, 0, len(f.refs))
	for _, ref := range f.refs {
		out = append(out, [2]string{ref.Name, ref.Stage})
	}

	return out
}

// staticSource 무엇을 받든 v 와 err 를 돌려준다.
func staticSource(v extsrc.Value, err error) *fakeSource {
	return &fakeSource{fetch: func(extsrc.Ref) (extsrc.Value, error) { return v, err }}
}

// textSource 무엇을 받든 text 를 돌려준다.
func textSource(text string) *fakeSource {
	return staticSource(extsrc.Value{Data: []byte(text)}, nil)
}

// errSource 언제나 err 로 실패한다.
func errSource(err error) *fakeSource {
	return staticSource(extsrc.Value{}, err)
}

// nameEchoSource name 마다 "value-of-<name>" 과 version 을 돌려준다.
func nameEchoSource(version string) *fakeSource {
	return &fakeSource{fetch: func(ref extsrc.Ref) (extsrc.Value, error) {
		return extsrc.Value{Data: []byte("value-of-" + ref.Name), VersionID: version}, nil
	}}
}

// stagedSource NCP 처럼 이름과 스테이지로 값을 고른다. values 는 name -> stage -> 값이고, 응답의 스테이지 이름은
// 대문자다. 없는 스테이지는 에러다.
func stagedSource(version string, values map[string]map[string]string) *fakeSource {
	return &fakeSource{fetch: func(ref extsrc.Ref) (extsrc.Value, error) {

		v, ok := values[ref.Name][ref.Stage]
		if !ok {

			return extsrc.Value{}, errors.New("no such stage")
		}

		return extsrc.Value{Data: []byte(v), VersionID: version, VersionStages: []string{strings.ToUpper(ref.Stage)}}, nil
	}}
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

	fx := newFixture(t, withValues(path, ncpSecretYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ncp := stagedSource("2025-07-22T04:37:01.411Z", map[string]map[string]string{ncpTestSecretID: {
		"active":   `{"test-key":"test-value"}`,
		"previous": `{"test-key":"old-value"}`,
	}})
	rec.NcpSM = ncp

	_, err := rec.Reconcile(ctx,
		reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	// stage 를 생략하면 active 로 넘긴다.
	assert.Equal(t, [][2]string{{ncpTestSecretID, "active"}, {ncpTestSecretID, "active"},
		{ncpTestSecretID, "previous"}}, ncp.stages())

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
		Provider: "NcpSecretManager", Name: ncpTestSecretID, VersionID: "2025-07-22T04:37:01.411Z",
		VersionStages: []string{"PREVIOUS"}, Key: "OLD",
	}, updated.Status.ExternalRefs[2])
	assert.Contains(t, updated.Status.ExternalRefsSummary, "TEST_KEY="+ncpTestSecretID+"@2025-07-22T04:37:01.411Z[ACTIVE]")
}

// 같은 값으로 교체돼도(데이터 해시는 그대로) 버전이 바뀌면 status.externalRefs 가 갱신돼야 한다.
func TestOctoVault_NcpSecretManager_RotationIsRecorded(t *testing.T) {

	ctx := context.Background()
	const path = "values/ncp.yaml"

	fx := newFixture(t, withValues(path, ncpSecretYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	values := map[string]map[string]string{ncpTestSecretID: {
		"active":   `{"test-key":"test-value"}`,
		"previous": `{"test-key":"old-value"}`,
	}}
	ncp := stagedSource("2025-07-22T04:37:01.411Z", values)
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
	firstHash := targetSecretDataHash(t, cl, ov)

	ncp.fetch = stagedSource("2025-10-20T03:00:00.000Z", values).fetch
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	second := get()

	assert.Equal(t, firstHash, targetSecretDataHash(t, cl, ov), "value did not change")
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

	fx := newFixture(t, withValues(path, yaml))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ncp := stagedSource("", map[string]map[string]string{ncpTestSecretID: {"active": "secret"}})
	rec.NcpSM = ncp

	_, err := rec.Reconcile(ctx,
		reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	require.NotNil(t, cond)
	assert.Equal(t, "UnsupportedDataType", cond.Reason)
	assert.Empty(t, ncp.refs)

	var cm corev1.ConfigMap
	assert.True(t,
		apierrors.IsNotFound(cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm)))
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
		{name: "ncp", it: valuesItem{Type: "NcpSecretManager", Name: "id1"}, wantReason: "UnsupportedDataType"},
		{name: "aws", it: valuesItem{Type: "AwsSecretManager", Name: "x"}, wantReason: "UnsupportedDataType"},
	}
	for _, tc := range cases {
		v, ref, f := configMapKind{}.resolve(context.Background(), &OctoVaultReconciler{}, "K", tc.it)
		assert.Nil(t, ref, tc.name)
		if tc.wantReason != "" {

			require.NotNil(t, f, tc.name)
			assert.Equal(t, tc.wantReason, f.reason, tc.name)
			continue
		}
		require.Nil(t, f, tc.name)
		assert.Equal(t, tc.want, string(v), tc.name)
	}
}

func TestOctoVault_NcpSecretManager_NotConfigured(t *testing.T) {

	ctx := context.Background()
	const path = "values/ncp.yaml"

	fx := newFixture(t, withValues(path, ncpSecretYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx,
		reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	require.NotNil(t, cond)
	assert.Equal(t, "NcpNotConfigured", cond.Reason)
}

func TestResolveSecretItem(t *testing.T) {

	ctx := noAllowlistCtx()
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
	}{
		{name: "text", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v"}, wantVal: "v"},
		{name: "text with blank stage", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", Stage: " "}, wantVal: "v"},
		{name: "text rejects stage", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", Stage: "active"},
			wantReason: "InvalidData", wantMsg: "stage is not supported for data.type Text"},
		{name: "text rejects jsonKey", rec: &OctoVaultReconciler{}, it: valuesItem{Value: "v", JSONKey: "a"},
			wantReason: "InvalidData", wantMsg: "jsonKey is not supported for data.type Text"},
		{name: "text rejects name", rec: &OctoVaultReconciler{}, it: valuesItem{Type: "Text", Name: "x"},
			wantReason: "InvalidData", wantMsg: "name is not supported for data.type Text"},
		{name: "unsupported type", rec: &OctoVaultReconciler{}, it: valuesItem{Type: "Vault"},
			wantReason: "UnsupportedDataType", wantMsg: `unsupported data.type "Vault"`},

		{name: "aws sm", rec: &OctoVaultReconciler{AwsSM: staticSource(extsrc.Value{Data: []byte(`{"a":"b"}`),
			VersionID: "v1", VersionStages: []string{"AWSPREVIOUS", "AWSCURRENT"}}, nil)},
			it: valuesItem{Type: "AwsSecretManager", Name: "prod/x", JSONKey: "a"}, wantVal: "b",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "AwsSecretsManager", Name: "prod/x",
				VersionID: "v1", VersionStages: []string{"AWSCURRENT", "AWSPREVIOUS"}, Key: "K"}},
		{name: "aws sm not configured", rec: &OctoVaultReconciler{}, it: valuesItem{Type: "AwsSecretManager", Name: "x"},
			wantReason: "AwsNotConfigured"},
		{name: "aws sm rejects stage", rec: &OctoVaultReconciler{AwsSM: textSource("v")},
			it:         valuesItem{Type: "AwsSecretManager", Name: "x", Stage: "active"},
			wantReason: "InvalidData", wantMsg: "stage is not supported for data.type AwsSecretManager"},
		{name: "aws sm rejects withDecryption", rec: &OctoVaultReconciler{AwsSM: textSource("v")},
			it:         valuesItem{Type: "AwsSecretManager", Name: "x", WithDecryption: new(false)},
			wantReason: "InvalidData", wantMsg: "withDecryption is not supported for data.type AwsSecretManager"},
		{name: "aws sm rejects value", rec: &OctoVaultReconciler{AwsSM: textSource("v")},
			it:         valuesItem{Type: "AwsSecretManager", Name: "x", Value: "ignored"},
			wantReason: "InvalidData", wantMsg: "value is not supported for data.type AwsSecretManager"},
		{name: "ncp rejects withDecryption", rec: &OctoVaultReconciler{NcpSM: stagedSource("", nil)},
			it:         valuesItem{Type: "NcpSecretManager", Name: "id1", WithDecryption: new(true)},
			wantReason: "InvalidData", wantMsg: "withDecryption is not supported", noCall: true},
		{name: "aws sm fetch error", rec: &OctoVaultReconciler{AwsSM: errSource(fetchErr)},
			it:         valuesItem{Type: "AwsSecretManager", Name: "x"},
			wantReason: "AwsSecretFetchFailed", wantMsg: "boom"},

		{name: "ncp missing name", rec: &OctoVaultReconciler{NcpSM: stagedSource("", nil)},
			it:         valuesItem{Type: "NcpSecretManager"},
			wantReason: "InvalidData", wantMsg: "missing 'name'", noCall: true},
		{name: "ncp invalid stage is rejected before calling", rec: &OctoVaultReconciler{NcpSM: stagedSource("", nil)},
			it:         valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "latest"},
			wantReason: "InvalidData", wantMsg: "unsupported stage", noCall: true},
		{name: "ncp fetch error", rec: &OctoVaultReconciler{NcpSM: errSource(fetchErr)},
			it:         valuesItem{Type: "ncpsecretmanager", Name: "id1"},
			wantReason: "NcpSecretFetchFailed", wantMsg: "boom"},
		{name: "ncp jsonKey error",
			rec: &OctoVaultReconciler{NcpSM: stagedSource("", map[string]map[string]string{"id1": {"active": `{"a":"b"}`}})},
			it:  valuesItem{Type: "NcpSecretManager", Name: "id1", JSONKey: "missing"}, wantReason: "NcpSecretJSONKeyError"},
		{name: "ncp stage is case-insensitive",
			rec: &OctoVaultReconciler{NcpSM: stagedSource("v9", map[string]map[string]string{"id1": {"pending": "p"}})},
			it:  valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "PENDING"}, wantVal: "p",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "NcpSecretManager", Name: "id1", VersionID: "v9",
				VersionStages: []string{"PENDING"}, Key: "K"}},
		{name: "ncp blank stage is active",
			rec: &OctoVaultReconciler{NcpSM: stagedSource("", map[string]map[string]string{"id1": {"active": "a"}})},
			it:  valuesItem{Type: "NcpSecretManager", Name: "id1", Stage: "  "}, wantVal: "a",
			wantRef: &octovaultv1alpha1.ExternalRefStatus{Provider: "NcpSecretManager", Name: "id1",
				VersionStages: []string{"ACTIVE"}, Key: "K"}},
	}
	for _, tc := range cases {
		val, ref, f := tc.rec.resolveItem(ctx, "K", tc.it, true)
		if tc.wantReason != "" {

			require.NotNil(t, f, tc.name)
			assert.Equal(t, tc.wantReason, f.reason, tc.name)
			assert.Contains(t, f.msg, tc.wantMsg, tc.name)
			if tc.noCall {

				assert.Empty(t, tc.rec.NcpSM.(*fakeSource).refs, tc.name)
			}
			continue
		}

		require.Nil(t, f, tc.name)
		assert.Equal(t, tc.wantVal, string(val), tc.name)
		assert.Equal(t, tc.wantRef, ref, tc.name)
	}
}
