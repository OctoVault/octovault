package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	"github.com/octovault/octovault/internal/extsrc"
)

// noAllowlistCtx 허용 목록이 없는 OctoRepository 의 정책을 담은 context. 기본 모드라 모든 이름을 허용한다.
// 허용 목록과 무관한 파이프라인 테스트가 resolveSecretItem 을 직접 부를 때 쓴다.
func noAllowlistCtx() context.Context {
	return withExternalSecretPolicy(context.Background(), &octovaultv1alpha1.OctoRepository{ObjectMeta: metav1.ObjectMeta{Name: "repo"}}, false)
}

func allowlistCtx(list *octovaultv1alpha1.ExternalSecretsAllowlist, requireList bool) context.Context {
	return withExternalSecretPolicy(context.Background(), &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "repo"},
		Spec:       octovaultv1alpha1.OctoRepositorySpec{ExternalSecrets: list},
	}, requireList)
}

// countingAwsSM 호출 횟수를 센다. 거부된 항목은 provider 까지 가면 안 된다.
type countingAwsSM struct {
	calls []string
}

func (f *countingAwsSM) GetSecret(_ context.Context, name string) ([]byte, awssm.Meta, error) {

	f.calls = append(f.calls, name)

	return []byte("value-of-" + name), awssm.Meta{VersionID: "v1"}, nil
}

func TestSecretNameMatches(t *testing.T) {

	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"prod/db", "prod/db", true},
		{"prod/db", "prod/db2", false},
		{"prod/db", "Prod/db", false},
		{"prod/*", "prod/db", true},
		{"prod/*", "prod/", true},
		{"prod/*", "prod/a/b", false},
		{"prod/*", "prod", false},
		{"prod/**", "prod/a/b", true},
		{"prod/**", "prod/", true},
		{"prod/**", "prod", false},
		{"prod/**", "production/x", false},
		{"prod**", "production/x", true},
		{"**", "anything/at/all", true},
		{"*", "no-slash", true},
		{"*", "/with/slash", false},
		{"/team-a/*", "/team-a/db", true},
		{"/team-a/*", "/team-b/db", false},
		{"db-?", "db-1", true},
		{"db-?", "db-12", false},
		{"db-[ab]", "db-a", true},
		{"db-[ab]", "db-c", false},
		{"db-[", "db-[", false},
		{"pre[fix/**", "pre[fix/x", false},
		{"a*/**", "abc/x", false},
		{"arn:aws:secretsmanager:*:*:secret:prod/**", "arn:aws:secretsmanager:ap-northeast-2:123:secret:prod/db-AbCdEf", false},
		{"arn:aws:secretsmanager:ap-northeast-2:123:secret:prod/**", "arn:aws:secretsmanager:ap-northeast-2:123:secret:prod/db-AbCdEf", true},
		{"arn:aws:secretsmanager:*:*:secret:prod/*", "arn:aws:secretsmanager:ap-northeast-2:123:secret:prod/db-AbCdEf", true},
	}
	for _, tc := range cases {

		assert.Equal(t, tc.want, secretNameMatches(tc.pattern, tc.name), "%q ~ %q", tc.pattern, tc.name)
	}
}

func TestExternalSecretAllowlist(t *testing.T) {

	list := &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: []string{"team-a/*", "shared/**"}}

	cases := []struct {
		name        string
		list        *octovaultv1alpha1.ExternalSecretsAllowlist
		requireList bool
		secret      string
		allowed     bool
		msg         string
	}{
		{name: "default: no allowlist allows all", secret: "anything", allowed: true},
		{name: "default: empty provider list allows all", list: &octovaultv1alpha1.ExternalSecretsAllowlist{NcpSecretManager: []string{"x"}}, secret: "anything", allowed: true},
		{name: "listed by glob", list: list, secret: "team-a/db", allowed: true},
		{name: "listed by prefix", list: list, secret: "shared/x/y", allowed: true},
		{name: "not listed", list: list, secret: "team-b/db",
			msg: `data item "K": the AwsSecretsManager reference is not allowed by OctoRepository "repo" (spec.externalSecrets.awsSecretsManager)`},
		{name: "glob does not cross /", list: list, secret: "team-a/x/y", msg: "is not allowed by"},
		{name: "strict: no allowlist denies", requireList: true, secret: "team-a/db",
			msg: `data item "K": OctoRepository "repo" has no spec.externalSecrets.awsSecretsManager allowlist and the controller requires one (--require-external-secret-allowlist)`},
		{name: "strict: other provider's list does not count", requireList: true,
			list: &octovaultv1alpha1.ExternalSecretsAllowlist{NcpSecretManager: []string{"**"}}, secret: "team-a/db", msg: "has no spec.externalSecrets.awsSecretsManager"},
		{name: "strict: listed", requireList: true, list: list, secret: "team-a/db", allowed: true},
		{name: "strict: ** allows all", requireList: true, list: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: []string{"**"}}, secret: "a/b/c", allowed: true},
	}
	for _, tc := range cases {

		sm := &countingAwsSM{}
		rec := &OctoVaultReconciler{AwsSM: sm}
		val, ref, f := rec.resolveSecretItem(allowlistCtx(tc.list, tc.requireList), "K", valuesItem{Type: "AwsSecretManager", Name: tc.secret})

		if tc.allowed {

			require.Nil(t, f, tc.name)
			assert.Equal(t, "value-of-"+tc.secret, string(val), tc.name)
			assert.Equal(t, tc.secret, ref.Name, tc.name)
			assert.Equal(t, []string{tc.secret}, sm.calls, tc.name)
			continue
		}

		require.NotNil(t, f, tc.name)
		assert.Equal(t, ReasonExternalSecretNotAllowed, f.reason, tc.name)
		assert.Contains(t, f.message, tc.msg, tc.name)
		assert.NotContains(t, f.message, tc.secret, "%s: the message must not echo the reference", tc.name)
		assert.Empty(t, sm.calls, "%s: a denied item must not reach the provider", tc.name)
	}
}

// 패턴은 values.yaml 의 name 값(앞뒤 공백 제외)에 맞춘다. NCP 는 이름이든 ID 든 쓴 값 그대로다:
// 이름으로 허용해도 같은 시크릿을 ID 로 참조하면 거부된다(이름을 알아내려고 provider 를 부르지 않는다).
func TestExternalSecretAllowlist_NcpMatchesWrittenNameOrID(t *testing.T) {

	ncp := &fakeNcpProvider{values: map[string]map[string]string{
		"team-a-db":     {"active": "v"},
		ncpTestSecretID: {"active": "v"},
	}}
	rec := &OctoVaultReconciler{NcpSM: ncp}
	ctx := allowlistCtx(&octovaultv1alpha1.ExternalSecretsAllowlist{NcpSecretManager: []string{"team-a-*"}}, true)

	_, _, f := rec.resolveSecretItem(ctx, "K", valuesItem{Type: "NcpSecretManager", Name: " team-a-db "})
	require.Nil(t, f)

	_, _, f = rec.resolveSecretItem(ctx, "K", valuesItem{Type: "NcpSecretManager", Name: ncpTestSecretID})
	require.NotNil(t, f)
	assert.Equal(t, ReasonExternalSecretNotAllowed, f.reason)
	assert.Equal(t, [][2]string{{"team-a-db", "active"}}, ncp.calls)
}

// 정책이 context 에 없으면 조회하지 않는다(fail-closed).
func TestExternalSecretAllowlist_NoPolicyDenies(t *testing.T) {

	sm := &countingAwsSM{}
	rec := &OctoVaultReconciler{AwsSM: sm}

	_, _, f := rec.resolveSecretItem(context.Background(), "K", valuesItem{Type: "AwsSecretManager", Name: "x"})
	require.NotNil(t, f)
	assert.Equal(t, ReasonExternalSecretNotAllowed, f.reason)
	assert.Empty(t, sm.calls)
}

// 등록된 모든 provider 에 허용 목록 필드가 있어야 한다. 없으면 그 provider 는 항상 거부된다.
func TestExternalSecretAllowlist_EveryProviderHasAField(t *testing.T) {

	for _, spec := range []extsrc.Spec{awsSecretsManagerSpec, awsParameterStoreSpec, ncpSecretManagerSpec} {

		_, field, known := externalSecretPolicy{}.patterns(spec.Provider)
		assert.True(t, known, spec.Provider)
		assert.True(t, strings.EqualFold(field, spec.Provider), "%s maps to %q", spec.Provider, field)
	}
}

// Reconcile 경로: 동기화는 OctoVault 가 쓰는 OctoRepository 의 허용 목록으로 외부 시크릿을 거른다.
func TestOctoVault_ExternalSecretAllowlist_Reconcile(t *testing.T) {

	ctx := context.Background()
	const path = "values/allowlist.yaml"
	values := []byte(`
metadata:
  type: Secret
spec:
  data:
    - key: OK
      type: AwsSecretManager
      name: team-a/db
    - key: STOLEN
      type: AwsSecretManager
      name: team-b/db
`)

	for _, tc := range []struct {
		name        string
		list        *octovaultv1alpha1.ExternalSecretsAllowlist
		requireList bool
		synced      bool
		calls       []string
	}{
		{name: "default without allowlist syncs everything", synced: true, calls: []string{"team-a/db", "team-b/db"}},
		{name: "allowlist denies the other team's secret", list: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: []string{"team-a/*"}},
			calls: []string{"team-a/db"}},
		{name: "strict without allowlist fetches nothing", requireList: true},
		{name: "strict with ** syncs everything", requireList: true, list: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: []string{"**"}},
			synced: true, calls: []string{"team-a/db", "team-b/db"}},
	} {

		rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: values}, rev: "rev1"})
		sm := &countingAwsSM{}
		rec.AwsSM = sm
		rec.RequireExternalSecretAllowlist = tc.requireList

		var orepo octovaultv1alpha1.OctoRepository
		require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.OctoRepositoryRef.Name}, &orepo))
		orepo.Spec.ExternalSecrets = tc.list
		require.NoError(t, cl.Update(ctx, &orepo))

		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
		require.NoError(t, err, tc.name)

		var got octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, client.ObjectKeyFromObject(ov), &got))
		assert.Equal(t, tc.calls, sm.calls, tc.name)

		ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
		require.NotNil(t, ready, tc.name)
		if tc.synced {

			assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase, tc.name)
			continue
		}

		assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, got.Status.Phase, tc.name)
		assert.Equal(t, ReasonExternalSecretNotAllowed, ready.Reason, tc.name)
		assert.NotContains(t, got.Status.Message, "team-b/db", tc.name)
	}
}

// Parameter Store 의 /aws/reference/secretsmanager/<secret-id> 는 Secrets Manager 시크릿을 읽는다. awsParameterStore
// 목록이 아니라 awsSecretsManager 목록으로 본다(파라미터 ARN 으로 써도, 예약 경로의 대소문자가 달라도 같다).
func TestExternalSecretAllowlist_ParameterStoreSecretsManagerReference(t *testing.T) {

	list := &octovaultv1alpha1.ExternalSecretsAllowlist{
		AwsParameterStore: []string{"/**"},
		AwsSecretsManager: []string{"team-a/*"},
	}
	cases := []struct {
		name    string
		param   string
		allowed bool
	}{
		{"plain parameter", "/team-b/db", true},
		{"other team's secret", "/aws/reference/secretsmanager/team-b/db", false},
		{"other team's secret, different case", "/AWS/Reference/SecretsManager/team-b/db", false},
		{"other team's secret by ARN", "arn:aws:ssm:ap-northeast-2:123456789012:parameter/aws/reference/secretsmanager/team-b/db", false},
		{"own secret", "/aws/reference/secretsmanager/team-a/db", true},
	}
	for _, tc := range cases {

		ps := &fakeAwsPS{value: "v"}
		rec := &OctoVaultReconciler{AwsPS: ps}
		_, _, f := rec.resolveSecretItem(allowlistCtx(list, true), "K", valuesItem{Type: "AwsParameterStore", Name: tc.param})
		if tc.allowed {

			require.Nil(t, f, tc.name)
			assert.Equal(t, tc.param, ps.last.name, tc.name)
			continue
		}

		require.NotNil(t, f, tc.name)
		assert.Equal(t, ReasonExternalSecretNotAllowed, f.reason, tc.name)
		assert.Contains(t, f.message, "spec.externalSecrets.awsSecretsManager", tc.name)
		assert.Empty(t, ps.last.name, "%s: a denied item must not reach the provider", tc.name)
	}
}

// NCP 시크릿 ID 는 hex 라 이름용 glob 이 다른 시크릿의 ID 와도 맞을 수 있다. ID 는 목록에 그대로 적혀야 허용한다.
func TestExternalSecretAllowlist_NcpIDNeedsExactEntry(t *testing.T) {

	ncp := &fakeNcpProvider{values: map[string]map[string]string{ncpTestSecretID: {"active": "v"}}}
	rec := &OctoVaultReconciler{NcpSM: ncp}
	item := valuesItem{Type: "NcpSecretManager", Name: ncpTestSecretID}

	for _, pattern := range []string{ncpTestSecretID[:1] + "*", ncpTestSecretID[:4] + "**", "**"} {

		_, _, f := rec.resolveSecretItem(allowlistCtx(&octovaultv1alpha1.ExternalSecretsAllowlist{NcpSecretManager: []string{pattern}}, true), "K", item)
		require.NotNil(t, f, pattern)
		assert.Equal(t, ReasonExternalSecretNotAllowed, f.reason, pattern)
	}
	assert.Empty(t, ncp.calls)

	_, _, f := rec.resolveSecretItem(allowlistCtx(&octovaultv1alpha1.ExternalSecretsAllowlist{NcpSecretManager: []string{ncpTestSecretID}}, true), "K", item)
	require.Nil(t, f)
	assert.Len(t, ncp.calls, 1)
}

// 문자 클래스와 "?" 도 "/" 를 넘지 않는다(path.Match 를 그대로 쓰면 "[^x]" 가 "/" 와 맞는다).
func TestSecretNameMatches_NothingCrossesSlash(t *testing.T) {

	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"prod[^x]db", "prod/db", false},
		{"prod[^x]db", "prod-db", true},
		{"prod?db", "prod/db", false},
		{"team-a/*", "team-a/db", true},
		{"team-a/*", "team-a/x/y", false},
		{"*/db", "team-a/db", true},
		{"team-a/**", "team-a/x/y", true},
		{"team-[/**", "team-[/x", false},
		{"team-[", "team-[", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, secretNameMatches(tc.pattern, tc.name), "%q vs %q", tc.pattern, tc.name)
	}
}
