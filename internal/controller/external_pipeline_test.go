package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	"github.com/octovault/octovault/internal/extsrc"
)

// reason 과 message 는 status 로 나가는 공개 API 다. 파이프라인으로 합친 뒤에도 provider 마다 이전과
// 한 글자도 다르지 않아야 한다.
func TestResolveExternalItem_ReasonsAndMessagesAreUnchanged(t *testing.T) {

	ctx := context.Background()
	boom := errors.New("boom")
	notJSON := map[string]map[string]string{"n": {"active": "plain"}}

	cases := []struct {
		name        string
		rec         *OctoVaultReconciler
		it          valuesItem
		reason, msg string
	}{
		{"sm not configured", &OctoVaultReconciler{}, valuesItem{Type: "AwsSecretManager", Name: "n"},
			"AwsNotConfigured", "AwsSecretManager type requires controller to be configured with AWS provider"},
		{"sm missing name", &OctoVaultReconciler{AwsSM: &fakeAwsSM{}}, valuesItem{Type: "AwsSecretManager", Name: " "},
			"InvalidData", `Secret data item "K" missing 'name' for AwsSecretManager`},
		{"sm fetch", &OctoVaultReconciler{AwsSM: &fakeAwsSM{err: boom}}, valuesItem{Type: "AwsSecretManager", Name: "n"},
			"AwsSecretFetchFailed", `failed to fetch from AWS secret manager "n": boom`},
		{"sm jsonKey", &OctoVaultReconciler{AwsSM: &fakeAwsSM{value: "plain"}}, valuesItem{Type: "AwsSecretManager", Name: "n", JSONKey: "a"},
			"AWSSecretJSONKeyError", `aws secret "n" jsonKey="a": parse json: invalid character 'p' looking for beginning of value`},

		{"ps not configured", &OctoVaultReconciler{}, valuesItem{Type: "AwsParameterStore", Name: "n"},
			"ExternalSourceUnavailable", `AwsParameterStore provider unavailable for "K"`},
		{"ps missing name", &OctoVaultReconciler{AwsPS: &fakeAwsPS{}}, valuesItem{Type: "ssm"},
			"InvalidData", `Secret data item "K" requires .name for AwsParameterStore`},
		{"ps fetch", &OctoVaultReconciler{AwsPS: &fakeAwsPS{err: boom}}, valuesItem{Type: "ParameterStore", Name: "n"},
			"ExternalSourceFetchFailed", `failed to fetch from AWS parameter store "n": boom`},
		{"ps jsonKey", &OctoVaultReconciler{AwsPS: &fakeAwsPS{value: "plain"}}, valuesItem{Type: "AwsParameterStore", Name: "n", JSONKey: "a"},
			"ExternalJSONExtractFailed", `aws parameter "n" jsonKey="a": parse json: invalid character 'p' looking for beginning of value`},
		{"ps rejects stage", &OctoVaultReconciler{AwsPS: &fakeAwsPS{}}, valuesItem{Type: "AwsParameterStore", Name: "n", Stage: "active"},
			"InvalidData", `data item "K": stage is only supported for NcpSecretManager`},

		{"ncp not configured", &OctoVaultReconciler{}, valuesItem{Type: "NcpSecretManager", Name: "n"},
			"NcpNotConfigured", "NcpSecretManager type requires the controller to be configured with NCP Secret Manager (NCP_SM_ENABLED=true and credentials)"},
		{"ncp missing name", &OctoVaultReconciler{NcpSM: &fakeNcpProvider{}}, valuesItem{Type: "NcpSecretManager"},
			"InvalidData", `Secret data item "K" missing 'name' (secret name or id) for NcpSecretManager`},
		{"ncp fetch", &OctoVaultReconciler{NcpSM: &fakeNcpProvider{err: boom}}, valuesItem{Type: "NcpSecretManager", Name: "n"},
			"NcpSecretFetchFailed", `failed to fetch from NCP secret manager "n": boom`},
		{"ncp jsonKey", &OctoVaultReconciler{NcpSM: &fakeNcpProvider{values: notJSON}}, valuesItem{Type: "NcpSecretManager", Name: "n", JSONKey: "a"},
			"NcpSecretJSONKeyError", `ncp secret "n" jsonKey="a": parse json: invalid character 'p' looking for beginning of value`},

		{"unknown type", &OctoVaultReconciler{}, valuesItem{Type: "Vault", Name: "n"},
			"UnsupportedDataType", `unsupported data.type "Vault" for key "K"`},
	}
	for _, tc := range cases {

		_, _, f := tc.rec.resolveSecretItem(ctx, "K", tc.it)
		require.NotNil(t, f, tc.name)
		assert.Equal(t, tc.reason, f.reason, tc.name)
		assert.Equal(t, tc.msg, f.message, tc.name)
	}
}

// jsonKey 규칙은 provider 마다 다르다. NCP 는 평평한 key-value 라 점이 든 최상위 키를 먼저 찾고,
// AWS 는 점(.) 경로만 따른다. 추출은 provider 가 아니라 파이프라인이 한다.
func TestResolveExternalItem_JSONKeyRulePerProvider(t *testing.T) {

	ctx := context.Background()
	doc := `{"db.password":"flat","db":{"password":"nested"}}`
	it := func(typ string) valuesItem { return valuesItem{Type: typ, Name: "n", JSONKey: "db.password"} }

	rec := &OctoVaultReconciler{
		AwsSM: &fakeAwsSM{value: doc},
		AwsPS: &fakeAwsPS{value: doc},
		NcpSM: &fakeNcpProvider{values: map[string]map[string]string{"n": {"active": doc}}},
	}

	for typ, want := range map[string]string{"AwsSecretManager": "nested", "AwsParameterStore": "nested", "NcpSecretManager": "flat"} {

		val, _, f := rec.resolveSecretItem(ctx, "K", it(typ))
		require.Nil(t, f, typ)
		assert.Equal(t, want, string(val), typ)
	}
}

func TestResolveExternalItem_ParameterStore(t *testing.T) {

	ps := &fakeAwsPS{value: "v", version: 7}
	rec := &OctoVaultReconciler{AwsPS: ps}
	no := false

	for _, typ := range []string{"AwsParameterStore", " parameterstore ", "SSM"} {

		val, ref, f := rec.resolveSecretItem(context.Background(), "K", valuesItem{Type: typ, Name: " /p ", WithDecryption: &no})
		require.Nil(t, f, typ)
		assert.Equal(t, "v", string(val))
		assert.Equal(t, &octovaultv1alpha1.ExternalRefStatus{Provider: "AwsParameterStore", Name: "/p", VersionID: "7", Key: "K"}, ref, typ)
		assert.Equal(t, fakeAwsPSCall{name: "/p", withDecryption: false}, ps.last, typ)
	}

	_, _, f := rec.resolveSecretItem(context.Background(), "K", valuesItem{Type: "SSM", Name: "/p"})
	require.Nil(t, f)
	assert.True(t, ps.last.withDecryption, "withDecryption defaults to true")
}

// Registry 의 middleware 는 provider 를 부르기 전에 항목을 거부할 수 있다(OctoRepository 별 허용 목록 자리).
// *extsrc.DeniedError 는 그 reason 과 message 로 나가고, 다른 에러는 그 provider 의 조회 실패로 나간다.
func TestResolveExternal_MiddlewareRunsBeforeFetch(t *testing.T) {

	ncp := &fakeNcpProvider{values: map[string]map[string]string{"ok": {"active": "v"}}}
	rec := &OctoVaultReconciler{NcpSM: ncp}
	reg := newExternalSources(rec, func(_ extsrc.Spec, next extsrc.Source) extsrc.Source {
		return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {
			switch ref.Name {
			case "ok":
				return next.Fetch(ctx, ref)
			case "denied":
				return extsrc.Value{}, &extsrc.DeniedError{Reason: "NotAllowed", Message: "data item " + ref.Key + " is not allowed"}
			}

			return extsrc.Value{}, errors.New("policy backend down")
		})
	})

	_, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "denied"})
	require.NotNil(t, f)
	assert.Equal(t, "NotAllowed", f.reason, "a policy denial is not reported as a provider outage")
	assert.Equal(t, "data item K is not allowed", f.message)

	_, _, f = resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "other"})
	require.NotNil(t, f)
	assert.Equal(t, "NcpSecretFetchFailed", f.reason)
	assert.Empty(t, ncp.calls)

	val, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "ok"})
	require.Nil(t, f)
	assert.Equal(t, "v", string(val))
}

// stage 는 middleware 와 조회보다 먼저 검사하고 정규화한다. 잘못된 stage 는 정책 거부보다 먼저 InvalidData 로
// 나가고, 정책은 정규화한 stage 를 본다.
func TestResolveExternal_StageIsValidatedBeforeMiddleware(t *testing.T) {

	ncp := &fakeNcpProvider{values: map[string]map[string]string{"n": {"previous": "p"}}}
	var seen []string
	reg := newExternalSources(&OctoVaultReconciler{NcpSM: ncp}, func(_ extsrc.Spec, next extsrc.Source) extsrc.Source {
		return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

			seen = append(seen, ref.Stage)

			return next.Fetch(ctx, ref)
		})
	})

	_, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "n", Stage: "latest"})
	require.NotNil(t, f)
	assert.Equal(t, "InvalidData", f.reason)
	assert.Empty(t, seen, "an invalid stage never reaches the middleware")

	val, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "n", Stage: " Previous "})
	require.Nil(t, f)
	assert.Equal(t, "p", string(val))
	assert.Equal(t, []string{"previous"}, seen)
}

// provider 를 첫 조회 뒤에 설정해도 따른다. Registry 를 만들 때의 값으로 굳지 않는다.
func TestResolveExternal_ProviderSetAfterFirstUse(t *testing.T) {

	rec := &OctoVaultReconciler{}
	it := valuesItem{Type: "NcpSecretManager", Name: "n"}

	_, _, f := rec.resolveSecretItem(context.Background(), "K", it)
	require.NotNil(t, f)
	assert.Equal(t, "NcpNotConfigured", f.reason)

	rec.NcpSM = &fakeNcpProvider{values: map[string]map[string]string{"n": {"active": "v"}}}
	val, _, f := rec.resolveSecretItem(context.Background(), "K", it)
	require.Nil(t, f)
	assert.Equal(t, "v", string(val))
}

type fakeAwsPSCall struct {
	name           string
	withDecryption bool
}

type fakeAwsPS struct {
	value   string
	version int64
	err     error
	last    fakeAwsPSCall
}

func (f *fakeAwsPS) GetParameter(_ context.Context, name string, withDecryption bool) ([]byte, awsps.Meta, error) {

	f.last = fakeAwsPSCall{name: name, withDecryption: withDecryption}

	return []byte(f.value), awsps.Meta{Version: f.version}, f.err
}
