package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	dto "github.com/prometheus/client_model/go"
)

// reason 과 message 는 status 로 나가는 공개 API 다. 파이프라인으로 합친 뒤에도 provider 마다 이전과
// 한 글자도 다르지 않아야 한다.
func TestResolveExternalItem_ReasonsAndMessagesAreUnchanged(t *testing.T) {

	ctx := noAllowlistCtx()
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
		{"sm missing name", &OctoVaultReconciler{AwsSM: textSource("")}, valuesItem{Type: "AwsSecretManager", Name: " "},
			"InvalidData", `Secret data item "K" missing 'name' for AwsSecretManager`},
		{"sm fetch", &OctoVaultReconciler{AwsSM: errSource(boom)}, valuesItem{Type: "AwsSecretManager", Name: "n"},
			"AwsSecretFetchFailed", `failed to fetch from AWS secret manager "n": boom`},
		{"sm jsonKey", &OctoVaultReconciler{AwsSM: textSource("plain")},
			valuesItem{Type: "AwsSecretManager", Name: "n", JSONKey: "a"},
			"AWSSecretJSONKeyError", `aws secret "n" jsonKey="a": parse json: value is not valid JSON (syntax error at byte 1)`},

		{"ps not configured", &OctoVaultReconciler{}, valuesItem{Type: "AwsParameterStore", Name: "n"},
			"ExternalSourceUnavailable", `AwsParameterStore provider unavailable for "K"`},
		{"ps missing name", &OctoVaultReconciler{AwsPS: textSource("")}, valuesItem{Type: "ssm"},
			"InvalidData", `Secret data item "K" requires .name for AwsParameterStore`},
		{"ps fetch", &OctoVaultReconciler{AwsPS: errSource(boom)}, valuesItem{Type: "ParameterStore", Name: "n"},
			"ExternalSourceFetchFailed", `failed to fetch from AWS parameter store "n": boom`},
		{"ps jsonKey", &OctoVaultReconciler{AwsPS: textSource("plain")},
			valuesItem{Type: "AwsParameterStore", Name: "n", JSONKey: "a"},
			"ExternalJSONExtractFailed",
			`aws parameter "n" jsonKey="a": parse json: value is not valid JSON (syntax error at byte 1)`},
		{"ps rejects stage", &OctoVaultReconciler{AwsPS: textSource("")},
			valuesItem{Type: "AwsParameterStore", Name: "n", Stage: "active"},
			"InvalidData", `data item "K": stage is not supported for data.type AwsParameterStore`},

		{"ncp not configured", &OctoVaultReconciler{}, valuesItem{Type: "NcpSecretManager", Name: "n"},
			"NcpNotConfigured", "NcpSecretManager type requires the controller to be configured with NCP Secret " +
				"Manager (NCP_SM_ENABLED=true and credentials)"},
		{"ncp missing name", &OctoVaultReconciler{NcpSM: stagedSource("", nil)}, valuesItem{Type: "NcpSecretManager"},
			"InvalidData", `Secret data item "K" missing 'name' (secret name or id) for NcpSecretManager`},
		{"ncp fetch", &OctoVaultReconciler{NcpSM: errSource(boom)}, valuesItem{Type: "NcpSecretManager", Name: "n"},
			"NcpSecretFetchFailed", `failed to fetch from NCP secret manager "n": boom`},
		{"ncp jsonKey", &OctoVaultReconciler{NcpSM: stagedSource("", notJSON)},
			valuesItem{Type: "NcpSecretManager", Name: "n", JSONKey: "a"},
			"NcpSecretJSONKeyError", `ncp secret "n" jsonKey="a": parse json: value is not valid JSON (syntax error at byte 1)`},

		{"unknown type", &OctoVaultReconciler{}, valuesItem{Type: "Vault", Name: "n"},
			"UnsupportedDataType", `unsupported data.type "Vault" for key "K"`},
	}
	for _, tc := range cases {

		_, _, f := tc.rec.resolveSecretItem(ctx, "K", tc.it)
		require.NotNil(t, f, tc.name)
		assert.Equal(t, tc.reason, f.reason, tc.name)
		assert.Equal(t, tc.msg, f.msg, tc.name)
	}
}

// 외부 소스 조회 실패의 원본(AWS RequestID, SDK 가 준 원인)은 status 메시지에는 없고 settle 이 남기는 로그
// 문자열(syncFailure.Error)에는 있다. 일시적인지도 그대로 전해진다.
func TestApplyOutput_ExternalFailureKeepsTheCauseForLogs(t *testing.T) {

	cause := apierr.Temporary("ThrottlingException", errors.New("operation error: RequestID: req-123"))
	rec := &OctoVaultReconciler{AwsSM: errSource(cause)}
	doc := valuesDoc{}
	doc.Spec.Data = []valuesItem{{Key: "K", Type: "AwsSecretManager", Name: "n"}}

	_, err := rec.applyOutput(noAllowlistCtx(), &octovaultv1alpha1.OctoVault{}, doc, secretKind{}, gitRevision{}, "ns")

	var f *syncFailure
	require.ErrorAs(t, err, &f)
	assert.NotContains(t, f.msg, "req-123", "status stays free of request ids")
	assert.Contains(t, f.Error(), "req-123", "the log line names the request")
	assert.True(t, f.temporary)
	assert.ErrorIs(t, err, cause)
}

// jsonKey 규칙은 모든 provider 가 같다. 점이 든 최상위 키를 먼저 찾고, 없으면 점(.) 경로를 따른다.
// 추출은 provider 가 아니라 파이프라인이 한다.
func TestResolveExternalItem_JSONKeyRuleIsShared(t *testing.T) {

	ctx := noAllowlistCtx()
	doc := `{"db.password":"flat","db":{"password":"nested"}}`
	it := func(typ string) valuesItem { return valuesItem{Type: typ, Name: "n", JSONKey: "db.password"} }

	rec := &OctoVaultReconciler{
		AwsSM: textSource(doc),
		AwsPS: textSource(doc),
		NcpSM: stagedSource("", map[string]map[string]string{"n": {"active": doc}}),
	}

	for typ, want := range map[string]string{"AwsSecretManager": "flat", "AwsParameterStore": "flat",
		"NcpSecretManager": "flat"} {

		val, _, f := rec.resolveSecretItem(ctx, "K", it(typ))
		require.Nil(t, f, typ)
		assert.Equal(t, want, string(val), typ)
	}
}

func TestResolveExternalItem_ParameterStore(t *testing.T) {

	ps := staticSource(extsrc.Value{Data: []byte("v"), VersionID: "7"}, nil)
	rec := &OctoVaultReconciler{AwsPS: ps}
	no := false

	for _, typ := range []string{"AwsParameterStore", " parameterstore ", "SSM"} {

		val, ref, f := rec.resolveSecretItem(noAllowlistCtx(), "K", valuesItem{Type: typ, Name: " /p ", WithDecryption: &no})
		require.Nil(t, f, typ)
		assert.Equal(t, "v", string(val))
		assert.Equal(t, &octovaultv1alpha1.ExternalRefStatus{Provider: "AwsParameterStore", Name: "/p", VersionID: "7",
			Key: "K"}, ref, typ)
		assert.Equal(t, extsrc.Ref{Key: "K", Name: "/p"}, ps.last(), typ)
	}

	_, _, f := rec.resolveSecretItem(noAllowlistCtx(), "K", valuesItem{Type: "SSM", Name: "/p"})
	require.Nil(t, f)
	assert.True(t, ps.last().WithDecryption, "withDecryption defaults to true")
}

// Registry 의 middleware 는 provider 를 부르기 전에 항목을 거부할 수 있다(OctoRepository 별 허용 목록 자리).
// *extsrc.DeniedError 는 그 reason 과 message 로 나가고, 다른 에러는 그 provider 의 조회 실패로 나간다.
func TestResolveExternal_MiddlewareRunsBeforeFetch(t *testing.T) {

	ncp := stagedSource("", map[string]map[string]string{"ok": {"active": "v"}})
	rec := &OctoVaultReconciler{NcpSM: ncp}
	reg := newExternalSources(rec, func(_ extsrc.Spec, next extsrc.Source) extsrc.Source {
		return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {
			switch ref.Name {
			case "ok":
				return next.Fetch(ctx, ref)
			case "denied":
				return extsrc.Value{}, &extsrc.DeniedError{Reason: "NotAllowed",
					Message: "data item " + ref.Key + " is not allowed"}
			}

			return extsrc.Value{}, errors.New("policy backend down")
		})
	})

	_, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "denied"})
	require.NotNil(t, f)
	assert.Equal(t, "NotAllowed", f.reason, "a policy denial is not reported as a provider outage")
	assert.Equal(t, "data item K is not allowed", f.msg)

	_, _, f = resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "other"})
	require.NotNil(t, f)
	assert.Equal(t, "NcpSecretFetchFailed", f.reason)
	assert.Empty(t, ncp.refs)

	val, _, f := resolveExternal(context.Background(), reg, "K", valuesItem{Type: "NcpSecretManager", Name: "ok"})
	require.Nil(t, f)
	assert.Equal(t, "v", string(val))
}

// stage 는 middleware 와 조회보다 먼저 검사하고 정규화한다. 잘못된 stage 는 정책 거부보다 먼저 InvalidData 로
// 나가고, 정책은 정규화한 stage 를 본다.
func TestResolveExternal_StageIsValidatedBeforeMiddleware(t *testing.T) {

	ncp := stagedSource("", map[string]map[string]string{"n": {"previous": "p"}})
	var seen []string
	reg := newExternalSources(&OctoVaultReconciler{NcpSM: ncp}, func(_ extsrc.Spec, next extsrc.Source) extsrc.Source {
		return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

			seen = append(seen, ref.Stage)

			return next.Fetch(ctx, ref)
		})
	})

	_, _, f := resolveExternal(context.Background(), reg, "K",
		valuesItem{Type: "NcpSecretManager", Name: "n", Stage: "latest"})
	require.NotNil(t, f)
	assert.Equal(t, "InvalidData", f.reason)
	assert.Empty(t, seen, "an invalid stage never reaches the middleware")

	val, _, f := resolveExternal(context.Background(), reg, "K",
		valuesItem{Type: "NcpSecretManager", Name: "n", Stage: " Previous "})
	require.Nil(t, f)
	assert.Equal(t, "p", string(val))
	assert.Equal(t, []string{"previous"}, seen)
}

// provider 를 첫 조회 뒤에 설정해도 따른다. Registry 를 만들 때의 값으로 굳지 않는다.
func TestResolveExternal_ProviderSetAfterFirstUse(t *testing.T) {

	rec := &OctoVaultReconciler{}
	it := valuesItem{Type: "NcpSecretManager", Name: "n"}

	_, _, f := rec.resolveSecretItem(noAllowlistCtx(), "K", it)
	require.NotNil(t, f)
	assert.Equal(t, "NcpNotConfigured", f.reason)

	rec.NcpSM = stagedSource("", map[string]map[string]string{"n": {"active": "v"}})
	val, _, f := rec.resolveSecretItem(noAllowlistCtx(), "K", it)
	require.Nil(t, f)
	assert.Equal(t, "v", string(val))
}

// 컨트롤러의 Registry 는 허용 목록이 거부한 조회를 octovault_external_lookups_denied_total 로 센다.
// 거부된 조회는 provider 에 닿지 않는다. 허용된 조회는 denied 로 세지 않는다(요청은 provider 의 캐시가 센다).
func TestExternalSources_DeniedLookupsAreCounted(t *testing.T) {

	denied := ovmetrics.ExternalLookupsDeniedTotal.WithLabelValues(extsrc.ProviderAwsSecretsManager)
	count := func() float64 {

		var m dto.Metric
		require.NoError(t, denied.Write(&m))

		return m.GetCounter().GetValue()
	}
	before := count()

	sm := nameEchoSource("v1")
	rec := &OctoVaultReconciler{AwsSM: sm}
	list := &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: rulesFor(anyNamespace, "team-a/*")}

	_, _, f := rec.resolveSecretItem(allowlistCtx(list, false), "K",
		valuesItem{Type: "AwsSecretManager", Name: "team-b/db"})
	require.NotNil(t, f)
	assert.Equal(t, octovaultv1alpha1.ReasonExternalSecretNotAllowed, f.reason)
	assert.Empty(t, sm.refs, "a denied lookup never reaches the provider")
	assert.Equal(t, before+1, count())

	_, _, f = rec.resolveSecretItem(allowlistCtx(list, false), "K",
		valuesItem{Type: "AwsSecretManager", Name: "team-a/db"})
	require.Nil(t, f)
	assert.Equal(t, before+1, count(), "an allowed lookup is not counted as denied")
}
