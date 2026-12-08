package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/jsonkey"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// itemFailure values.yaml 의 Secret 항목 하나를 풀지 못한 이유. status 의 Ready 조건 reason 과 message 로 나간다.
type itemFailure struct {
	reason  string
	message string

	// temporary 외부 소스의 일시적 실패(throttling, 네트워크, 5xx). Ready=Unknown 으로 남긴다(syncFailure.temporary).
	temporary bool

	// err 조회 실패의 원본. status 에는 message 만 쓰고, 이것은 syncFailure.err 로 넘겨 로그(apierr.Detail)와
	// errors.Is/As 에 쓴다. 문자열로만 넘기면 AWS RequestID 나 SDK 가 준 원인이 어디에도 남지 않는다.
	err error
}

func invalidData(format string, args ...any) *itemFailure {
	return &itemFailure{reason: octovaultv1alpha1.ReasonInvalidData, message: fmt.Sprintf(format, args...)}
}

// itemField values.yaml 항목의 필드 하나와, 항목에 그 필드가 쓰였는지.
type itemField struct {
	name string
	set  func(it valuesItem) bool
}

// fieldValue, fieldName Text 와 외부 소스가 나눠 갖는 필드.
const (
	fieldValue = "value"
	fieldName  = "name"
)

// itemFields 종류마다 받는지가 다른 필드. 공백뿐인 문자열은 쓰지 않은 것으로 본다(ncpsm.NormalizeStage 와 같은 기준).
// value 와 name 은 Text 와 외부 소스 중 한쪽만 받고, 나머지는 외부 소스가 extsrc.Spec.Fields 로 선언한다.
var itemFields = []itemField{
	{fieldValue, func(it valuesItem) bool { return it.Value != "" }},
	{fieldName, func(it valuesItem) bool { return strings.TrimSpace(it.Name) != "" }},
	{string(extsrc.FieldJSONKey), func(it valuesItem) bool { return strings.TrimSpace(it.JSONKey) != "" }},
	{string(extsrc.FieldStage), func(it valuesItem) bool { return strings.TrimSpace(it.Stage) != "" }},
	{string(extsrc.FieldWithDecryption), func(it valuesItem) bool { return it.WithDecryption != nil }},
}

// unsupportedField it 에 쓰였지만 accepts 가 받지 않는 첫 필드. 없으면 nil.
//
// 받지 않는 필드를 조용히 무시하면 작성자가 의도한 동작(예: Text 항목의 jsonKey, Secrets Manager 항목의
// withDecryption: false)이 일어나지 않은 채 동기화가 성공한다. 그래서 잘못된 입력(InvalidData)으로 알린다.
func unsupportedField(key string, it valuesItem, accepts func(field string) bool) *itemFailure {
	for _, f := range itemFields {
		if f.set(it) && !accepts(f.name) {

			typ := strings.TrimSpace(it.Type)
			if typ == "" {

				typ = "Text"
			}

			return invalidData("data item %q: %s is not supported for data.type %s", key, f.name, typ)
		}
	}

	return nil
}

// textField Text 항목이 받는 필드.
func textField(field string) bool {
	return field == fieldValue
}

// isTextType type 을 비우거나 Text 면 values.yaml 의 value 를 그대로 쓴다.
func isTextType(typ string) bool {

	t := strings.ToLower(strings.TrimSpace(typ))

	return t == "" || t == "text"
}

// resolveConfigMapItem ConfigMap 항목 하나의 값. ConfigMap 은 평문으로 저장되고 누구나 읽기 쉬우므로
// 외부 시크릿 소스는 받지 않는다. 예전에는 type 을 보지 않아 외부 소스 항목이 빈 값으로 조용히 써졌다.
func resolveConfigMapItem(key string, it valuesItem) (string, *itemFailure) {
	if !isTextType(it.Type) {

		return "", &itemFailure{reason: octovaultv1alpha1.ReasonUnsupportedDataType,
			message: fmt.Sprintf("data.type %q for key %q is only supported when metadata.type is Secret", it.Type, key)}
	}
	if f := unsupportedField(key, it, textField); f != nil {

		return "", f
	}

	return it.Value, nil
}

// resolveSecretItem Secret 항목 하나의 값을 정한다. Text 는 values.yaml 의 값을 그대로 쓰고, 외부 소스
// 타입은 resolveExternalItem 으로 가져온다. 외부 소스가 아니면 ref 는 nil 이다.
func (r *OctoVaultReconciler) resolveSecretItem(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	if isTextType(it.Type) {
		if f := unsupportedField(key, it, textField); f != nil {

			return nil, nil, f
		}

		return []byte(it.Value), nil, nil
	}

	return r.resolveExternalItem(ctx, key, it)
}

// resolveExternalItem 외부 소스 항목을 컨트롤러의 Registry 로 푼다(resolveExternal).
func (r *OctoVaultReconciler) resolveExternalItem(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	return resolveExternal(ctx, r.externalSources(), key, it)
}

// resolveExternal 모든 외부 소스가 같은 순서로 거치는 파이프라인:
// 타입 찾기 → 받지 않는 필드 확인 → 설정 확인 → name 확인 → stage 검사/정규화 → (middleware) 조회 → jsonKey 추출
// → status.externalRefs 항목. 입력 검사는 모두 middleware 와 조회보다 먼저 한다. 그래서 정책은 정규화한 값을
// 보고, 잘못된 입력은 정책 거부나 조회 실패가 아니라 InvalidData 로 알린다.
// provider 마다 다른 것(reason, 메시지, stage/jsonKey 규칙, 조회)은 extsrc.Spec 과 extsrc.Source 에만 있다.
func resolveExternal(ctx context.Context, sources *extsrc.Registry, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	spec, src, ok := sources.Lookup(it.Type)
	if !ok {

		return nil, nil, &itemFailure{reason: octovaultv1alpha1.ReasonUnsupportedDataType, message: fmt.Sprintf("unsupported data.type %q for key %q", it.Type, key)}
	}
	accepts := func(field string) bool { return field == fieldName || spec.Accepts(extsrc.Field(field)) }
	if f := unsupportedField(key, it, accepts); f != nil {

		return nil, nil, f
	}
	if src == nil {

		return nil, nil, &itemFailure{reason: spec.Reasons.NotConfigured, message: spec.NotConfiguredMessage(key)}
	}

	name := strings.TrimSpace(it.Name)
	if name == "" {

		return nil, nil, invalidData("%s", spec.MissingNameMessage(key))
	}

	var stage string
	if spec.Accepts(extsrc.FieldStage) {

		var err error
		if stage, err = spec.NormalizeStage(it.Stage); err != nil {

			// 잘못된 입력은 조회해 봐야 결과가 같으므로 재시도할 실패가 아니라 InvalidData 다.
			return nil, nil, invalidData("Secret data item %q: %v", key, err)
		}
	}

	v, err := src.Fetch(ctx, extsrc.Ref{
		Key:            key,
		Name:           name,
		Stage:          stage,
		WithDecryption: it.WithDecryption == nil || *it.WithDecryption,
	})
	var denied *extsrc.DeniedError
	if errors.As(err, &denied) {

		// 정책이 막았다. provider 는 불리지 않았다.
		return nil, nil, &itemFailure{reason: denied.Reason, message: denied.Message}
	}
	if err != nil {

		return nil, nil, &itemFailure{reason: spec.Reasons.FetchFailed, message: fmt.Sprintf("failed to fetch from %s %q: %v", spec.FetchSubject, name, err),
			temporary: apierr.IsTemporary(err), err: err}
	}

	val := v.Data
	if jk := strings.TrimSpace(it.JSONKey); jk != "" {

		if val, err = jsonkey.Extract(val, jk); err != nil {

			return nil, nil, &itemFailure{reason: spec.Reasons.JSONKeyFailed, message: fmt.Sprintf("%s %q jsonKey=%q: %v", spec.JSONKeySubject, name, jk, err)}
		}
	}

	return val, &octovaultv1alpha1.ExternalRefStatus{
		Provider:      spec.Provider,
		Name:          name,
		VersionID:     v.VersionID,
		VersionStages: v.VersionStages,
		Key:           key,
	}, nil
}

// externalSources 외부 소스 Registry. 처음 쓸 때 한 번 만든다. Registry 는 만든 뒤 바뀌지 않고, provider 는
// 조회할 때마다 r 의 필드에서 읽으므로(newExternalSources) 언제 만들어도 결과가 같다.
// 모든 소스는 OctoRepository 의 허용 목록(externalSecretAllowlist)을 먼저 거친다.
func (r *OctoVaultReconciler) externalSources() *extsrc.Registry {

	r.sourcesOnce.Do(func() {

		r.sources = newExternalSources(r, externalSecretAllowlist)
	})

	return r.sources
}

// Spec 의 reason 과 메시지는 status 로 나가는 공개 API 다. 이전 값과 한 글자도 다르지 않아야 한다.
var (
	awsSecretsManagerSpec = extsrc.Spec{
		Provider: extsrc.ProviderAwsSecretsManager,
		Types:    []string{"AwsSecretManager"},
		Reasons:  extsrc.Reasons{NotConfigured: octovaultv1alpha1.ReasonAwsNotConfigured, FetchFailed: octovaultv1alpha1.ReasonAwsSecretFetchFailed, JSONKeyFailed: octovaultv1alpha1.ReasonAWSSecretJSONKeyError},
		NotConfiguredMessage: func(string) string {
			return "AwsSecretManager type requires controller to be configured with AWS provider"
		},
		MissingNameMessage: func(key string) string {
			return fmt.Sprintf("Secret data item %q missing 'name' for AwsSecretManager", key)
		},
		Fields:         []extsrc.Field{extsrc.FieldJSONKey},
		FetchSubject:   "AWS secret manager",
		JSONKeySubject: "aws secret",
	}

	awsParameterStoreSpec = extsrc.Spec{
		Provider: extsrc.ProviderAwsParameterStore,
		Types:    []string{"AwsParameterStore", "ParameterStore", "SSM"},
		Reasons:  extsrc.Reasons{NotConfigured: octovaultv1alpha1.ReasonExternalSourceUnavailable, FetchFailed: octovaultv1alpha1.ReasonExternalSourceFetchFailed, JSONKeyFailed: octovaultv1alpha1.ReasonExternalJSONExtractFailed},
		NotConfiguredMessage: func(key string) string {
			return fmt.Sprintf("AwsParameterStore provider unavailable for %q", key)
		},
		MissingNameMessage: func(key string) string {
			return fmt.Sprintf("Secret data item %q requires .name for AwsParameterStore", key)
		},
		Fields:         []extsrc.Field{extsrc.FieldJSONKey, extsrc.FieldWithDecryption},
		FetchSubject:   "AWS parameter store",
		JSONKeySubject: "aws parameter",
	}

	ncpSecretManagerSpec = extsrc.Spec{
		Provider:       extsrc.ProviderNcpSecretManager,
		Types:          []string{"NcpSecretManager"},
		Fields:         []extsrc.Field{extsrc.FieldJSONKey, extsrc.FieldStage},
		NormalizeStage: ncpsm.NormalizeStage,
		Reasons:        extsrc.Reasons{NotConfigured: octovaultv1alpha1.ReasonNcpNotConfigured, FetchFailed: octovaultv1alpha1.ReasonNcpSecretFetchFailed, JSONKeyFailed: octovaultv1alpha1.ReasonNcpSecretJSONKeyError},
		NotConfiguredMessage: func(string) string {
			return "NcpSecretManager type requires the controller to be configured with NCP Secret Manager (NCP_SM_ENABLED=true and credentials)"
		},
		MissingNameMessage: func(key string) string {
			return fmt.Sprintf("Secret data item %q missing 'name' (secret name or id) for NcpSecretManager", key)
		},
		FetchSubject:   "NCP secret manager",
		JSONKeySubject: "ncp secret",
	}
)

// newExternalSources 지원하는 모든 외부 소스를 등록한다. middleware 는 mw 로 만들 때 정한다.
//
// provider 는 등록 때 읽지 않고 조회할 때마다 r 의 필드에서 읽는다. nil 이면 "설정되지 않음"이다(인터페이스에
// nil 포인터를 감싸 넣지 않도록 provider 가 있을 때만 Source 를 만든다).
func newExternalSources(r *OctoVaultReconciler, mw ...extsrc.Middleware) *extsrc.Registry {

	reg := extsrc.NewRegistry(mw...)
	reg.Register(awsSecretsManagerSpec, func() extsrc.Source {
		if r.AwsSM == nil {

			return nil
		}

		return awsSecretsManagerSource(r.AwsSM)
	})
	reg.Register(awsParameterStoreSpec, func() extsrc.Source {
		if r.AwsPS == nil {

			return nil
		}

		return awsParameterStoreSource(r.AwsPS)
	})
	reg.Register(ncpSecretManagerSpec, func() extsrc.Source {
		if r.NcpSM == nil {

			return nil
		}

		return ncpSecretManagerSource(r.NcpSM)
	})

	return reg
}

func awsSecretsManagerSource(p AwsSecretsProvider) extsrc.Source {
	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		val, meta, err := p.GetSecret(ctx, ref.Name)
		if err != nil {

			return extsrc.Value{}, err
		}

		// 순서가 바뀌어도 같은 상태로 보도록 정렬한다(AWS 가 순서를 보장하지 않는다).
		return extsrc.Value{Data: val, VersionID: meta.VersionID, VersionStages: sortedCopy(meta.VersionStages)}, nil
	})
}

func awsParameterStoreSource(p AwsParamProvider) extsrc.Source {
	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		val, meta, err := p.GetParameter(ctx, ref.Name, ref.WithDecryption)
		if err != nil {

			return extsrc.Value{}, err
		}

		return extsrc.Value{Data: val, VersionID: strconv.FormatInt(meta.Version, 10)}, nil
	})
}

// ncpSecretManagerSource name 은 시크릿 이름(3~15자) 또는 ID(64자 hex)다. stage 는 정규화된 값(비우면 active).
// VersionID 는 시크릿이 마지막으로 바뀐 시각이다(ncpsm.Meta.VersionID). NCP 에는 값 버전 ID 가 없다.
func ncpSecretManagerSource(p NcpSecretsProvider) extsrc.Source {
	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		// ref.Stage 는 파이프라인이 ncpsm.NormalizeStage 로 검사하고 정규화한 값이다.
		val, meta, err := p.GetSecret(ctx, ref.Name, ref.Stage)
		if err != nil {

			return extsrc.Value{}, err
		}

		return extsrc.Value{Data: val, VersionID: meta.VersionID, VersionStages: []string{meta.Stage}}, nil
	})
}
