package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/extsrc"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// itemFailure values.yaml 의 Secret 항목 하나를 풀지 못한 이유. status 의 Ready 조건 reason 과 message 로 나간다.
type itemFailure struct {
	reason  string
	message string
}

func invalidData(format string, args ...any) *itemFailure {
	return &itemFailure{reason: "InvalidData", message: fmt.Sprintf(format, args...)}
}

// ncpOnlyField it 에 NcpSecretManager 전용 필드가 있으면 그 이름. 공백뿐인 값은 쓰지 않은 것으로 본다
// (ncpsm.NormalizeStage 와 같은 기준).
func ncpOnlyField(it valuesItem) string {
	if strings.TrimSpace(it.Stage) != "" {

		return "stage"
	}

	return ""
}

func ncpFieldNotSupported(key, field string) *itemFailure {
	return invalidData("data item %q: %s is only supported for NcpSecretManager", key, field)
}

// validateDataKeys data 항목의 키가 비지 않았고, ConfigMap/Secret 키로 쓸 수 있으며, 서로 겹치지 않는지 본다.
// API 서버가 거부할 키를 미리 걸러, 재시도해도 실패할 Create/Update 를 보내지 않는다. 키는 앞뒤 공백을 뗀 값으로
// 비교한다(대상에 쓰는 키와 같은 기준). 겹치는 키를 받으면 뒤 항목이 앞 항목을 조용히 덮어쓰는데,
// status.externalRefs 에는 둘 다 남아 실제 값과 어긋난다.
func validateDataKeys(items []valuesItem) *itemFailure {

	seen := make(map[string]struct{}, len(items))
	for _, it := range items {

		k := strings.TrimSpace(it.Key)
		if k == "" {

			return invalidData("data.key must be non-empty")
		}
		if errs := validation.IsConfigMapKey(k); len(errs) > 0 {

			return invalidData("invalid data.key %q: %s", k, strings.Join(errs, "; "))
		}
		if _, dup := seen[k]; dup {

			return invalidData("duplicate data.key %q", k)
		}
		seen[k] = struct{}{}
	}

	return nil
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

		return "", &itemFailure{reason: "UnsupportedDataType",
			message: fmt.Sprintf("data.type %q for key %q is only supported when metadata.type is Secret", it.Type, key)}
	}
	if f := ncpOnlyField(it); f != "" {

		return "", ncpFieldNotSupported(key, f)
	}

	return it.Value, nil
}

// resolveSecretItem Secret 항목 하나의 값을 정한다. Text 는 values.yaml 의 값을 그대로 쓰고, 외부 소스
// 타입은 resolveExternalItem 으로 가져온다. 외부 소스가 아니면 ref 는 nil 이다.
func (r *OctoVaultReconciler) resolveSecretItem(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	if isTextType(it.Type) {
		if f := ncpOnlyField(it); f != "" {

			return nil, nil, ncpFieldNotSupported(key, f)
		}

		return []byte(it.Value), nil, nil
	}

	return r.resolveExternalItem(ctx, key, it)
}

// resolveExternalItem 모든 외부 소스가 같은 순서로 거치는 파이프라인:
// 타입 찾기 → 전용 필드 확인 → 설정 확인 → name 확인 → 조회 → jsonKey 추출 → status.externalRefs 항목.
// provider 마다 다른 것(reason, 메시지, jsonKey 규칙, 조회)은 extsrc.Spec 과 extsrc.Source 에만 있다.
func (r *OctoVaultReconciler) resolveExternalItem(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	spec, src, ok := r.externalSources().Lookup(it.Type)
	if !ok {

		return nil, nil, &itemFailure{reason: "UnsupportedDataType", message: fmt.Sprintf("unsupported data.type %q for key %q", it.Type, key)}
	}
	if f := ncpOnlyField(it); f != "" && !spec.StageSupported {

		return nil, nil, ncpFieldNotSupported(key, f)
	}
	if src == nil {

		return nil, nil, &itemFailure{reason: spec.Reasons.NotConfigured, message: spec.NotConfiguredMessage(key)}
	}

	name := strings.TrimSpace(it.Name)
	if name == "" {

		return nil, nil, invalidData(spec.MissingNameFormat, key)
	}

	v, err := src.Fetch(ctx, extsrc.Ref{
		Key:            key,
		Name:           name,
		Stage:          it.Stage,
		WithDecryption: it.WithDecryption == nil || *it.WithDecryption,
	})
	var denied *extsrc.DeniedError
	if errors.As(err, &denied) {

		// 정책(허용 목록)이 막았다. provider 는 불리지 않았다.
		return nil, nil, &itemFailure{reason: denied.Reason, message: denied.Message}
	}
	var invalid *extsrc.InvalidRefError
	if errors.As(err, &invalid) {

		// 잘못된 입력은 조회해 봐야 결과가 같으므로 재시도할 실패가 아니라 InvalidData 다.
		return nil, nil, invalidData("Secret data item %q: %v", key, invalid.Err)
	}
	if err != nil {

		return nil, nil, &itemFailure{reason: spec.Reasons.FetchFailed, message: fmt.Sprintf("failed to fetch from %s %q: %v", spec.FetchSubject, name, err)}
	}

	val := v.Data
	if jk := strings.TrimSpace(it.JSONKey); jk != "" {

		if val, err = spec.ExtractJSONKey(val, jk); err != nil {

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

// externalSources 설정된 provider 로 만든 외부 소스 Registry. 처음 쓸 때 한 번 만든다.
// 모든 소스는 OctoRepository 의 허용 목록(externalSecretAllowlist)을 먼저 거친다.
func (r *OctoVaultReconciler) externalSources() *extsrc.Registry {

	r.sourcesOnce.Do(func() {

		r.sources = newExternalSources(r.AwsSM, r.AwsPS, r.NcpSM)
		r.sources.Use(externalSecretAllowlist)
	})

	return r.sources
}

// Spec 의 reason 과 메시지는 status 로 나가는 공개 API 다. 이전 값과 한 글자도 다르지 않아야 한다.
var (
	awsSecretsManagerSpec = extsrc.Spec{
		Provider: extsrc.ProviderAwsSecretsManager,
		Types:    []string{"AwsSecretManager"},
		Reasons:  extsrc.Reasons{NotConfigured: "AwsNotConfigured", FetchFailed: "AwsSecretFetchFailed", JSONKeyFailed: "AWSSecretJSONKeyError"},
		NotConfiguredMessage: func(string) string {
			return "AwsSecretManager type requires controller to be configured with AWS provider"
		},
		MissingNameFormat: "Secret data item %q missing 'name' for AwsSecretManager",
		FetchSubject:      "AWS secret manager",
		JSONKeySubject:    "aws secret",
	}

	awsParameterStoreSpec = extsrc.Spec{
		Provider: extsrc.ProviderAwsParameterStore,
		Types:    []string{"AwsParameterStore", "ParameterStore", "SSM"},
		Reasons:  extsrc.Reasons{NotConfigured: "ExternalSourceUnavailable", FetchFailed: "ExternalSourceFetchFailed", JSONKeyFailed: "ExternalJSONExtractFailed"},
		NotConfiguredMessage: func(key string) string {
			return fmt.Sprintf("AwsParameterStore provider unavailable for %q", key)
		},
		MissingNameFormat: "Secret data item %q requires .name for AwsParameterStore",
		FetchSubject:      "AWS parameter store",
		JSONKeySubject:    "aws parameter",
	}

	// NCP 시크릿 값은 평평한 key-value 라 "db.password" 같은 최상위 키를 먼저 찾는다(ncpsm.ExtractJSONKey).
	ncpSecretManagerSpec = extsrc.Spec{
		Provider:       extsrc.ProviderNcpSecretManager,
		Types:          []string{"NcpSecretManager"},
		StageSupported: true,
		Extract:        ncpsm.ExtractJSONKey,
		Reasons:        extsrc.Reasons{NotConfigured: "NcpNotConfigured", FetchFailed: "NcpSecretFetchFailed", JSONKeyFailed: "NcpSecretJSONKeyError"},
		NotConfiguredMessage: func(string) string {
			return "NcpSecretManager type requires the controller to be configured with NCP Secret Manager (NCP_SM_ENABLED=true and credentials)"
		},
		MissingNameFormat: "Secret data item %q missing 'name' (secret name or id) for NcpSecretManager",
		FetchSubject:      "NCP secret manager",
		JSONKeySubject:    "ncp secret",
	}
)

// newExternalSources 지원하는 모든 외부 소스를 등록한다. nil provider 는 "설정되지 않음"으로 등록한다
// (인터페이스에 nil 포인터를 감싸 넣지 않도록 provider 가 있을 때만 Source 를 만든다).
func newExternalSources(sm AwsSecretsProvider, ps AwsParamProvider, ncp NcpSecretsProvider) *extsrc.Registry {

	reg := extsrc.NewRegistry()

	var smSrc, psSrc, ncpSrc extsrc.Source
	if sm != nil {

		smSrc = awsSecretsManagerSource(sm)
	}
	if ps != nil {

		psSrc = awsParameterStoreSource(ps)
	}
	if ncp != nil {

		ncpSrc = ncpSecretManagerSource(ncp)
	}

	reg.Register(awsSecretsManagerSpec, smSrc)
	reg.Register(awsParameterStoreSpec, psSrc)
	reg.Register(ncpSecretManagerSpec, ncpSrc)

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

// ncpSecretManagerSource name 은 시크릿 이름(3~15자) 또는 ID(64자 hex)다. stage 를 비우면 active.
// VersionID 는 시크릿이 마지막으로 바뀐 시각이다(ncpsm.Meta.VersionID). NCP 에는 값 버전 ID 가 없다.
func ncpSecretManagerSource(p NcpSecretsProvider) extsrc.Source {
	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		// 잘못된 stage 는 조회해 봐야 결과가 같으므로 요청 전에 거부한다.
		stage, err := ncpsm.NormalizeStage(ref.Stage)
		if err != nil {

			return extsrc.Value{}, &extsrc.InvalidRefError{Err: err}
		}

		val, meta, err := p.GetSecret(ctx, ref.Name, stage)
		if err != nil {

			return extsrc.Value{}, err
		}

		return extsrc.Value{Data: val, VersionID: meta.VersionID, VersionStages: []string{meta.Stage}}, nil
	})
}
