package controller

import (
	"context"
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

// itemResolver 외부 소스 타입 하나의 값을 가져온다. 성공하면 값과 status.externalRefs 항목을 돌려준다.
type itemResolver func(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure)

// resolveSecretItem Secret 항목 하나의 값을 정한다. Text 는 values.yaml 의 값을 그대로 쓰고, 외부 소스
// 타입은 해당 resolver 로 가져온다. 외부 소스가 아니면 ref 는 nil 이다.
func (r *OctoVaultReconciler) resolveSecretItem(ctx context.Context, key string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {

	if isTextType(it.Type) {
		if f := ncpOnlyField(it); f != "" {

			return nil, nil, ncpFieldNotSupported(key, f)
		}

		return []byte(it.Value), nil, nil
	}

	resolve, ncpFieldsAllowed := r.resolverFor(strings.ToLower(strings.TrimSpace(it.Type)))
	if resolve == nil {

		return nil, nil, &itemFailure{reason: "UnsupportedDataType", message: fmt.Sprintf("unsupported data.type %q for key %q", it.Type, key)}
	}
	if f := ncpOnlyField(it); f != "" && !ncpFieldsAllowed {

		return nil, nil, ncpFieldNotSupported(key, f)
	}

	return resolve(ctx, key, it)
}

// resolverFor 타입 이름(소문자)에 맞는 resolver 와, 그 타입이 NCP 전용 필드(stage)를 받는지.
func (r *OctoVaultReconciler) resolverFor(typ string) (itemResolver, bool) {
	switch typ {
	case "awssecretmanager":
		return r.resolveAwsSecretManager, false
	case "awsparameterstore", "parameterstore", "ssm":
		return r.resolveAwsParameterStore, false
	case "ncpsecretmanager":
		return r.resolveNcpSecretManager, true
	}

	return nil, false
}

func (r *OctoVaultReconciler) resolveAwsSecretManager(ctx context.Context, k string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {
	if r.AwsSM == nil {

		return nil, nil, &itemFailure{reason: "AwsNotConfigured", message: "AwsSecretManager type requires controller to be configured with AWS provider"}
	}

	name := strings.TrimSpace(it.Name)
	if name == "" {

		return nil, nil, invalidData("Secret data item %q missing 'name' for AwsSecretManager", k)
	}

	val, meta, err := r.AwsSM.GetSecret(ctx, name)
	if err != nil {

		return nil, nil, &itemFailure{reason: "AwsSecretFetchFailed", message: fmt.Sprintf("failed to fetch from AWS secret manager %q: %v", name, err)}
	}

	if jk := strings.TrimSpace(it.JSONKey); jk != "" {

		val, err = r.AwsSM.ExtractJSONKey(val, jk)
		if err != nil {

			return nil, nil, &itemFailure{reason: "AWSSecretJSONKeyError", message: fmt.Sprintf("aws secret %q jsonKey=%q: %v", name, jk, err)}
		}
	}

	return val, &octovaultv1alpha1.ExternalRefStatus{
		Provider:  extsrc.ProviderAwsSecretsManager,
		Name:      name,
		VersionID: meta.VersionID,
		// 순서가 바뀌어도 같은 상태로 보도록 정렬한다(AWS 가 순서를 보장하지 않는다).
		VersionStages: sortedCopy(meta.VersionStages),
		Key:           k,
	}, nil
}

func (r *OctoVaultReconciler) resolveAwsParameterStore(ctx context.Context, k string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {
	if r.AwsPS == nil {

		return nil, nil, &itemFailure{reason: "ExternalSourceUnavailable", message: fmt.Sprintf("AwsParameterStore provider unavailable for %q", k)}
	}

	paramName := strings.TrimSpace(it.Name)
	if paramName == "" {

		return nil, nil, invalidData("Secret data item %q requires .name for AwsParameterStore", k)
	}

	withDecryption := it.WithDecryption == nil || *it.WithDecryption
	val, meta, err := r.AwsPS.GetParameter(ctx, paramName, withDecryption)
	if err != nil {

		return nil, nil, &itemFailure{reason: "ExternalSourceFetchFailed", message: fmt.Sprintf("failed to fetch from AWS parameter store %q: %v", paramName, err)}
	}

	if jk := strings.TrimSpace(it.JSONKey); jk != "" {

		// 값이 JSON일 때 특정 키만
		val, err = r.AwsPS.ExtractJSONKey(val, jk)
		if err != nil {

			return nil, nil, &itemFailure{reason: "ExternalJSONExtractFailed", message: fmt.Sprintf("aws parameter %q jsonKey=%q: %v", paramName, jk, err)}
		}
	}

	return val, &octovaultv1alpha1.ExternalRefStatus{
		Provider:  extsrc.ProviderAwsParameterStore,
		Name:      paramName,
		VersionID: strconv.FormatInt(meta.Version, 10),
		Key:       k,
	}, nil
}

// resolveNcpSecretManager name 은 시크릿 이름(3~15자) 또는 ID(64자 hex)다. stage 를 비우면 active.
// VersionID 는 시크릿이 마지막으로 바뀐 시각이다(ncpsm.Meta.VersionID). NCP 에는 값 버전 ID 가 없다.
func (r *OctoVaultReconciler) resolveNcpSecretManager(ctx context.Context, k string, it valuesItem) ([]byte, *octovaultv1alpha1.ExternalRefStatus, *itemFailure) {
	if r.NcpSM == nil {

		return nil, nil, &itemFailure{reason: "NcpNotConfigured",
			message: "NcpSecretManager type requires the controller to be configured with NCP Secret Manager (NCP_SM_ENABLED=true and credentials)"}
	}

	secretID := strings.TrimSpace(it.Name)
	if secretID == "" {

		return nil, nil, invalidData("Secret data item %q missing 'name' (secret name or id) for NcpSecretManager", k)
	}

	// 잘못된 stage 는 조회해 봐야 결과가 같으므로 요청 전에 InvalidData 로 알린다.
	stage, err := ncpsm.NormalizeStage(it.Stage)
	if err != nil {

		return nil, nil, invalidData("Secret data item %q: %v", k, err)
	}

	val, meta, err := r.NcpSM.GetSecret(ctx, secretID, stage)
	if err != nil {

		return nil, nil, &itemFailure{reason: "NcpSecretFetchFailed", message: fmt.Sprintf("failed to fetch from NCP secret manager %q: %v", secretID, err)}
	}

	if jk := strings.TrimSpace(it.JSONKey); jk != "" {

		val, err = r.NcpSM.ExtractJSONKey(val, jk)
		if err != nil {

			return nil, nil, &itemFailure{reason: "NcpSecretJSONKeyError", message: fmt.Sprintf("ncp secret %q jsonKey=%q: %v", secretID, jk, err)}
		}
	}

	return val, &octovaultv1alpha1.ExternalRefStatus{
		Provider:      extsrc.ProviderNcpSecretManager,
		Name:          secretID,
		VersionID:     meta.VersionID,
		VersionStages: []string{meta.Stage},
		Key:           k,
	}, nil
}
