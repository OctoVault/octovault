package v1alpha1

// Ready condition 의 reason. status.conditions[type=Ready].reason 으로 나가며, 경보나 스크립트는 이 값으로
// 실패를 구분한다. 값을 바꾸면 사용자 쪽 경보가 깨지므로 지우거나 이름을 바꾸지 않는다.
//
// Ready=True 는 성공, Ready=False 는 고쳐야 하는 실패, Ready=Unknown 은 다시 시도하면 풀릴 수 있는 일시적
// 실패다(같은 reason 이 원인에 따라 False 일 수도 Unknown 일 수도 있다. 예: FetchFailed 는 404 면 False,
// 5xx 면 Unknown).

// 두 리소스에 공통인 reason.
const (
	// ReasonReconcileError 어느 실패로도 분류되지 않은 에러(대부분 Kubernetes API 호출 실패). 항상 Unknown.
	ReasonReconcileError = "ReconcileError"
	// ReasonRateLimited GitHub rate limit. 리셋 시각에 다시 본다.
	ReasonRateLimited = "RateLimited"
	// ReasonCredentialsNotFound credentialsRef 의 Secret 이 없거나 octovault.it/repository=true 라벨이 없다.
	ReasonCredentialsNotFound = "CredentialsNotFound"
	// ReasonSecretMissingPassword credentials Secret 에 password 키가 없다.
	ReasonSecretMissingPassword = "SecretMissingPassword"
	// ReasonSecretLegacyAnnotation credentials Secret 이 지원하지 않는 옛 annotation 형식을 쓴다.
	ReasonSecretLegacyAnnotation = "SecretLegacyAnnotation"
	// ReasonSecretInvalidPassword 토큰에 제어 문자가 있다.
	ReasonSecretInvalidPassword = "SecretInvalidPassword"
	// ReasonSecretInvalidPasswordEncoding base64 로 표시된 토큰을 풀 수 없다.
	ReasonSecretInvalidPasswordEncoding = "SecretInvalidPasswordEncoding"
)

// OctoRepository 의 reason.
const (
	// ReasonAccessible 토큰이 유효하고 organization 이 보인다.
	ReasonAccessible = "Accessible"
	// ReasonAccessibleLimitedToPublic 접근할 수 있지만 classic PAT 에 repo scope 가 없어 public 저장소만 읽는다.
	ReasonAccessibleLimitedToPublic = "AccessibleLimitedToPublic"
	// ReasonInvalidOrganization spec.organization 이 github.com/<owner> 형식이 아니다.
	ReasonInvalidOrganization = "InvalidOrganization"
	// ReasonCheckerNotConfigured 컨트롤러가 접근 검증기 없이 시작됐다.
	//
	// Deprecated: 컨트롤러는 접근 검증기 없이 시작하지 않으므로(controller.Setup) 더는 쓰지 않는다. 이 reason 을
	// 보던 도구가 깨지지 않게 이름만 남긴다.
	ReasonCheckerNotConfigured = "CheckerNotConfigured"
	// ReasonAccessDenied 토큰이 거부됐거나 organization 이 보이지 않는다.
	ReasonAccessDenied = "AccessDenied"
	// ReasonAccessCheckFailed 접근을 검증하지 못했다(네트워크, 5xx 면 Unknown).
	ReasonAccessCheckFailed = "AccessCheckFailed"
)

// OctoVault 의 reason.
const (
	// ReasonSynced values.yaml 을 대상에 적용했다.
	ReasonSynced = "Synced"
	// ReasonRevisionUnresolved 적용했지만 커밋 revision 을 알아내지 못했다(Ready=True).
	ReasonRevisionUnresolved = "RevisionUnresolved"
	// ReasonOctoRepositoryNotFound spec.octoRepositoryRef 의 OctoRepository 가 없다.
	ReasonOctoRepositoryNotFound = "OctoRepositoryNotFound"
	// ReasonNamespaceNotAllowed OctoVault 의 네임스페이스가 OctoRepository 의 allowedNamespaces 에 없다.
	ReasonNamespaceNotAllowed = "NamespaceNotAllowed"
	// ReasonInvalidRepositoryReference spec.repository 나 path 가 올바르지 않다.
	ReasonInvalidRepositoryReference = "InvalidRepositoryReference"
	// ReasonRepositoryOwnerMismatch spec.repository 의 owner 가 OctoRepository 의 organization 과 다르거나, 저장소가
	// 그 organization 밖의 owner 로 옮겨졌다(GitHub 이 옛 주소를 새 저장소로 리다이렉트한다).
	ReasonRepositoryOwnerMismatch = "RepositoryOwnerMismatch"
	// ReasonFetchFailed values.yaml 을 받지 못했다.
	ReasonFetchFailed = "FetchFailed"
	// ReasonParseFailed values.yaml 을 YAML 로 읽을 수 없다.
	ReasonParseFailed = "ParseFailed"
	// ReasonInvalidType metadata.type 이 ConfigMap 이나 Secret 이 아니다.
	ReasonInvalidType = "InvalidType"
	// ReasonInvalidData spec.data 항목이 올바르지 않다(빈 키, 중복 키, 허용되지 않는 필드).
	ReasonInvalidData = "InvalidData"
	// ReasonUnsupportedDataType 이 출력 종류에서 쓸 수 없는 data.type 이다.
	ReasonUnsupportedDataType = "UnsupportedDataType"
	// ReasonInvalidTargetNamespace spec.targetNamespace 가 OctoVault 의 네임스페이스와 다르다.
	ReasonInvalidTargetNamespace = "InvalidTargetNamespace"
	// ReasonTargetNotOwned 같은 이름의 대상이 있지만 이 OctoVault 의 것이 아니다.
	ReasonTargetNotOwned = "TargetNotOwned"
	// ReasonApplyFailed 대상을 쓰지 못했다.
	ReasonApplyFailed = "ApplyFailed"
	// ReasonStaleTargetCleanupFailed 적용했지만 이전 대상(타입 전환, 이전 targetName)을 정리하지 못했다.
	ReasonStaleTargetCleanupFailed = "StaleTargetCleanupFailed"
	// ReasonExternalSecretNotAllowed 외부 시크릿이 OctoRepository 의 허용 목록에 없다.
	ReasonExternalSecretNotAllowed = "ExternalSecretNotAllowed"

	// ReasonAwsNotConfigured AWS 소스를 쓸 수 없다(자격 증명 없음).
	ReasonAwsNotConfigured = "AwsNotConfigured"
	// ReasonAwsSecretFetchFailed AWS Secrets Manager 조회 실패.
	ReasonAwsSecretFetchFailed = "AwsSecretFetchFailed"
	// ReasonAWSSecretJSONKeyError AWS Secrets Manager 값에서 jsonKey 를 꺼내지 못했다.
	ReasonAWSSecretJSONKeyError = "AWSSecretJSONKeyError"
	// ReasonExternalSourceUnavailable AWS Parameter Store 를 쓸 수 없다.
	ReasonExternalSourceUnavailable = "ExternalSourceUnavailable"
	// ReasonExternalSourceFetchFailed AWS Parameter Store 조회 실패.
	ReasonExternalSourceFetchFailed = "ExternalSourceFetchFailed"
	// ReasonExternalJSONExtractFailed AWS Parameter Store 값에서 jsonKey 를 꺼내지 못했다.
	ReasonExternalJSONExtractFailed = "ExternalJSONExtractFailed"
	// ReasonNcpNotConfigured NCP Secret Manager 를 쓸 수 없다.
	ReasonNcpNotConfigured = "NcpNotConfigured"
	// ReasonNcpSecretFetchFailed NCP Secret Manager 조회 실패.
	ReasonNcpSecretFetchFailed = "NcpSecretFetchFailed"
	// ReasonNcpSecretJSONKeyError NCP Secret Manager 값에서 jsonKey 를 꺼내지 못했다.
	ReasonNcpSecretJSONKeyError = "NcpSecretJSONKeyError"
)

// Warning 이벤트에만 쓰는 reason. Ready condition 의 reason 이 아니다(Ready 는 그대로 두고 알리기만 한다). 이벤트를
// 거르는 경보와 스크립트가 쓰므로 Ready reason 과 같이 지우거나 이름을 바꾸지 않는다.
const (
	// EventReasonReleaseTargetsFailed OctoVault 를 지우는 중인데 대상의 소유 표시를 지우지 못해 삭제가 기다린다.
	EventReasonReleaseTargetsFailed = "ReleaseTargetsFailed"
	// EventReasonInvalidPollInterval spec.pollInterval 을 duration 으로 읽지 못해 기본 주기로 poll 한다.
	EventReasonInvalidPollInterval = "InvalidPollInterval"
	// EventReasonReservedKeysIgnored values.yaml 의 metadata 가 컨트롤러 전용(octovault.it) 키를 써서 무시했다.
	EventReasonReservedKeysIgnored = "ReservedKeysIgnored"
)
