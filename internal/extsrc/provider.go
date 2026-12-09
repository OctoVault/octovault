// Package extsrc values.yaml 의 외부 시크릿 소스들이 함께 쓰는 정의.
//
// provider 이름은 OctoVault status(ExternalRefStatus.Provider)와 지표 라벨(provider)에 같은 값으로
// 나간다. 같은 문자열을 곳곳에 직접 쓰면 오타 하나로 지표와 status 가 어긋나므로 여기 상수만 쓴다.
package extsrc

const (
	// ProviderAwsSecretsManager AWS Secrets Manager.
	ProviderAwsSecretsManager = "AwsSecretsManager"

	// ProviderAwsParameterStore AWS Systems Manager Parameter Store.
	ProviderAwsParameterStore = "AwsParameterStore"

	// ProviderNcpSecretManager Naver Cloud Platform Secret Manager.
	ProviderNcpSecretManager = "NcpSecretManager"
)
