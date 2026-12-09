// Package awstest 실제 AWS SDK 설정(자격증명 체인, 리전)으로 테스트할 때 쓰는 도우미. 테스트에서만 import 한다.
package awstest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

// credentialEnv SDK 의 기본 자격증명 체인이 읽는 환경변수. 테스트 프로세스의 값이 섞이지 않게 비운다.
var credentialEnv = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_EC2_METADATA_DISABLED",
	"AWS_REGION", "AWS_DEFAULT_REGION",
}

// LoadDefaultConfig 컨트롤러(cmd 의 loadAWSConfig)처럼 SDK 의 기본 설정을 읽는다. 다만 환경변수와 공유 설정 파일은
// 비어 있고, EC2 IMDS 는 닫힌 포트를 가리켜 접속이 거부된다. IRSA 도 Pod Identity 도 없고 노드의 IMDS 에도 닿지
// 않는 클러스터와 같다. IMDS 클라이언트는 재시도하지 않게 해 테스트가 SDK 의 backoff 를 기다리지 않게 한다.
//
// API 요청은 실제 AWS 가 아니라 테스트 서버로 간다. 요청이 서버에 닿으면 테스트가 실패한다. opts 로 리전이나
// 자격증명을 더 줄 수 있다.
func LoadDefaultConfig(t *testing.T, opts ...func(*awsconfig.LoadOptions) error) aws.Config {
	t.Helper()

	return LoadDefaultConfigWithEnv(t, nil, opts...)
}

// LoadDefaultConfigWithEnv LoadDefaultConfig 와 같되, 비운 환경변수 위에 env 를 둔다. IRSA
// (AWS_WEB_IDENTITY_TOKEN_FILE)나 EKS Pod Identity(AWS_CONTAINER_CREDENTIALS_FULL_URI)를 설정한 컨트롤러를 흉내 낼 때
// 쓴다.
func LoadDefaultConfigWithEnv(t *testing.T, env map[string]string,
	opts ...func(*awsconfig.LoadOptions) error) aws.Config {
	t.Helper()

	for _, k := range credentialEnv {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))

	closed := httptest.NewServer(http.NotFoundHandler())
	imdsURL := closed.URL
	closed.Close()

	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("request reached the AWS API: %s %s", r.Method, r.URL)
	}))
	t.Cleanup(api.Close)

	base := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithBaseEndpoint(api.URL),
		awsconfig.WithEC2RoleCredentialOptions(func(o *ec2rolecreds.Options) {
			o.Client = imds.New(imds.Options{Endpoint: imdsURL, Retryer: aws.NopRetryer{}})
		}),
	}
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), append(base, opts...)...)
	if err != nil {

		t.Fatalf("load aws config: %v", err)
	}

	return cfg
}
