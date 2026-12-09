package awserr

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/aws/awstest"
)

// sdkError SDK 가 돌려주는 모양(OperationError → ResponseError(RequestID) → 서비스 에러).
func sdkError(status int, requestID string, apiErr error) error {

	resp := &smithyhttp.Response{Response: &http.Response{StatusCode: status}}

	return &smithy.OperationError{ServiceID: "SSM", OperationName: "GetParameter", Err: &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{Response: resp, Err: apiErr},
		RequestID:     requestID,
	}}
}

// 요약은 에러 코드뿐이다. RequestID 와 서비스의 메시지(컨트롤러의 IAM 역할과 시도마다 바뀌는 세션 이름을
// 담는다)는 로그용 원본에만 남는다.
func TestClassify_SummaryIsTheErrorCodeOnly(t *testing.T) {

	msg := func(session string) string {
		return "User: arn:aws:sts::123456789012:assumed-role/octovault/" + session +
			" is not authorized to perform: secretsmanager:GetSecretValue"
	}
	a := Classify(sdkError(400, "req-1",
		&smithy.GenericAPIError{Code: "AccessDeniedException", Message: msg("1700000000")}))
	b := Classify(sdkError(400, "req-2",
		&smithy.GenericAPIError{Code: "AccessDeniedException", Message: msg("1700003600")}))

	assert.Equal(t, "AccessDeniedException", a.Error())
	assert.Equal(t, a.Error(), b.Error())
	assert.NotContains(t, a.Error(), "123456789012")
	assert.Contains(t, apierr.Detail(a), "req-1", "the request id stays available for logs")
	assert.Contains(t, apierr.Detail(a), "assumed-role/octovault", "the service message stays available for logs")
	assert.False(t, apierr.IsTemporary(a))
	_, ok := errors.AsType[smithy.APIError](a)
	assert.True(t, ok, "the SDK error stays in the chain")
}

func TestClassify_Temporary(t *testing.T) {

	throttled := Classify(sdkError(400, "r",
		&smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}))
	assert.True(t, apierr.IsTemporary(throttled))

	unavailable := Classify(sdkError(503, "r", errors.New("service unavailable")))
	assert.True(t, apierr.IsTemporary(unavailable))
	assert.Equal(t, "503 Service Unavailable", unavailable.Error())

	assert.Nil(t, Classify(nil))
}

// 응답을 받았지만 본문을 읽지 못한 실패는 본문 문제로 요약한다. 상태 코드만 쓰면 "200 OK" 가 실패의 요약이 된다.
func TestClassify_UnexpectedBody(t *testing.T) {

	got := Classify(sdkError(200, "req-1", &smithy.DeserializationError{Err: errors.New("invalid character '<'")}))
	assert.Equal(t, "unexpected response body (200 OK)", got.Error())
	assert.False(t, apierr.IsTemporary(got))
	assert.Contains(t, apierr.Detail(got), "invalid character", "the parser's error stays available for logs")
}

// 응답을 받지 못한 에러 중 일시적이라고 확인된 것만 일시적 실패다. 자격증명이나 리전이 없어 SDK 가 요청을
// 보내지도 못한 실패는 설정을 고칠 때까지 같으므로 영구 실패이고, 요약은 늘 같다. 에러는 실제 SDK 가 만든다.
func TestClassify_NotSent(t *testing.T) {

	call := func(cfg aws.Config) error {
		_, err := secretsmanager.NewFromConfig(WithCredentialErrors(cfg)).
			GetSecretValue(context.Background(), &secretsmanager.GetSecretValueInput{SecretId: aws.String("s")})

		return err
	}

	// IRSA 도 Pod Identity 도 없고 노드의 IMDS 에도 닿지 않는다. SDK 는 IMDS 의 접속 거부(*net.OpError)를 %w 로
	// 감싸 돌려주므로 표시가 없으면 네트워크 오류로 보인다.
	noCredentials := call(awstest.LoadDefaultConfig(t, awsconfig.WithRegion("us-east-1")))
	require.ErrorAs(t, noCredentials, new(net.Error), "the IMDS dial error is in the chain")

	// 자격증명은 있지만 리전이 없다. 엔드포인트를 리전으로 정하게 테스트 서버 주소를 지운다.
	noRegion := call(awstest.LoadDefaultConfig(t, awsconfig.WithBaseEndpoint(""),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""))))

	for name, raw := range map[string]error{"no credentials": noCredentials, "no region": noRegion} {

		err := Classify(raw)
		assert.False(t, apierr.IsTemporary(err), name)
		assert.Equal(t, ErrNotSent, err.Error(), name)
		assert.Equal(t, raw.Error(), apierr.Detail(err), "%s: the cause stays available for logs", name)
	}

	// 네트워크 오류와 타임아웃은 일시적이다.
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	assert.True(t, apierr.IsTemporary(Classify(&smithy.OperationError{Err: dial})))
	assert.Equal(t, "network error", Classify(&smithy.OperationError{Err: dial}).Error())
	assert.Equal(t, "timeout", Classify(&smithy.OperationError{Err: context.DeadlineExceeded}).Error())
}

// 자격증명을 기다리던 호출자의 ctx 가 끝난 것은 자격증명 출처의 실패가 아니다.
func TestWithCredentialErrors_CallerContextIsNotACredentialFailure(t *testing.T) {

	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()

	provider := WithCredentialErrors(aws.Config{Credentials: aws.CredentialsProviderFunc(
		func(ctx context.Context) (aws.Credentials, error) { return aws.Credentials{}, ctx.Err() },
	)}).Credentials
	_, err := provider.Retrieve(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, "timeout", Classify(err).Error())
	assert.True(t, apierr.IsTemporary(Classify(err)))

	// 익명 자격증명은 그대로 알아볼 수 있어야 한다. SDK 는 그때 서명을 건너뛴다.
	anonymous := WithCredentialErrors(aws.Config{Credentials: aws.AnonymousCredentials{}}).Credentials
	assert.True(t, aws.IsCredentialsProvider(anonymous, (*aws.AnonymousCredentials)(nil)))
	assert.Nil(t, WithCredentialErrors(aws.Config{}).Credentials)
}

// 감싼 provider 도 자격증명 출처를 그대로 알린다. SDK 는 aws.CredentialProviderSource 로 User-Agent 에 출처를 적는데,
// 감싸면서 그 정보가 사라지면 안 된다.
func TestWithCredentialErrors_KeepsTheProviderSources(t *testing.T) {

	inner := aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""))
	want := inner.ProviderSources()
	require.NotEmpty(t, want)

	cfg := WithCredentialErrors(aws.Config{Credentials: inner})
	src, ok := cfg.Credentials.(aws.CredentialProviderSource)
	require.True(t, ok, "the wrapper hides aws.CredentialProviderSource")
	assert.Equal(t, want, src.ProviderSources())
}
