package awserr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"

	"github.com/octovault/octovault/internal/apierr"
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
	a := Classify(sdkError(400, "req-1", &smithy.GenericAPIError{Code: "AccessDeniedException", Message: msg("1700000000")}))
	b := Classify(sdkError(400, "req-2", &smithy.GenericAPIError{Code: "AccessDeniedException", Message: msg("1700003600")}))

	assert.Equal(t, "AccessDeniedException", a.Error())
	assert.Equal(t, a.Error(), b.Error())
	assert.NotContains(t, a.Error(), "123456789012")
	assert.Contains(t, apierr.Detail(a), "req-1", "the request id stays available for logs")
	assert.Contains(t, apierr.Detail(a), "assumed-role/octovault", "the service message stays available for logs")
	assert.False(t, apierr.IsTemporary(a))
	assert.True(t, errors.As(a, new(smithy.APIError)), "the SDK error stays in the chain")
}

func TestClassify_Temporary(t *testing.T) {

	throttled := Classify(sdkError(400, "r", &smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}))
	assert.True(t, apierr.IsTemporary(throttled))

	unavailable := Classify(sdkError(503, "r", errors.New("service unavailable")))
	assert.True(t, apierr.IsTemporary(unavailable))
	assert.Equal(t, "503 Service Unavailable", unavailable.Error())

	assert.Nil(t, Classify(nil))
}

// 응답을 받지 못한 에러 중 일시적이라고 확인된 것만 일시적 실패다. 자격증명이나 리전이 없어 SDK 가 요청을
// 보내지도 못한 실패는 설정을 고칠 때까지 같으므로 영구 실패이고, 요약은 늘 같다. 모양은 SDK v1.49 가 실제로
// 돌려주는 것과 같다(타입 없이 문자열로 감싼다).
func TestClassify_NotSent(t *testing.T) {

	notSent := func(cause string) error {
		return &smithy.OperationError{ServiceID: "Secrets Manager", OperationName: "GetSecretValue",
			Err: fmt.Errorf("get identity: %w", fmt.Errorf("get credentials: %w", errors.New(cause)))}
	}

	for _, cause := range []string{
		"failed to refresh cached credentials, no EC2 IMDS role found",
		"failed to resolve service endpoint, endpoint rule error, Invalid Configuration: Missing Region",
	} {

		err := Classify(notSent(cause))
		assert.False(t, apierr.IsTemporary(err), cause)
		assert.Equal(t, ErrNotSent, err.Error(), cause)
		assert.Contains(t, apierr.Detail(err), cause, "the cause stays available for logs")
	}

	// 네트워크 오류와 타임아웃은 일시적이다.
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	assert.True(t, apierr.IsTemporary(Classify(&smithy.OperationError{Err: dial})))
	assert.Equal(t, "network error", Classify(&smithy.OperationError{Err: dial}).Error())
	assert.Equal(t, "timeout", Classify(&smithy.OperationError{Err: context.DeadlineExceeded}).Error())
}
