package awserr

import (
	"errors"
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

func TestClassify_SummaryHasNoRequestID(t *testing.T) {

	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized"}
	a, b := Classify(sdkError(400, "req-1", denied)), Classify(sdkError(400, "req-2", denied))

	assert.Equal(t, "AccessDeniedException: not authorized", a.Error())
	assert.Equal(t, a.Error(), b.Error())
	assert.Contains(t, apierr.Detail(a), "req-1", "the request id stays available for logs")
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
