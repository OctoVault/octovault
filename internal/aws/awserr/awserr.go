// Package awserr AWS SDK 에러를 apierr.Error 로 바꾼다.
//
// SDK 에러 문자열("operation error SSM: GetParameter, https response error StatusCode: 400, RequestID: ...")은
// 요청마다 RequestID 가 달라, 그대로 status 에 쓰면 실패가 이어지는 동안 poll 마다 status 를 다시 쓴다.
// 서비스가 돌려준 에러 코드와 메시지만 요약으로 쓰고, 원본은 로그용으로 남긴다.
package awserr

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"

	"github.com/octovault/octovault/internal/apierr"
)

// Classify err 를 apierr.Error 로 바꾼다. 일시적인지는 SDK 가 재시도를 판단하는 기준(DefaultRetryables,
// DefaultThrottles)을 그대로 쓴다. SDK 가 이미 재시도한 뒤에도 남은 에러이므로 다음 poll 에서 다시 볼 일이다.
func Classify(err error) error {
	if err == nil {

		return nil
	}

	temporary := retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err) == aws.TrueTernary ||
		retry.IsErrorThrottles(retry.DefaultThrottles).IsErrorThrottle(err) == aws.TrueTernary

	msg := ""

	var apiErr smithy.APIError
	var respErr *awshttp.ResponseError
	switch {
	case errors.As(err, &apiErr):
		msg = apiErr.ErrorCode()
		if m := apiErr.ErrorMessage(); m != "" {

			msg += ": " + m
		}

	case errors.As(err, &respErr):
		msg = apierr.StatusMessage(respErr.HTTPStatusCode())

	default:
		// 응답을 받지 못했다(네트워크 오류, 타임아웃, 자격증명 조회 실패 등).
		return apierr.Transport(err)
	}

	return &apierr.Error{Msg: msg, Temporary: temporary, Err: err}
}
