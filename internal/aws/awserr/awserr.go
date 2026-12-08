// Package awserr AWS SDK 에러를 apierr.Error 로 바꾼다.
//
// SDK 에러 문자열("operation error SSM: GetParameter, https response error StatusCode: 400, RequestID: ...")은
// 요청마다 RequestID 가 달라, 그대로 status 에 쓰면 실패가 이어지는 동안 poll 마다 status 를 다시 쓴다.
// 서비스가 돌려준 에러 코드만 요약으로 쓰고, 원본은 로그용으로 남긴다.
//
// 서비스의 에러 메시지(ErrorMessage)도 요약에 넣지 않는다. 서버가 정하는 자유 문구라 시도마다 같다는 보장이
// 없고, AccessDenied 의 메시지는 "User: arn:aws:sts::<계정>:assumed-role/<역할>/<세션> is not authorized ..."
// 처럼 컨트롤러의 IAM 신원을 담는다. status 는 OctoVault 를 읽을 수 있는 테넌트가 보고, IRSA 의 기본 세션
// 이름은 자격증명을 갱신할 때마다 바뀌므로 그때마다 status 를 다시 쓰고 Warning 이벤트를 남기게 된다.
package awserr

import (
	"context"
	"errors"
	"net"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"

	"github.com/octovault/octovault/internal/apierr"
)

// Classify err 를 apierr.Error 로 바꾼다. 일시적인지는 SDK 가 재시도를 판단하는 기준(DefaultRetryables,
// DefaultThrottles)을 그대로 쓴다. SDK 가 이미 재시도한 뒤에도 남은 에러이므로 다음 poll 에서 다시 볼 일이다.
//
// 응답을 받지 못한 에러는 일시적이라고 확인된 것(SDK 가 재시도할 에러, 네트워크 오류, 타임아웃)만 일시적
// 실패로 본다. 그 밖의 것은 요청을 보내기 전에 SDK 안에서 난 실패다. 자격증명을 얻지 못했거나(IRSA/Pod
// Identity 없음) 리전을 정하지 못한 경우가 그렇고, 설정을 고치기 전에는 몇 번을 다시 해도 같다. SDK 는 이
// 실패들을 타입 없이 문자열로 감싸 돌려주므로 문구로 구분하지 않고 같은 요약으로 묶는다. 무엇이 빠졌는지는
// 원본 에러(로그)에 있다.
func Classify(err error) error {
	if err == nil {

		return nil
	}

	temporary := retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err) == aws.TrueTernary ||
		retry.IsErrorThrottles(retry.DefaultThrottles).IsErrorThrottle(err) == aws.TrueTernary

	var apiErr smithy.APIError
	var respErr *awshttp.ResponseError
	var netErr net.Error
	switch {
	case errors.As(err, &apiErr):
		return &apierr.Error{Msg: apiErr.ErrorCode(), Temporary: temporary, Err: err}

	case errors.As(err, &respErr):
		return &apierr.Error{Msg: apierr.StatusMessage(respErr.HTTPStatusCode()), Temporary: temporary, Err: err}

	case temporary, errors.As(err, &netErr), errors.Is(err, context.DeadlineExceeded):
		return apierr.Transport(err)

	default:
		return apierr.New(ErrNotSent, err)
	}
}

// ErrNotSent SDK 가 요청을 보내기 전에 실패했을 때의 요약.
const ErrNotSent = "request not sent: check the controller's AWS credentials (IRSA or EKS Pod Identity) and region"
