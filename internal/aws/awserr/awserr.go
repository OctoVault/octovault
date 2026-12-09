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
// 자격증명을 얻지 못한 실패(WithCredentialErrors 가 표시한 것)는 무엇보다 먼저 요청을 보내지 못한 실패로 본다.
// 그 안에는 IMDS 나 STS 호출의 원인(접속 거부, 타임아웃, 서비스 에러)이 %w 로 남아 있어, 아래 규칙대로라면
// 네트워크 오류(일시적)가 된다. IRSA/Pod Identity 가 없는 클러스터는 노드의 IMDS 가 막혀 있어 설정을 고치기
// 전에는 몇 번을 다시 해도 같다. 잠깐의 IMDS/STS 장애도 영구 실패는 poll 주기마다 다시 시도하므로 회복된다.
//
// 응답을 받지 못한 그 밖의 에러는 일시적이라고 확인된 것(SDK 가 재시도할 에러, 네트워크 오류, 타임아웃)만 일시적
// 실패로 본다. 나머지는 요청을 보내기 전에 SDK 안에서 난 실패다. 리전을 정하지 못한 경우가 그렇다. 무엇이
// 빠졌는지는 원본 에러(로그)에 있다.
func Classify(err error) error {
	if err == nil {

		return nil
	}

	temporary := retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err) == aws.TrueTernary ||
		retry.IsErrorThrottles(retry.DefaultThrottles).IsErrorThrottle(err) == aws.TrueTernary

	var credErr *credentialsError
	var apiErr smithy.APIError
	var deserErr *smithy.DeserializationError
	var respErr *awshttp.ResponseError
	var netErr net.Error
	switch {
	case errors.As(err, &credErr):
		return apierr.NotSent(apierr.New(ErrNotSent, err))

	case errors.As(err, &apiErr):
		return &apierr.Error{Msg: apiErr.ErrorCode(), Temporary: temporary, Err: err}

	// 응답은 받았지만 본문을 읽지 못했다(잘린 본문, 프록시의 HTML 페이지 등). SDK 는 이것도 ResponseError 로 감싸므로
	// 아래 규칙대로라면 요약이 "200 OK" 가 되어 성공한 것처럼 읽힌다. 상태 코드는 덧붙이되 실패의 내용을 앞에 둔다.
	case errors.As(err, &deserErr):
		msg := msgUnexpectedBody
		if errors.As(err, &respErr) {

			msg += " (" + apierr.StatusMessage(respErr.HTTPStatusCode()) + ")"
		}

		return &apierr.Error{Msg: msg, Temporary: temporary, Err: err}

	case errors.As(err, &respErr):
		return &apierr.Error{Msg: apierr.StatusMessage(respErr.HTTPStatusCode()), Temporary: temporary, Err: err}

	case temporary, errors.As(err, &netErr), errors.Is(err, context.DeadlineExceeded):
		return apierr.Transport(err)

	default:
		return apierr.NotSent(apierr.New(ErrNotSent, err))
	}
}

// msgUnexpectedBody 응답 본문을 SDK 가 읽지 못했을 때의 요약.
const msgUnexpectedBody = "unexpected response body"

// ErrNotSent SDK 가 요청을 보내기 전에 실패했을 때의 요약.
const ErrNotSent = "request not sent: check the controller's AWS credentials (IRSA or EKS Pod Identity) and region"

// WithCredentialErrors cfg 의 자격증명 provider 가 실패하면 그 에러에 표시를 남긴다(Classify 참고). 서비스
// 클라이언트를 만들 때 쓴다.
//
// SDK 는 자격증명 체인의 실패를 "get identity: get credentials: ..." 처럼 타입 없이 감싸 서비스 호출의 에러로
// 돌려준다(service/*/auth.go 의 getIdentityMiddleware). 그래서 실패한 곳이 자격증명 provider 라는 것은 provider 를
// 부르는 이 자리에서만 알 수 있다. 감싸기만 하고 따로 캐시하지 않는다. 자격증명은 SDK 의 CredentialsCache 가
// 그대로 맡는다.
func WithCredentialErrors(cfg aws.Config) aws.Config {
	if cfg.Credentials != nil {

		cfg.Credentials = credentialsProvider{cfg.Credentials}
	}

	return cfg
}

type credentialsProvider struct {
	aws.CredentialsProvider
}

// Retrieve 호출자의 ctx 가 끝나서 난 에러는 자격증명 출처의 실패가 아니므로 표시하지 않는다.
func (p credentialsProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {

	creds, err := p.CredentialsProvider.Retrieve(ctx)
	if err != nil && ctx.Err() == nil {

		return creds, &credentialsError{err: err}
	}

	return creds, err
}

// ProviderSources 감싼 provider 의 자격증명 출처를 그대로 알린다. SDK 는 이것으로 User-Agent 에 자격증명 출처를
// 적는다(aws.CredentialProviderSource). 감싸는 것이 그 정보를 가리지 않게 한다.
func (p credentialsProvider) ProviderSources() []aws.CredentialSource {
	if s, ok := p.CredentialsProvider.(aws.CredentialProviderSource); ok {

		return s.ProviderSources()
	}

	return nil
}

// IsCredentialsProvider 감싼 provider 의 종류를 그대로 알린다. SDK 는 익명 자격증명이면 서명을 건너뛴다.
func (p credentialsProvider) IsCredentialsProvider(target aws.CredentialsProvider) bool {
	return aws.IsCredentialsProvider(p.CredentialsProvider, target)
}

// credentialsError 자격증명 provider 가 자격증명을 주지 못했다. 원인은 그대로 체인에 남아 SDK 의 재시도 판단도
// 바뀌지 않는다.
type credentialsError struct {
	err error
}

func (e *credentialsError) Error() string {
	return e.err.Error()
}

func (e *credentialsError) Unwrap() error {
	return e.err
}
