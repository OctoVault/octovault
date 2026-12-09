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
	"net/http"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"

	"github.com/octovault/octovault/internal/apierr"
)

// Classify err 를 apierr.Error 로 바꾼다. 일시적인지는 SDK 가 재시도를 판단하는 기준(DefaultRetryables,
// DefaultThrottles)을 그대로 쓴다. SDK 가 이미 재시도한 뒤에도 남은 에러이므로 다음 poll 에서 다시 볼 일이다.
//
// 자격증명을 얻지 못한 실패(WithCredentialErrors 가 표시한 것)는 요청을 보내지 못한 실패다. 일시적인지는
// 실패한 자격증명 출처와 원인으로 정한다(credentialsError.classify).
//
// 응답을 받지 못한 그 밖의 에러는 일시적이라고 확인된 것(SDK 가 재시도할 에러, 네트워크 오류, 타임아웃)만 일시적
// 실패로 본다. 나머지는 요청을 보내기 전에 SDK 안에서 난 실패다. 리전을 정하지 못한 경우가 그렇다. 무엇이
// 빠졌는지는 원본 에러(로그)에 있다.
func Classify(err error) error {
	if err == nil {

		return nil
	}

	if credErr, ok := errors.AsType[*credentialsError](err); ok {

		return apierr.NotSent(credErr.classify(err))
	}

	if classified := classify(err, retry.DefaultRetryables); classified != nil {

		return classified
	}

	return apierr.NotSent(apierr.New(ErrNotSent, err))
}

// classify 응답을 받은 실패와 일시적이라고 확인된 실패를 분류한다. 어느 쪽도 아니면 nil. retryables 는 일시적인지
// 판단할 SDK 의 재시도 규칙이다.
func classify(err error, retryables []retry.IsErrorRetryable) *apierr.Error {

	temporary := retry.IsErrorRetryables(retryables).IsErrorRetryable(err) == aws.TrueTernary ||
		retry.IsErrorThrottles(retry.DefaultThrottles).IsErrorThrottle(err) == aws.TrueTernary

	var apiErr smithy.APIError
	var deserErr *smithy.DeserializationError
	var respErr interface{ HTTPStatusCode() int }
	var netErr net.Error
	switch {
	// 코드가 없는 에러(EKS Pod Identity Agent 의 평문 응답을 endpointcreds 가 담은 EndpointError)는 아래에서 상태
	// 코드로 요약한다.
	case errors.As(err, &apiErr) && apiErr.ErrorCode() != "":
		return &apierr.Error{Msg: apiErr.ErrorCode(), Temporary: temporary, Err: err}

	// 응답은 받았지만 본문을 읽지 못했다(잘린 본문, 프록시의 HTML 페이지 등). SDK 는 이것도 ResponseError 로 감싸므로
	// 아래 규칙대로라면 요약이 "200 OK" 가 되어 성공한 것처럼 읽힌다. 상태 코드는 덧붙이되 실패의 내용을 앞에 둔다.
	case errors.As(err, &deserErr):
		msg := msgUnexpectedBody
		if errors.As(err, &respErr) && respErr.HTTPStatusCode() != 0 {

			msg += " (" + apierr.StatusMessage(respErr.HTTPStatusCode()) + ")"
		}

		return &apierr.Error{Msg: msg, Temporary: temporary, Err: err}

	// 응답의 상태 코드. 서비스 호출은 *awshttp.ResponseError, endpointcreds 는 EndpointError 가 알린다. SDK 는 요청을
	// 보내지 못한 에러(RequestSendError)도 응답 없는 ResponseError 로 감싸므로, 상태 코드가 0 이면 응답을 받지 못한
	// 것이다(아래의 네트워크 오류).
	case errors.As(err, &respErr) && respErr.HTTPStatusCode() != 0:
		return &apierr.Error{Msg: apierr.StatusMessage(respErr.HTTPStatusCode()), Temporary: temporary, Err: err}

	case temporary, errors.As(err, &netErr), errors.Is(err, context.DeadlineExceeded):
		return apierr.Transport(err)

	default:
		return nil
	}
}

// msgUnexpectedBody 응답 본문을 SDK 가 읽지 못했을 때의 요약.
const msgUnexpectedBody = "unexpected response body"

// ErrNotSent SDK 가 요청을 보내기 전에 실패했을 때의 요약.
const ErrNotSent = "request not sent: check the controller's AWS credentials (IRSA or EKS Pod Identity) and region"

// MsgCredentials 설정된 자격증명 출처(IRSA 의 STS, EKS Pod Identity Agent 등)가 자격증명을 주지 못했을 때 요약의
// 앞부분. 뒤에 원인의 요약(에러 코드, 상태 코드, 네트워크 오류 등)이 붙는다.
const MsgCredentials = "could not get AWS credentials"

// credentialRetryables 자격증명 출처의 실패가 일시적인지 판단하는 규칙. SDK 의 기본 규칙에 SDK 가 자격증명
// 클라이언트에 더하는 규칙을 보탠다.
//
//   - IDPCommunicationError: STS 클라이언트가 모든 호출에 더한다(service/sts 의 finalizeSTSRetryableErrors). STS 가
//     IRSA 의 OIDC 공급자에 닿지 못했다는 뜻이다.
//   - 429: endpointcreds(EKS Pod Identity Agent, ECS)의 클라이언트가 더한다(addTooManyRequestsRetry). 에이전트는
//     코드 없는 평문으로 답하기도 해서 상태 코드로 본다.
//
// stscreds 의 web identity provider 가 더하는 InvalidIdentityToken 은 넣지 않는다. SDK 는 막 발급된 토큰을 STS 가
// 아직 검증하지 못하는 경우를 위해 한 호출 안에서 다시 시도한다. 그 재시도 뒤에도 남았다면 OIDC 공급자 등록,
// audience, 역할의 신뢰 정책처럼 설정을 고쳐야 하는 실패다.
var credentialRetryables = append(slices.Clone(retry.DefaultRetryables),
	retry.RetryableErrorCode{Codes: map[string]struct{}{"IDPCommunicationError": {}}},
	retry.RetryableHTTPStatusCode{Codes: map[int]struct{}{http.StatusTooManyRequests: {}}},
)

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

// Retrieve 호출자의 ctx 가 끝나서 난 에러는 자격증명 출처의 실패가 아니므로 표시하지 않는다. 표시에는 실패한
// 출처를 함께 남긴다(credentialsError.classify).
func (p credentialsProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {

	creds, err := p.CredentialsProvider.Retrieve(ctx)
	if err != nil && ctx.Err() == nil {

		return creds, &credentialsError{err: err, sources: p.ProviderSources()}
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

	// sources 실패한 provider 의 자격증명 출처(aws.CredentialProviderSource). SDK 가 설정을 읽으며 정한 출처를
	// 고른 순서대로 담는다.
	sources []aws.CredentialSource
}

// classify 자격증명을 얻지 못한 실패 err 를 출처와 원인으로 분류한다. err 는 e 를 담은 서비스 호출의 에러다.
//
// SDK 의 기본 설정은 체인을 차례로 시도하지 않고 설정을 읽을 때 출처를 하나 고른다(config 의
// resolveCredentialChain). 환경변수의 키, 공유 설정의 프로필, IRSA(AWS_WEB_IDENTITY_TOKEN_FILE), EKS Pod
// Identity(AWS_CONTAINER_CREDENTIALS_FULL_URI) 중 아무것도 없을 때에만 노드의 IMDS 를 고른다. 그래서 출처가
// IMDS 하나뿐이면 자격증명 출처를 설정하지 않은 것이다. IRSA/Pod Identity 가 없는 클러스터는 노드의 IMDS 가
// 막혀 있어(접속 거부, hop limit 으로 인한 타임아웃) 네트워크 오류로 보이지만 설정을 고치기 전에는 몇 번을 다시
// 해도 같으므로, 원인과 상관없이 영구 실패(ErrNotSent)다.
//
// 설정한 출처의 실패는 원인을 서비스 호출과 같은 규칙으로 분류하고(credentialRetryables) 요약 앞에 MsgCredentials 를
// 붙인다. STS 의 throttling 과 5xx, Pod Identity Agent 의 재시작(접속 거부, 타임아웃)은 일시적이고,
// AccessDenied 와 InvalidIdentityToken 은 영구 실패다. 분류할 수 없는 원인(토큰 파일을 읽지 못함 등)은
// 영구 실패(ErrNotSent)다.
func (e *credentialsError) classify(err error) *apierr.Error {
	if slices.Equal(e.sources, []aws.CredentialSource{aws.CredentialSourceIMDS}) {

		return apierr.New(ErrNotSent, err)
	}

	cause := classify(e.err, credentialRetryables)
	if cause == nil {

		return apierr.New(ErrNotSent, err)
	}

	return &apierr.Error{Msg: MsgCredentials + ": " + cause.Msg, Temporary: cause.Temporary, Err: err}
}

func (e *credentialsError) Error() string {
	return e.err.Error()
}

func (e *credentialsError) Unwrap() error {
	return e.err
}
