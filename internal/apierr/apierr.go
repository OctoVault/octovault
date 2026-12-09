// Package apierr 외부 API(GitHub, AWS, NCP) 호출의 실패를 한 가지 방식으로 나타낸다.
//
// 실패는 status 메시지와 로그 두 곳으로 간다. status 메시지는 같은 종류의 실패면 언제나 같은 문자열이어야 한다.
// 접속한 IP 와 포트, AWS RequestID, 시각처럼 시도마다 바뀌는 값이 섞이면 실패가 이어지는 동안 poll 마다 status 를
// 다시 쓰고 Warning 이벤트를 새로 남긴다. 반대로 로그에는 원인을 찾을 수 있도록 원본 에러가 남아야 한다.
//
// 그래서 Error 는 바뀌지 않는 요약(Error())과 원본 에러(Unwrap, Detail)를 함께 가진다. 일시적 실패인지(다시
// 시도하면 결과가 달라질 수 있는지)도 여기서 한 번 판단해, 호출자가 provider 마다 따로 분류하지 않게 한다.
package apierr

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Error 외부 API 호출의 실패.
type Error struct {
	// Msg status 에 써도 되는 요약. 같은 종류의 실패면 항상 같은 문자열이다. 비밀값을 담지 않는다.
	Msg string

	// Temporary 다시 시도하면 결과가 달라질 수 있다(네트워크 오류, 타임아웃, 408, 429, 5xx, throttling).
	Temporary bool

	// Err 원본 에러. 로그용이다. 없을 수 있다.
	Err error
}

func (e *Error) Error() string {

	return e.Msg
}

func (e *Error) Unwrap() error {

	return e.Err
}

// New 요약 msg 와 원본 err 로 영구적인 실패를 만든다.
func New(msg string, err error) *Error {

	return &Error{Msg: msg, Err: err}
}

// Temporary 요약 msg 와 원본 err 로 일시적인 실패를 만든다.
func Temporary(msg string, err error) *Error {

	return &Error{Msg: msg, Temporary: true, Err: err}
}

// notSent 요청을 보내기 전에 난 실패(자격증명이나 리전을 얻지 못함)라는 표시. 요약과 일시성은 감싼 에러를 따른다.
type notSent struct{ err error }

func (e *notSent) Error() string { return e.err.Error() }

func (e *notSent) Unwrap() error { return e.err }

// NotSent err 를 요청을 보내지 못한 실패로 표시한다. 요청 지표(provider 에 간 요청의 수와 시간)는 이 실패를 세지
// 않는다. 세면 설정 오류가 provider 의 실패율과 지연에 섞인다. err 가 nil 이면 nil.
func NotSent(err error) error {
	if err == nil {

		return nil
	}

	return &notSent{err: err}
}

// IsNotSent 에러 체인에 NotSent 표시가 있는지.
func IsNotSent(err error) bool {

	_, ok := errors.AsType[*notSent](err)

	return ok
}

// IsTemporary 에러 체인에 일시적인 *Error 가 있는지.
func IsTemporary(err error) bool {

	e, ok := errors.AsType[*Error](err)

	return ok && e.Temporary
}

// Detail 로그에 남길 원본 에러 문자열. 체인에 원본을 가진 *Error 가 없으면 빈 문자열이다.
// 여러 에러를 묶은 것(errors.Join)은 갈래마다 찾아 "; " 로 잇는다. 첫 갈래만 보면 나머지 실패의 원본이 로그에서
// 사라진다.
func Detail(err error) string {
	switch e := err.(type) {
	case *Error:
		if e.Err != nil {
			// 분류한 실패에 출처를 붙여 다시 감싼 것이면(e.Err 체인에 *Error 가 또 있으면) 원본은 그 안쪽 *Error 의
			// 원본이다. e.Err.Error() 는 안쪽의 요약이라, 그대로 쓰면 로그에 요약만 두 번 남는다.
			if d := Detail(e.Err); d != "" {

				return d
			}

			return e.Err.Error()
		}
	case interface{ Unwrap() []error }:

		var details []string
		for _, branch := range e.Unwrap() {
			if d := Detail(branch); d != "" {

				details = append(details, d)
			}
		}

		return strings.Join(details, "; ")
	case interface{ Unwrap() error }:

		return Detail(e.Unwrap())
	}

	return ""
}

// 응답을 받지 못한 실패의 요약. status 메시지에 그대로 쓰이므로 바꾸면 README 의 설명도 함께 고친다.
const (
	MsgTimeout         = "timeout"
	MsgNetworkError    = "network error"
	MsgTLSVerification = "TLS certificate verification failed"
	MsgHostNotFound    = "host not found"
)

// Transport 요청을 보내지 못했거나 응답을 받지 못한 에러를 원인으로 분류한다.
//
// 일시적 실패는 같은 요청이 그대로 성공할 수 있고 원인이 알려진 일시적 원인일 때뿐이다(타임아웃, 연결 거부나 끊김
// 같은 네트워크 오류). 응답이 없었다는 것만으로는 일시적이지 않다. 설정을 고쳐야 풀리는 원인은 영구 실패다.
// 일시적으로 보면 원인이 계속되는 동안 Ready=Unknown 으로 남아 Ready=False 알림이 울리지 않는다. 영구 실패도
// poll 마다 다시 시도하므로, 고친 뒤에는 그대로 회복한다.
//
//   - TLS 인증서 검증 실패(*tls.CertificateVerificationError): 신뢰하지 않는 CA(GHES 사설 CA 를 마운트하지 않음),
//     이름 불일치, 만료. 서버나 이 컨트롤러의 신뢰 설정을 고쳐야 한다.
//   - 없는 호스트(*net.DNSError 의 IsNotFound, NXDOMAIN): 주소 설정(GIT_API_URL 등)이 틀렸다. DNS 서버가 답하지
//     못한 것(IsTimeout, IsTemporary)은 일시적이다.
//
// 요약은 MsgTimeout, MsgNetworkError, MsgTLSVerification, MsgHostNotFound 중 하나다. 원본은 Err 로 로그에 남는다.
func Transport(err error) *Error {

	if netErr, ok := errors.AsType[net.Error](err); errors.Is(err, context.DeadlineExceeded) || (ok && netErr.Timeout()) {

		return Temporary(MsgTimeout, err)
	}

	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {

		return New(MsgTLSVerification, err)
	}

	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {

		return New(MsgHostNotFound, err)
	}

	return Temporary(MsgNetworkError, err)
}

// StatusMessage 상태 코드의 요약. 응답의 사유 문구(resp.Status)는 서버가 정하므로 쓰지 않는다.
func StatusMessage(code int) string {

	return fmt.Sprintf("%d %s", code, http.StatusText(code))
}

// TemporaryStatus 다시 시도하면 결과가 달라질 수 있는 상태 코드인지(408, 429, 5xx).
func TemporaryStatus(code int) bool {

	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests ||
		code >= http.StatusInternalServerError
}
