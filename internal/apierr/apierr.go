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

// Transport 요청을 보내지 못했거나 응답을 받지 못한 에러. 요약은 "timeout" 또는 "network error" 뿐이다.
func Transport(err error) *Error {

	msg := "network error"

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {

		msg = "timeout"
	}

	return Temporary(msg, err)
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
