package ncpsm

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// API Gateway 공통 오류 코드. 요청이 Secret Manager 서비스까지 가지 못했다는 뜻이다.
// 인증 실패(200)와 권한 없음(210)은 둘 다 HTTP 401 로 온다.
const (
	gatewayAuthFailed       = "200"
	gatewayPermissionDenied = "210"
	gatewayNotFound         = "300"
)

// Secret Manager 서비스 오류 코드.
const (
	servicePermissionDenied = "501000"
	serviceNotFound         = "501001"
	serviceForbidden        = "501006"

	// serviceOperationNotSupported 지금 시크릿 상태에서는 할 수 없는 요청이다. 삭제를 예약한(REVOKE) 시크릿의
	// 값을 읽으면 HTTP 400 과 함께 온다(2026-12-07 실측). 비활성화한 시크릿도 값을 읽을 수 없다고 문서에 있어
	// 같은 코드일 것으로 보지만 실측하지 않았다.
	serviceOperationNotSupported = "501007"
)

// maxMessageLen 서버가 준 message 를 에러에 넣을 때의 최대 길이.
const maxMessageLen = 200

// APIError Secret Manager 가 200 이 아닌 응답을 줬다. Hint 는 운영자가 먼저 확인할 것.
type APIError struct {
	// SecretID 목록 조회(이름 찾기)에서 난 오류면 비어 있다.
	SecretID   string
	HTTPStatus int
	Code       string
	Message    string
	Hint       string

	// keyReplaced 인증 실패로 키를 버렸고 다음 요청은 다른 키를 쓴다(KeySource.Invalidate).
	keyReplaced bool
}

// Error 로그용 문자열. 서버가 준 message 를 담는다.
func (e *APIError) Error() string {

	return e.format(true)
}

// Summary status 에 쓸 요약. 서버가 정하는 message 는 뺀다. 시도마다 같다는 보장이 없는 자유 문구이고,
// 운영자가 볼 것은 상태 코드, errorCode 와 Hint 로 충분하다. message 는 Error()(로그)에 남는다.
func (e *APIError) Summary() string {

	return e.format(false)
}

func (e *APIError) format(withMessage bool) string {

	var b strings.Builder
	if e.SecretID == "" {

		fmt.Fprintf(&b, "ncp sm: list secrets: HTTP %d", e.HTTPStatus)
	} else {

		fmt.Fprintf(&b, "ncp sm: secret %q: HTTP %d", e.SecretID, e.HTTPStatus)
	}
	if e.Code != "" {

		fmt.Fprintf(&b, " errorCode=%s", e.Code)
	}
	if withMessage && e.Message != "" {

		fmt.Fprintf(&b, " (%s)", e.Message)
	}
	if e.Hint != "" {

		b.WriteString(": " + e.Hint)
	}

	return b.String()
}

// AuthenticationFailed 게이트웨이가 키나 서명을 거절했다. 키를 새로 받아야 할 수 있다. 권한 없음(210,
// 501000, 501006)은 키를 바꿔도 같으므로 여기에 들지 않는다.
func (e *APIError) AuthenticationFailed() bool {
	if isPermissionCode(e.Code) {

		return false
	}

	return e.Code == gatewayAuthFailed || e.HTTPStatus == http.StatusUnauthorized
}

func isPermissionCode(code string) bool {
	return code == gatewayPermissionDenied || code == servicePermissionDenied || code == serviceForbidden
}

type errorBody struct {
	Error struct {
		ErrorCode string `json:"errorCode"`
		Message   string `json:"message"`
	} `json:"error"`
}

// newAPIError 오류 응답에서는 error.errorCode 와 error.message 만 꺼낸다. 본문을 통째로 넣지 않는다.
func newAPIError(id string, status int, body []byte) *APIError {

	e := &APIError{SecretID: id, HTTPStatus: status}

	var eb errorBody
	if json.Unmarshal(body, &eb) == nil {

		e.Code = strings.TrimSpace(eb.Error.ErrorCode)
		e.Message = truncate(strings.TrimSpace(eb.Error.Message), maxMessageLen)
	}
	e.Hint = hint(status, e.Code)

	return e
}

// hint 권한 코드를 상태 코드보다 먼저 본다. 게이트웨이 210 과 서비스 501000 도 HTTP 401 로 오므로
// 상태 코드만 보면 인증 실패로 잘못 안내하게 된다.
func hint(status int, code string) string {
	switch {
	case isPermissionCode(code):
		return "permission denied; the key needs View/getSecretValue, View/getSecretDetail and View/getSecretList"
	case code == gatewayAuthFailed || status == http.StatusUnauthorized:
		return "authentication failed; check the access key and secret key, and that the controller clock is within " +
			"5 minutes of NCP"
	case status == http.StatusForbidden:
		return "permission denied; the key needs View/getSecretValue, View/getSecretDetail and View/getSecretList"
	case code == serviceOperationNotSupported:
		return "not supported in the secret's current state; a secret scheduled for deletion cannot be read (likely " +
			"also a disabled one)"
	case code == serviceNotFound:
		return "secret not found; only secrets encrypted with a region-isolated KMS key are supported (a global-key " +
			"secret is not visible here)"
	case code == gatewayNotFound:
		return "the endpoint has no such API path (an NCP API change or a controller bug)"
	// 400 은 원인이 여럿이라(문서상: 키 격리 유형이 엔드포인트와 맞지 않음, 잘못된 stage 등) 하나로 단정하지 않는다.
	case status == http.StatusBadRequest:
		return "bad request; NCP rejected the request (one possible cause: the secret is encrypted with a global KMS " +
			"key, which is not supported)"
	case status == http.StatusTooManyRequests || status >= 500:
		return "temporary error; will retry on the next poll"
	case status >= 300 && status < 400:
		return "unexpected redirect; redirects are not followed because they would resend the signed headers"
	}

	return ""
}

// truncate 최대 n 개 문자(rune). 멀티바이트 문자를 중간에 자르지 않는다.
func truncate(s string, n int) string {

	r := []rune(s)
	if len(r) <= n {

		return s
	}

	return string(r[:n]) + "..."
}
