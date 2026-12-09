package controller

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"

	corev1 "k8s.io/api/core/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 자격증명 Secret 에서 GitHub 토큰을 읽는 규칙. OctoRepository 와 OctoVault 가 같은 규칙을 써야
// 한쪽만 Failed 가 되는 일이 없다.

var (
	errMissingPassword         = errors.New("missing 'password' key")
	errInvalidPasswordEncoding = errors.New("invalid base64 in 'password' key")

	// errUnknownPasswordEncoding passwordEncoding 이 base64 도 plain 도 아니다. 모르는 값을 plain 으로 읽으면
	// "Base64" 나 오타("bas64")로 적은 base64 토큰을 그대로 GitHub 에 보내, 원인이 Secret 인데도 AccessDenied(401)만
	// 보인다.
	errUnknownPasswordEncoding = errors.New("unsupported 'passwordEncoding'; use base64, plain or leave it empty")

	// errInvalidToken 앞뒤 공백을 지운 뒤에도 HTTP 헤더에 넣을 수 없는 문자(제어 문자)가 남았다.
	// 그대로 보내면 net/http 가 요청을 만들지 않고 거절해, 원인이 토큰인데도 네트워크 오류처럼 보인다.
	errInvalidToken = errors.New("'password' contains control characters")

	// errLegacyPasswordEncoding 토큰은 data 로 옮겼지만 base64 표시(passwordEncoding=base64)는 이전 버전의 어노테이션에만 남은 상태.
	// 그대로 쓰면 base64 문자열을 토큰으로 보내 401 만 받으므로, 원인을 알려 주고 멈춘다.
	errLegacyPasswordEncoding = errors.New("passwordEncoding is only set in the octovault.it/passwordEncoding " +
		"annotation, which is no longer read; move it to data.passwordEncoding")
)

// legacyAnnotationKeys 이전 버전이 토큰을 읽던 Secret 어노테이션. 지금은 읽지 않는다.
var legacyAnnotationKeys = []string{"octovault.it/password", "octovault.it/passwordEncoding"}

// tokenFromSecret data.password 를 읽고 passwordEncoding=base64 면 디코딩한다(passwordEncoding 참고).
// 실패하면 errMissingPassword, errLegacyPasswordEncoding, errUnknownPasswordEncoding, errInvalidPasswordEncoding,
// errInvalidToken 중 하나를 감싼 에러를 반환한다.
func tokenFromSecret(s *corev1.Secret) (string, error) {

	token := secretValue(s, "password")
	if token == "" {

		return "", errMissingPassword
	}

	encoding, err := passwordEncoding(s)
	if err != nil {

		return "", err
	}

	if encoding == "base64" {

		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {

			return "", fmt.Errorf("%w: %v", errInvalidPasswordEncoding, err)
		}

		token = string(dec)
	}

	// 파일로 만든 Secret(kubectl create secret --from-file, echo | base64)은 끝에 줄바꿈이 붙는다.
	// 토큰에는 공백이 들어가지 않으므로 앞뒤 공백을 지운다.
	token = strings.TrimSpace(token)
	if token == "" {

		return "", errMissingPassword
	}

	if strings.ContainsFunc(token, unicode.IsControl) {

		return "", errInvalidToken
	}

	return token, nil
}

// passwordEncoding data.passwordEncoding 을 읽는다. 대소문자와 앞뒤 공백(--from-file 이 남기는 줄바꿈)은 가리지
// 않고, "" 와 plain 은 그대로, base64 는 디코딩이다. 그 밖의 값은 errUnknownPasswordEncoding 이다. data 에 없고
// 이전 버전의 어노테이션에만 base64 가 있으면 errLegacyPasswordEncoding 이다(어노테이션의 다른 값은 읽지 않는다).
func passwordEncoding(s *corev1.Secret) (string, error) {

	raw := secretValue(s, "passwordEncoding")
	encoding := strings.ToLower(strings.TrimSpace(raw))
	switch encoding {
	case "base64", "plain":
		return encoding, nil
	case "":
		if strings.EqualFold(strings.TrimSpace(s.Annotations["octovault.it/passwordEncoding"]), "base64") {

			return "", errLegacyPasswordEncoding
		}

		return "", nil
	default:
		return "", fmt.Errorf("%w: got %q", errUnknownPasswordEncoding, raw)
	}
}

// tokenFailureReason tokenFromSecret 실패를 condition reason 으로 바꾼다.
func tokenFailureReason(err error) string {
	switch {
	case errors.Is(err, errMissingPassword):
		return octovaultv1alpha1.ReasonSecretMissingPassword
	case errors.Is(err, errLegacyPasswordEncoding):
		return octovaultv1alpha1.ReasonSecretLegacyAnnotation
	case errors.Is(err, errInvalidToken):
		return octovaultv1alpha1.ReasonSecretInvalidPassword
	default:
		return octovaultv1alpha1.ReasonSecretInvalidPasswordEncoding
	}
}

// legacyAnnotationHint 토큰이 없을 때 덧붙일 안내. 예전처럼 어노테이션에 넣어 둔 경우 옮기라고 알려 준다.
func legacyAnnotationHint(sec *corev1.Secret) string {
	for _, k := range legacyAnnotationKeys {
		if sec.Annotations[k] != "" {

			return fmt.Sprintf(": annotation %s is no longer read, move the token into the Secret's data "+
				"(data.password, data.passwordEncoding)", k)
		}
	}

	return ""
}

// secretValue Secret data 의 값. 비어 있으면 "".
// stringData 는 쓰기 전용 필드라 API 서버가 읽을 때 돌려주지 않으므로 보지 않는다.
func secretValue(s *corev1.Secret, key string) string {
	if v, ok := s.Data[key]; ok && len(v) > 0 {

		return string(v)
	}

	return ""
}
