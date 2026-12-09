// Package jsonkey 외부 시크릿/파라미터 값에서 jsonKey 의 값을 꺼낸다. 모든 외부 소스가 같은 규칙을 쓴다.
package jsonkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Extract value 를 JSON 으로 해석해 jsonKey 의 값을 반환한다.
//
//   - 최상위 객체에 jsonKey 와 정확히 같은 이름의 키가 있으면 그 값이다. 시크릿 값은 흔히 평평한 key-value 라
//     "db.password" 같은 키도 그대로 꺼낼 수 있어야 한다.
//   - 없으면 jsonKey 를 점(.)으로 나눈 경로("a.b.c")를 따라간다.
//
// 문자열이면 따옴표를 벗긴 내용을, 그 외 타입(숫자, true/false, 객체, 배열)은 원본에 적힌 바이트 그대로(앞뒤
// 공백만 빼고) 반환한다. 다시 직렬화하지 않는다. 다시 직렬화하면 키 순서가 바뀌고 & < > 가 유니코드 이스케이프로
// 바뀌어, 시크릿에 적은 것과 다른 바이트가 대상에 들어간다. 값이 null 이면 없는 것으로 본다. 문자열 "null" 을
// 대상에 쓰면 빈 값과 구별되지 않는 잘못된 값이 조용히 들어간다.
func Extract(value []byte, jsonKey string) ([]byte, error) {
	if strings.TrimSpace(jsonKey) == "" {

		return nil, errors.New("jsonKey required")
	}

	// 먼저 전체가 올바른 JSON 인지 한 번 확인한다. 그 뒤로는 해석 에러가 나지 않으므로, 비밀값을 인용하는 에러가
	// 생길 곳은 validate 하나뿐이다.
	if err := validate(value); err != nil {

		return nil, err
	}

	raw, err := lookup(value, jsonKey)
	if err != nil {

		return nil, err
	}

	raw = bytes.TrimSpace(raw)
	switch raw[0] {
	case 'n':
		return nil, fmt.Errorf("json key %q is null", jsonKey)
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {

			return nil, decodeError(err)
		}

		return []byte(s), nil
	}

	return bytes.Clone(raw), nil
}

// decodeError 비밀값을 해석하다 난 에러를 값 없이 다시 쓴다. encoding/json 의 에러는 입력의 글자를 인용하므로
// ("invalid character 'h' looking for beginning of value") 그대로 두면 status 와 이벤트에 비밀값의 일부가 남는다.
// 위치(바이트 offset)만 남긴다.
func decodeError(err error) error {

	if syntax, ok := errors.AsType[*json.SyntaxError](err); ok {

		return fmt.Errorf("parse json: value is not valid JSON (syntax error at byte %d)", syntax.Offset)
	}

	return errors.New("parse json: value is not valid JSON")
}

// validate value 가 JSON 값 하나인지 확인한다. json.Unmarshal 처럼 값 뒤에 다른 내용이 있으면 에러로 본다.
func validate(value []byte) error {

	dec := json.NewDecoder(bytes.NewReader(value))
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {

		return decodeError(err)
	}

	if _, err := dec.Token(); err != io.EOF {

		return errors.New("parse json: unexpected data after the JSON value")
	}

	return nil
}

// object raw 가 JSON 객체면 그 멤버(값은 원본 바이트). 같은 키가 여러 번이면 마지막 것이다(encoding/json).
func object(raw []byte) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {

		return nil, false
	}

	var m map[string]json.RawMessage
	if json.Unmarshal(trimmed, &m) != nil {

		return nil, false
	}

	return m, true
}

// lookup value 에서 jsonKey 의 값(원본 바이트). 최상위의 같은 이름 키가 점 경로보다 먼저다(Extract).
func lookup(value []byte, jsonKey string) ([]byte, error) {
	if m, ok := object(value); ok {
		if v, ok := m[jsonKey]; ok {

			return v, nil
		}
	}

	cur := value
	for _, part := range strings.Split(jsonKey, ".") {

		m, ok := object(cur)
		if !ok {

			return nil, fmt.Errorf("path %q not found (non-object at %q)", jsonKey, part)
		}

		next, ok := m[part]
		if !ok {

			return nil, fmt.Errorf("json key %q not found", part)
		}

		cur = next
	}

	return cur, nil
}
