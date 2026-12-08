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
// 문자열이면 그대로, 그 외 타입은 JSON 으로 직렬화해 반환한다. 값이 null 이면 없는 것으로 본다. 문자열 "null" 을
// 대상에 쓰면 빈 값과 구별되지 않는 잘못된 값이 조용히 들어간다.
func Extract(value []byte, jsonKey string) ([]byte, error) {
	if strings.TrimSpace(jsonKey) == "" {

		return nil, errors.New("jsonKey required")
	}

	t, err := decode(value)
	if err != nil {

		return nil, err
	}

	cur, err := lookup(t, jsonKey)
	if err != nil {

		return nil, err
	}

	switch v := cur.(type) {
	case nil:
		return nil, fmt.Errorf("json key %q is null", jsonKey)
	case string:
		return []byte(v), nil
	case json.Number:
		return []byte(v.String()), nil
	}

	b, err := json.Marshal(cur)
	if err != nil {

		// json.UnsupportedValueError 는 값을 인용한다.
		return nil, fmt.Errorf("value at %q cannot be encoded as JSON", jsonKey)
	}

	return b, nil
}

// decodeError 비밀값을 해석하다 난 에러를 값 없이 다시 쓴다. encoding/json 의 에러는 입력의 글자를 인용하므로
// ("invalid character 'h' looking for beginning of value") 그대로 두면 status 와 이벤트에 비밀값의 일부가 남는다.
// 위치(바이트 offset)만 남긴다.
func decodeError(err error) error {

	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {

		return fmt.Errorf("parse json: value is not valid JSON (syntax error at byte %d)", syntax.Offset)
	}

	return errors.New("parse json: value is not valid JSON")
}

// decode 숫자를 float64 가 아니라 json.Number 로 읽어 원래 표기를 그대로 보존한다.
// json.Unmarshal 처럼 값 뒤에 다른 내용이 있으면 에러로 본다.
func decode(value []byte) (interface{}, error) {

	dec := json.NewDecoder(bytes.NewReader(value))
	dec.UseNumber()

	var t interface{}
	if err := dec.Decode(&t); err != nil {

		return nil, decodeError(err)
	}

	if _, err := dec.Token(); err != io.EOF {

		return nil, errors.New("parse json: unexpected data after the JSON value")
	}

	return t, nil
}

// lookup t 에서 jsonKey 의 값. 최상위의 같은 이름 키가 점 경로보다 먼저다(Extract).
func lookup(t any, jsonKey string) (any, error) {
	if m, ok := t.(map[string]any); ok {
		if v, ok := m[jsonKey]; ok {

			return v, nil
		}
	}

	cur := t
	for _, part := range strings.Split(jsonKey, ".") {

		m, ok := cur.(map[string]any)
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
