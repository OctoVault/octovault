// Package jsonkey 외부 시크릿/파라미터 값에서 점(.)으로 구분된 경로의 값을 꺼낸다.
// AWS Secrets Manager 와 Parameter Store 가 같은 규칙을 쓴다.
package jsonkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Extract value 를 JSON 으로 해석해 jsonKey("a.b.c") 위치의 값을 반환한다.
// 문자열이면 그대로, 그 외 타입은 JSON 으로 직렬화해 반환한다.
func Extract(value []byte, jsonKey string) ([]byte, error) {
	if strings.TrimSpace(jsonKey) == "" {

		return nil, errors.New("jsonKey required")
	}

	t, err := decode(value)
	if err != nil {

		return nil, err
	}

	cur := t
	for _, part := range strings.Split(jsonKey, ".") {

		m, ok := cur.(map[string]interface{})
		if !ok {

			return nil, fmt.Errorf("path %q not found (non-object at %q)", jsonKey, part)
		}

		next, ok := m[part]
		if !ok {

			return nil, fmt.Errorf("json key %q not found", part)
		}

		cur = next
	}

	switch v := cur.(type) {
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
