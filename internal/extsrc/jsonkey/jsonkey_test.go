package jsonkey

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtract(t *testing.T) {

	doc := []byte(`{"a":{"b":"str","n":3,"o":{"x":true}}}`)

	got, err := Extract(doc, "a.b")
	require.NoError(t, err)
	require.Equal(t, "str", string(got))

	got, err = Extract(doc, "a.o")
	require.NoError(t, err)
	require.JSONEq(t, `{"x":true}`, string(got))

	got, err = Extract(doc, "a.n")
	require.NoError(t, err)
	require.Equal(t, "3", string(got))

	// 객체와 배열은 원본 바이트 그대로다. 다시 직렬화하면 키 순서가 바뀌고 & 가 유니코드 이스케이프가 된다.
	got, err = Extract([]byte(`{"conf": {"z":1, "url":"a&b<c>", "a":[1, 2]} }`), "conf")
	require.NoError(t, err)
	require.Equal(t, `{"z":1, "url":"a&b<c>", "a":[1, 2]}`, string(got))

	got, err = Extract([]byte(`{"t": true, "s": "A\tB"}`), "t")
	require.NoError(t, err)
	require.Equal(t, "true", string(got))
	got, err = Extract([]byte(`{"t": true, "s": "A\tB"}`), "s")
	require.NoError(t, err)
	require.Equal(t, "A\tB", string(got), "strings are unquoted")

	got, err = Extract([]byte(`{"arr":[1,2,3]}`), "arr")
	require.NoError(t, err)
	require.JSONEq(t, `[1,2,3]`, string(got))

	_, err = Extract(doc, "a.missing")
	require.ErrorContains(t, err, `json key "missing" not found`)

	_, err = Extract(doc, "a.b.c")
	require.ErrorContains(t, err, "non-object")

	_, err = Extract([]byte("not json"), "a")
	require.ErrorContains(t, err, "parse json")

	_, err = Extract(doc, " ")
	require.ErrorContains(t, err, "jsonKey required")
}

// 큰 정수가 float64 를 거치면 자릿수가 깨진다(예: 2^53 초과 ID, 계정 번호).
func TestExtract_KeepsNumberPrecision(t *testing.T) {

	doc := []byte(`{"id":12345678901234567890,"nested":{"n":9007199254740993,"f":1.50}}`)

	got, err := Extract(doc, "id")
	require.NoError(t, err)
	require.Equal(t, "12345678901234567890", string(got))

	got, err = Extract(doc, "nested")
	require.NoError(t, err)
	require.JSONEq(t, `{"n":9007199254740993,"f":1.50}`, string(got))
	// JSONEq 는 1.50 과 1.5 를 같게 보므로 원문 표기는 따로 확인한다.
	require.Contains(t, string(got), "9007199254740993")
	require.Contains(t, string(got), "1.50")

	got, err = Extract(doc, "nested.f")
	require.NoError(t, err)
	require.Equal(t, "1.50", string(got))

	for _, trailing := range []string{`{"a":"b"} trailing`, `{"a":"b"} {"a":"c"}`} {
		_, err = Extract([]byte(trailing), "a")
		require.ErrorContains(t, err, "parse json", trailing)
	}
}

// 비밀값은 JSON 이 아닐 수 있다. 해석 에러는 status 와 이벤트로 가므로 값의 어떤 글자도 담지 않아야 한다.
func TestExtract_ErrorsDoNotQuoteTheValue(t *testing.T) {

	for _, secret := range []string{"hunter2", "nXpassword", "tXue", "{\"a\":Zz}", "\"unterminated"} {

		_, err := Extract([]byte(secret), "a")
		require.Error(t, err, secret)
		for _, r := range secret {
			if r != '"' && r != '{' && r != ':' {

				require.NotContains(t, err.Error(), "'"+string(r)+"'", "%q leaked into %q", secret, err)
			}
		}
		require.NotContains(t, err.Error(), secret)
	}
}

// 최상위의 같은 이름 키가 점 경로보다 먼저다. 모든 provider 가 같은 규칙을 쓴다.
func TestExtract_TopLevelKeyFirst(t *testing.T) {

	cases := []struct {
		name, value, key, want string
	}{
		{"flat key containing a dot wins over the path", `{"db.password":"flat","db":{"password":"nested"}}`,
			"db.password", "flat"},
		{"dot path fallback", `{"db":{"password":"nested"}}`, "db.password", "nested"},
		{"flat key with dash", `{"test-key":"test-value"}`, "test-key", "test-value"},
		{"non-string value is JSON", `{"n.x":{"a":1}}`, "n.x", `{"a":1}`},
	}
	for _, tc := range cases {

		got, err := Extract([]byte(tc.value), tc.key)
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, string(got), tc.name)
	}

	// 빈 jsonKey 는 최상위 "" 키와 맞추지 않는다.
	_, err := Extract([]byte(`{"":"x"}`), " ")
	require.ErrorContains(t, err, "jsonKey required")
}

// null 은 문자열 "null" 이 아니라 없는 값이다.
func TestExtract_NullIsAnError(t *testing.T) {

	for _, key := range []string{"a", "b.c"} {

		_, err := Extract([]byte(`{"a":null,"b":{"c":null}}`), key)
		require.ErrorContains(t, err, "is null", key)
	}

	got, err := Extract([]byte(`{"a":{"b":null}}`), "a")
	require.NoError(t, err)
	require.JSONEq(t, `{"b":null}`, string(got), "null inside a returned object is part of that object")
}
