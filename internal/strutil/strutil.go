// Package strutil 여러 패키지가 같은 규칙으로 써야 하는 문자열 처리.
package strutil

import "unicode/utf8"

// Truncate s 가 limit 문자(rune)를 넘으면 앞부분과 suffix 를 합쳐 limit 문자로 만든다. 문자 중간에서 자르지 않는다.
// 문자 단위인 것은 CRD 의 maxLength 가 문자를 세기 때문이다. suffix 가 limit 보다 길면 suffix 만 limit 에 맞춰 남긴다.
//
// limit 이 0 이하면 "" 다.
func Truncate(s string, limit int, suffix string) string {
	if limit <= 0 {

		return ""
	}

	if utf8.RuneCountInString(s) <= limit {

		return s
	}

	keep := max(limit-utf8.RuneCountInString(suffix), 0)
	out := []rune(s)[:keep]
	out = append(out, []rune(suffix)...)

	return string(out[:limit])
}
