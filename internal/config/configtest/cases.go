// Package configtest 컨트롤러 설정 검증 규칙의 공용 테스트 표. 테스트에서만 import 한다.
package configtest

// IntCase config.Load 와 차트 values.schema.json 의 정수 설정이 문자열로 쓴 값에 같은 판정을 내려야 하는 값 하나.
// schema 는 정수 값의 범위를 minimum/maximum 으로 보지만, 문자열 값(--set-string, 기본 values.yaml 의 "1024")은
// pattern 하나로만 볼 수 있으므로 범위도 그 pattern 에 들어 있어야 한다.
//
// 컨트롤러는 strings.TrimSpace 로 앞뒤 공백(unicode.IsSpace)을 떼고 strconv.Atoi 로 읽는다. 그래서 "+" 부호와 앞의
// 0 도 받는다. schema 패턴은 그 판정을 옮긴 것이고, 상한(config.MaxCacheEntries)은 자릿수로 나타낸다.
type IntCase struct {
	Value string
	OK    bool
}

// MaxWorkersCases MAX_WORKERS: 양의 정수, 상한 없음. "" 는 기본값(1)이다.
var MaxWorkersCases = []IntCase{
	{"", true},
	{"1", true},
	{"8", true},
	{" 4 ", true},
	{"\u00a04\u3000", true},
	{"+4", true},
	{"004", true},
	{"100001", true},

	{"0", false},
	{"00", false},
	{"+0", false},
	{"-1", false},
	{"+", false},
	{"1.5", false},
	{"1e3", false},
	{"0x10", false},
	{"4 4", false},
	{"four", false},
}

// CacheMaxEntriesCases AWS_CACHE_MAX_ENTRIES 와 NCP_CACHE_MAX_ENTRIES: 1 부터 config.MaxCacheEntries(100000)까지.
// "" 는 기본값이다. 상한이 바뀌면 이 표와 schema 패턴을 함께 바꾼다.
var CacheMaxEntriesCases = []IntCase{
	{"", true},
	{"1", true},
	{"1024", true},
	{"99999", true},
	{"100000", true},
	{" 1024 ", true},
	{"\u00a01024\u3000", true},
	{"+100000", true},
	{"0100000", true},

	{"0", false},
	{"-1", false},
	{"100001", false},
	{"200000", false},
	{"1000000", false},
	{"999999999", false},
	{"+", false},
	{"1.5", false},
	{"1e3", false},
	{"1 024", false},
	{"many", false},
}

// GitAPIURLCase config.Load 와 차트 values.schema.json 의 controller.env.GIT_API_URL 패턴이 같은 판정을 내려야
// 하는 값 하나.
type GitAPIURLCase struct {
	Value string
	OK    bool
}

// GitAPIURLCases internal/config 의 테스트(config.Load)와 test/chart 의 schema 테스트(helm)가 함께 쓰는 표.
// 두 곳의 규칙이 갈라지면 둘 중 하나가 실패한다. schema 가 더 너그러우면 helm install 은 성공하고 Pod 는 시작하지
// 못하며, 더 엄격하면 컨트롤러가 받는 주소를 차트로는 쓸 수 없다.
//
// 표는 알려진 경계만 담는다. 표 밖의 값은 test/chart 가 표의 값을 고친 값과 조각을 이어 만든 값으로 견준다
// (TestSchema_GitAPIURLMatchesTheControllerOnGeneratedValues, FuzzSchemaGitAPIURL). 컨트롤러 이미지는 go.mod 의
// toolchain 으로 빌드하므로(test/ci), Go 를 올려 net/url 이 바뀌면 그 PR 의 테스트가 갈라진 값을 알린다.
//
// 컨트롤러의 규칙은 url.Parse(net/url) 가 받는 https 절대 URL 이고, schema 패턴은 그 판정을 그대로 옮긴 것이다.
//   - 앞뒤 공백: strings.TrimSpace 와 같은 문자(unicode.IsSpace)를 뗀다.
//   - scheme: url.Parse 가 소문자로 바꾸므로 대소문자를 가리지 않는다.
//   - host: net/url 이 host 에 허용하는 ASCII 문자, %25 와 비ASCII 바이트의 %-escape, 비ASCII 문자. ":" 는
//     포트 구분자로 한 번만 쓸 수 있다(Go 1.26 부터 http/https 는 urlstrictcolons).
//   - IP-literal: RFC 3986 의 IPv6address(netip.ParseAddr 가 받는 것과 같다)와 RFC 6874 의 zone(%25...).
//   - 포트: 숫자만, 빈 포트(":")도 url.Parse 는 받는다.
//   - path: 제어 문자, "?", "#" 가 없고 "%" 는 두 자리 16진수가 뒤따라야 한다. 공백은 url.Parse 가 받는다.
var GitAPIURLCases = []GitAPIURLCase{
	// "" 는 기본값(https://api.github.com)이다.
	{"", true},
	{"https://api.github.com", true},
	{"https://ghe.example.com/api/v3", true},
	{"https://ghe.example.com:8443/api/v3/", true},
	{" https://ghe.example.com/api/v3 ", true},
	{"\u00a0https://ghe.example.com/api/v3\u3000", true},
	{"HTTPS://GHE.example.com/api/v3", true},
	{"https://ghe.example.com:/api/v3", true},
	{"https://ghe.example.com/api%2Fv3", true},
	{"https://ghe.example.com/api v3", true},
	{"https://b\u00fccher.example/api/v3", true},
	{"https://b%C3%BCcher.example/api/v3", true},
	{"https://[2001:db8::1]:8443/api/v3", true},
	{"https://[::ffff:192.0.2.1]/api/v3", true},
	{"https://[fe80::1%25en0]/api/v3", true},

	{"ghe.example.com/api/v3", false},
	{"/api/v3", false},
	{"http://ghe.example.com/api/v3", false},
	{"ftp://ghe.example.com/api/v3", false},
	{"https://", false},
	{"https://\u00a0", false},
	{"https:///api/v3", false},
	{"https://:443/api/v3", false},
	{"https:ghe.example.com/api/v3", false},
	{"https://user:s3cr3t@ghe.example.com/api/v3", false},
	// url.Parse 가 읽지 못하는 값에도 비밀번호가 에러에 남지 않아야 한다.
	{"https://user:s3cr3t@ghe.example.com/a%zz", false},
	{"https://user:s3cr3t%zz@ghe.example.com/api/v3", false},
	{"https://user@ghe.example.com/api/v3", false},
	{"https://ghe.example.com/api/v3?per_page=1", false},
	{"https://ghe.example.com/api/v3?", false},
	{"https://ghe.example.com/api/v3#top", false},
	{"https://ghe.example.com/api/v3#", false},
	{"https://ghe example.com/api/v3", false},
	{"https://ghe^example.com/api/v3", false},
	{"https://ghe.example.com:abc/api/v3", false},
	{"https://ghe.example.com:8443:1/api/v3", false},
	{"https://ghe.example.com/a%zz", false},
	{"https://ghe.example.com/api/v3%", false},
	{"https://ghe.example.com/api\tv3", false},
	{"https://gh%65.example.com/api/v3", false},
	{"https://[2001:db8::1/api/v3", false},
	{"https://[2001:db8::g]/api/v3", false},
	{"https://[192.0.2.1]/api/v3", false},
	{"https://[fe80::1%25]/api/v3", false},
}
