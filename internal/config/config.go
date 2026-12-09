// Package config 컨트롤러가 환경 변수로 받는 설정의 유일한 정의다. 컨트롤러(cmd)가 시작할 때 읽고, 차트 테스트
// (test/chart)가 렌더링한 env 를 같은 함수로 읽어 차트와 컨트롤러가 같은 규칙을 쓰는지 확인한다.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/github"
	"github.com/octovault/octovault/internal/ttlcache"
)

// Config 컨트롤러가 환경 변수로 받는 설정. Load 가 시작할 때 한 번 모두 읽고 검사하며, 그 뒤로 환경
// 변수를 읽는 곳은 없다(NCP 자격증명의 NCLOUD_* 는 internal/ncp/credentials 가 출처를 고를 때 읽는다).
//
// 값이 있는데 해석할 수 없으면 기본값으로 바꾸지 않고 에러다. "AWS_SM_TTL=30"(단위 없음)이 조용히 1m 이 되거나
// "MAX_WORKERS=four" 가 조용히 무시되면, 설정했다고 믿는 값과 실제 동작이 달라진다.
type Config struct {
	// MaxWorkers 컨트롤러마다 동시에 도는 reconcile 수(MAX_WORKERS). 0 이면 설정하지 않은 것이다. 명시한
	// --max-workers 플래그가 이 값보다 앞선다(Flags.Resolve).
	MaxWorkers int

	// RequireAllowedNamespaces, RequireExternalSecretAllowlist 보안 설정의 환경 변수 쪽
	// (REQUIRE_ALLOWED_NAMESPACES, REQUIRE_EXTERNAL_SECRET_ALLOWLIST). 플래그와 OR 로 합친다(Flags.Resolve).
	RequireAllowedNamespaces       bool
	RequireExternalSecretAllowlist bool

	Git Git
	AWS AWS
	NCP NCP
}

// Git GitHub 설정.
type Git struct {
	// APIURL GIT_API_URL. nil 이면 github.DefaultBaseURL. host 가 있는 https 절대 URL 만 받고 끝의 / 는 뗀다(apiURL).
	APIURL *url.URL
	// Ref GIT_REF. spec.gitRef 가 빈 OctoVault 가 쓰는 ref. 비우면 저장소의 기본 브랜치.
	Ref string
	// CredTTL GIT_CRED_TTL. 자격증명 검사 결과를 믿는 기간이자 OctoRepository 재검증 주기.
	CredTTL time.Duration
	// RevisionFromCommit GIT_REVISION_FROM_COMMIT. revision 을 커밋 SHA 로 기록한다.
	RevisionFromCommit bool
}

// AWS AWS Secrets Manager / Parameter Store 설정.
type AWS struct {
	// Region AWS_REGION. 비우면 SDK 의 기본 규칙(IRSA, 인스턴스 메타데이터 등).
	Region string
	// SMTTL, PSTTL AWS_SM_TTL, AWS_PS_TTL. 조회 결과 캐시 TTL.
	SMTTL time.Duration
	PSTTL time.Duration
	// CacheMaxEntries AWS_CACHE_MAX_ENTRIES. provider 마다의 캐시 크기.
	CacheMaxEntries int
}

// SMCache Secrets Manager provider 의 캐시 설정.
func (a AWS) SMCache() ttlcache.Config {
	return ttlcache.Config{TTL: a.SMTTL, MaxEntries: a.CacheMaxEntries}
}

// PSCache Parameter Store provider 의 캐시 설정.
func (a AWS) PSCache() ttlcache.Config {
	return ttlcache.Config{TTL: a.PSTTL, MaxEntries: a.CacheMaxEntries}
}

// NCP NCP Secret Manager 설정. Enabled 가 false 면 나머지는 읽지 않는다(쓰지 않는 설정으로 시작을
// 막지 않는다).
type NCP struct {
	// Enabled NCP_SM_ENABLED.
	Enabled bool
	// TTL NCP_SM_TTL.
	TTL time.Duration
	// CacheMaxEntries NCP_CACHE_MAX_ENTRIES.
	CacheMaxEntries int
	// UseServerRole NCP_USE_SERVER_ROLE.
	UseServerRole bool
	// AccessKeyFile, SecretKeyFile NCLOUD_ACCESS_KEY_ID_FILE, NCLOUD_SECRET_KEY_FILE.
	AccessKeyFile string
	SecretKeyFile string
}

// Cache NCP Secret Manager provider 의 캐시 설정.
func (n NCP) Cache() ttlcache.Config {
	return ttlcache.Config{TTL: n.TTL, MaxEntries: n.CacheMaxEntries}
}

const (
	// DefaultExternalCacheTTL 외부 소스 캐시 TTL 의 기본값.
	DefaultExternalCacheTTL = ttlcache.DefaultTTL

	// MaxCacheEntries 외부 소스 캐시 크기(AWS_CACHE_MAX_ENTRIES, NCP_CACHE_MAX_ENTRIES)의 상한
	// (provider 마다). 항목마다 조회한 시크릿/파라미터 값이 메모리에 남으므로, 실수로 큰 값을 넣어도
	// 컨트롤러가 메모리를 다 쓰지 않게 막는다.
	MaxCacheEntries = 100_000
)

// removedEnv 더는 읽지 않는 환경 변수. 설정돼 있으면 시작 로그에 알린다(시작은 막지 않는다).
var removedEnv = []string{"GIT_SCHEMA_FILE"}

// Load 환경 변수를 읽어 Config 를 만든다. 잘못된 값이 있으면 모두 모아 하나의 에러로 돌려준다.
func Load(getenv func(string) string) (Config, error) {

	e := envReader{getenv: getenv}

	c := Config{
		MaxWorkers:                     e.positiveInt("MAX_WORKERS", 0, 0),
		RequireAllowedNamespaces:       e.boolean("REQUIRE_ALLOWED_NAMESPACES"),
		RequireExternalSecretAllowlist: e.boolean("REQUIRE_EXTERNAL_SECRET_ALLOWLIST"),
		Git: Git{
			APIURL:             e.apiURL("GIT_API_URL"),
			Ref:                e.gitRef("GIT_REF"),
			CredTTL:            e.duration("GIT_CRED_TTL", github.DefaultAccessTTL),
			RevisionFromCommit: e.boolean("GIT_REVISION_FROM_COMMIT"),
		},
		AWS: AWS{
			Region:          e.str("AWS_REGION"),
			SMTTL:           e.duration("AWS_SM_TTL", DefaultExternalCacheTTL),
			PSTTL:           e.duration("AWS_PS_TTL", DefaultExternalCacheTTL),
			CacheMaxEntries: e.positiveInt("AWS_CACHE_MAX_ENTRIES", ttlcache.DefaultMaxEntries, MaxCacheEntries),
		},
	}

	if c.NCP.Enabled = e.boolean("NCP_SM_ENABLED"); c.NCP.Enabled {

		c.NCP.TTL = e.duration("NCP_SM_TTL", DefaultExternalCacheTTL)
		c.NCP.CacheMaxEntries = e.positiveInt("NCP_CACHE_MAX_ENTRIES", ttlcache.DefaultMaxEntries, MaxCacheEntries)
		c.NCP.UseServerRole = e.boolean("NCP_USE_SERVER_ROLE")
		c.NCP.AccessKeyFile = e.str("NCLOUD_ACCESS_KEY_ID_FILE")
		c.NCP.SecretKeyFile = e.str("NCLOUD_SECRET_KEY_FILE")
	}

	return c, errors.Join(e.errs...)
}

// Keys Load 가 읽는 환경 변수 전부(NCP 를 켰을 때만 읽는 것 포함), 이름순. Load 를 실제로 불러 읽는 이름을
// 모으므로 따로 적어 두는 목록이 없다. 차트 테스트(test/chart)가 차트가 렌더링하는 변수와 같은지 확인한다.
func Keys() []string {

	var keys []string
	_, _ = Load(func(k string) string {
		if !slices.Contains(keys, k) {

			keys = append(keys, k)
		}

		if k == "NCP_SM_ENABLED" {

			return "true"
		}

		return ""
	})
	slices.Sort(keys)

	return keys
}

// RemovedSet 설정돼 있지만 더는 읽지 않는 환경 변수.
func RemovedSet(getenv func(string) string) []string {

	var set []string
	for _, k := range removedEnv {
		if strings.TrimSpace(getenv(k)) != "" {

			set = append(set, k)
		}
	}

	return set
}

// envReader 환경 변수를 형식에 맞게 읽고, 잘못된 값은 errs 에 모은다. 앞뒤 공백은 무시하고, 비어 있으면
// 설정하지 않은 것으로 본다.
type envReader struct {
	getenv func(string) string
	errs   []error
}

func (e *envReader) str(key string) string {
	return strings.TrimSpace(e.getenv(key))
}

// GitRefPattern git ref 의 규칙. OctoVault spec.gitRef 의 CRD 패턴(api/v1alpha1)과 같다(TestGitRefPatternMatchesTheCRD).
// GIT_REF 는 spec.gitRef 가 빈 모든 OctoVault 가 쓰므로, CRD 가 spec.gitRef 에서 거부하는 값은 여기서도 받지 않는다.
// 받으면 컨트롤러는 시작하고, 그 ref 를 쓰는 모든 OctoVault 가 GitHub 의 404 나 잘못된 요청으로 실패한다.
const GitRefPattern = `^[A-Za-z0-9._/-]+$`

var gitRefRE = regexp.MustCompile(GitRefPattern)

// gitRef 비어 있으면 ""(저장소의 기본 브랜치). GitRefPattern 에 맞는 값만 받는다.
func (e *envReader) gitRef(key string) string {

	v := e.str(key)
	if v != "" && !gitRefRE.MatchString(v) {

		e.fail(key, v, "a git ref of letters, digits, '.', '_', '/' and '-' (the rule of OctoVault spec.gitRef)")
		return ""
	}

	return v
}

func (e *envReader) fail(key, v, want string) {
	e.errs = append(e.errs, fmt.Errorf("%s=%q is not %s", key, v, want))
}

// apiURL 비어 있으면 nil. host 가 있는 https 절대 URL 만 받는다. 이 주소로 토큰을 보내므로 http 는 받지 않고,
// userinfo, query, fragment 는 API 경로를 붙이면 깨지거나 뜻이 바뀌므로 받지 않는다. 끝의 / 는 뗀다
// ("https://ghe.example.com/api/v3/" 와 "https://ghe.example.com/api/v3" 는 같은 주소다).
//
// 에러 메시지에는 userinfo 를 가린 값(url.URL.Redacted)을 쓴다. 비밀번호가 시작 로그에 남지 않게 한다.
func (e *envReader) apiURL(key string) *url.URL {

	v := e.str(key)
	if v == "" {

		return nil
	}

	u, err := url.Parse(v)
	if err != nil {

		// 읽지 못한 값에는 Redacted 를 쓸 수 없다. authority 의 userinfo 를 직접 가린다.
		e.fail(key, redactUserinfo(v), "a URL")
		return nil
	}

	if u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(v, "#") {

		e.fail(key, u.Redacted(),
			"an https URL with a host and no credentials, query or fragment, such as https://ghe.example.com/api/v3")
		return nil
	}

	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")

	return u
}

// boolean 비어 있으면 false. strconv.ParseBool 이 받는 값(true, false, 1, 0, ...)만 받는다.
func (e *envReader) boolean(key string) bool {

	v := e.str(key)
	if v == "" {

		return false
	}

	b, err := strconv.ParseBool(v)
	if err != nil {

		e.fail(key, v, "a boolean")
	}

	return b
}

// duration 비어 있으면 def. 0 보다 큰 Go duration(예: 90s, 10m)만 받는다.
func (e *envReader) duration(key string, def time.Duration) time.Duration {

	v := e.str(key)
	if v == "" {

		return def
	}

	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {

		e.fail(key, v, "a positive duration such as 90s or 10m")
		return def
	}

	return d
}

// positiveInt 비어 있으면 def. 양의 정수만 받고, max 가 0 보다 크면 max 이하여야 한다.
func (e *envReader) positiveInt(key string, def, maxVal int) int {

	v := e.str(key)
	if v == "" {

		return def
	}

	n, err := strconv.Atoi(v)
	switch {
	case err != nil || n <= 0:
		e.fail(key, v, "a positive integer")
		return def
	case maxVal > 0 && n > maxVal:
		e.fail(key, v, fmt.Sprintf("at most %d", maxVal))
		return def
	}

	return n
}

// redactUserinfo url.Parse 가 읽지 못한 URL 문자열에서 authority 의 userinfo 를 가린다. 에러 메시지에 비밀번호가
// 남지 않게 하려는 것으로, 읽을 수 있는 URL 은 url.URL.Redacted 를 쓴다.
func redactUserinfo(v string) string {
	rest := v
	prefix := ""
	if i := strings.Index(v, "://"); i >= 0 {

		prefix, rest = v[:i+3], v[i+3:]
	}

	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd < 0 {

		authorityEnd = len(rest)
	}

	at := strings.LastIndex(rest[:authorityEnd], "@")
	if at < 0 {

		return v
	}

	return prefix + "xxxxx" + rest[at:]
}
