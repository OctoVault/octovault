// Package config 컨트롤러가 환경 변수로 받는 설정의 유일한 정의다. 컨트롤러(cmd)가 시작할 때 읽고, 차트 테스트
// (test/chart)가 렌더링한 env 를 같은 함수로 읽어 차트와 컨트롤러가 같은 규칙을 쓰는지 확인한다.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	"github.com/octovault/octovault/internal/github"
)

// Config 컨트롤러가 환경 변수로 받는 설정. Load 가 시작할 때 한 번 모두 읽고 검사하며, 그 뒤로 환경
// 변수를 읽는 곳은 없다(NCP 자격증명의 NCLOUD_* 는 internal/ncp/credentials 가 출처를 고를 때 읽는다).
//
// 값이 있는데 해석할 수 없으면 기본값으로 바꾸지 않고 에러다. "AWS_SM_TTL=30"(단위 없음)이 조용히 1m 이 되거나
// "MAX_WORKERS=four" 가 조용히 무시되면, 설정했다고 믿는 값과 실제 동작이 달라진다.
type Config struct {
	// MaxWorkers 컨트롤러마다 동시에 도는 reconcile 수(MAX_WORKERS). 0 이면 설정하지 않은 것이다. 명시한
	// --max-workers 플래그가 이 값보다 앞선다(cmd 의 workers).
	MaxWorkers int

	// RequireAllowedNamespaces, RequireExternalSecretAllowlist 보안 설정의 환경 변수 쪽
	// (REQUIRE_ALLOWED_NAMESPACES, REQUIRE_EXTERNAL_SECRET_ALLOWLIST). 플래그와 OR 로 합친다(securityToggle).
	RequireAllowedNamespaces       bool
	RequireExternalSecretAllowlist bool

	Git Git
	AWS AWS
	NCP NCP
}

// Git GitHub 설정.
type Git struct {
	// APIURL GIT_API_URL. 비우면 https://api.github.com.
	APIURL string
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

const (
	// DefaultExternalCacheTTL 외부 소스 캐시 TTL 의 기본값.
	DefaultExternalCacheTTL = time.Minute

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
			APIURL:             e.str("GIT_API_URL"),
			Ref:                e.str("GIT_REF"),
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

func (e *envReader) fail(key, v, want string) {
	e.errs = append(e.errs, fmt.Errorf("%s=%q is not %s", key, v, want))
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
