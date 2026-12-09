package chart

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/config/configtest"
)

// values.schema.json 은 타입과 범위가 틀린 값을 helm install/upgrade/template/lint 단계에서 거부한다.
// 키를 요구하지는 않는다. --reuse-values 로 키가 없는 이전 릴리스 값이 와도 기본값으로 렌더링돼야 한다.
// schema 는 조기 보고용 추가 계층이다. --skip-schema-validation 으로 건너뛸 수 있으므로 템플릿 자체 검증이 최종
// 방어선이고, assertRejected 가 둘 다 확인한다.

// schemaPath values 경로(a.b.0)를 Helm 버전에 상관없이 찾는 정규식. Helm 3.17 이하(xeipuuv/gojsonschema)는
// "a.b.0: ..." 으로, Helm 3.18+ 와 Helm 4(santhosh-tekuri/jsonschema)는 "at '/a/b/0'" 으로 보고한다.
func schemaPath(path string) *regexp.Regexp {

	parts := strings.Split(path, ".")
	for i, p := range parts {

		parts[i] = regexp.QuoteMeta(p)
	}

	return regexp.MustCompile(`(^|[\s'"/])` + strings.Join(parts, `[./]`) + `\b`)
}

// assertSchemaError out 이 path 에 대한 schema 오류인지 확인한다. 오류 문구는 Helm 버전마다 달라 경로와
// "schema" 라는 단어만 본다.
func assertSchemaError(t *testing.T, out, path string) {

	t.Helper()
	assert.Contains(t, strings.ToLower(out), "schema", out)
	assert.Regexp(t, schemaPath(path), out)
}

// assertRejected schema 가 values 를 path 에서 먼저 거부하고, schema 검증을 건너뛰어도 템플릿이 msg 로 거부하는지
// 확인한다.
func assertRejected(t *testing.T, values map[string]any, path, msg string) {

	t.Helper()
	out, err := render(t, values)
	require.Error(t, err, out)
	assertSchemaError(t, out, path)

	out, err = renderNoSchema(t, values)
	require.Error(t, err, "template accepted %v without the schema: %s", values, out)
	assert.Contains(t, out, msg)
}

func TestSchemaPath(t *testing.T) {

	re := schemaPath("controller.env.MAX_WORKERS")
	assert.Regexp(t, re, "- controller.env.MAX_WORKERS: Invalid type")
	assert.Regexp(t, re, "at '/controller/env/MAX_WORKERS': got string, want integer")
	assert.NotRegexp(t, re, "- controller.env.MAX_WORKERS_X: Invalid type")
}

func TestSchema_RejectsInvalidValues(t *testing.T) {

	cases := []struct {
		name   string
		values map[string]any
		field  string
	}{
		{"replicaCount string", map[string]any{"replicaCount": "2"}, "replicaCount"},
		{"replicaCount negative", map[string]any{"replicaCount": -1}, "replicaCount"},
		{"replicaCount fraction", map[string]any{"replicaCount": 1.5}, "replicaCount"},
		{"bool as string", map[string]any{"rbac": map[string]any{"create": "false"}}, "rbac.create"},
		{"leader election string", map[string]any{"leaderElection": map[string]any{"enabled": "no"}},
			"leaderElection.enabled"},
		{"metrics port zero", ctrl(map[string]any{"metrics": map[string]any{"port": 0}}), "controller.metrics.port"},
		{"metrics port too large", ctrl(map[string]any{"metrics": map[string]any{"port": 70000}}), "controller.metrics.port"},
		{"MAX_WORKERS negative", ctrlEnv("MAX_WORKERS", -1), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS word", ctrlEnv("MAX_WORKERS", "four"), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS bool", ctrlEnv("MAX_WORKERS", true), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS zero", ctrlEnv("MAX_WORKERS", 0), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS zero string", ctrlEnv("MAX_WORKERS", "0"), "controller.env.MAX_WORKERS"},
		// 컨트롤러는 단위 없는 숫자를 duration 으로 읽지 않는다(AWS_SM_TTL=60 은 시작하지 못한다).
		{"numeric TTL", ctrlEnv("AWS_SM_TTL", 60), "controller.env.AWS_SM_TTL"},
		{"TTL without unit", ctrlEnv("GIT_CRED_TTL", "30"), "controller.env.GIT_CRED_TTL"},
		{"TTL word", ctrlEnv("AWS_PS_TTL", "ten minutes"), "controller.env.AWS_PS_TTL"},
		{"numeric ncp ttl", ctrl(map[string]any{"ncp": map[string]any{"ttl": 60}}), "controller.ncp.ttl"},
		// 컨트롤러는 0 이하의 duration 을 받지 않는다.
		{"TTL zero", ctrlEnv("AWS_SM_TTL", "0s"), "controller.env.AWS_SM_TTL"},
		{"TTL zero compound", ctrlEnv("GIT_CRED_TTL", "0h0m0.0s"), "controller.env.GIT_CRED_TTL"},
		{"ncp ttl zero", ctrl(map[string]any{"ncp": map[string]any{"ttl": "0m"}}), "controller.ncp.ttl"},
		{"AWS cache over the controller's limit", ctrlEnv("AWS_CACHE_MAX_ENTRIES", 100001),
			"controller.env.AWS_CACHE_MAX_ENTRIES"},
		{"AWS cache zero", ctrlEnv("AWS_CACHE_MAX_ENTRIES", 0), "controller.env.AWS_CACHE_MAX_ENTRIES"},
		{"AWS cache zero string", ctrlEnv("AWS_CACHE_MAX_ENTRIES", "0"), "controller.env.AWS_CACHE_MAX_ENTRIES"},
		{"env object", ctrlEnv("GIT_REF", map[string]any{"a": 1}), "controller.env.GIT_REF"},
		{"ncp flag word", ctrl(map[string]any{"ncp": map[string]any{"enabled": "yes"}}), "controller.ncp.enabled"},
		{"ncp cache zero", ctrl(map[string]any{"ncp": map[string]any{"cacheMaxEntries": 0}}),
			"controller.ncp.cacheMaxEntries"},
		{"extraArgs not strings", ctrl(map[string]any{"extraArgs": []any{1}}), "controller.extraArgs"},
		{"extraArgs not a list", ctrl(map[string]any{"extraArgs": "--x"}), "controller.extraArgs"},
		{"extraEnv value object", ctrl(map[string]any{"extraEnv": []any{
			map[string]any{"name": "A", "value": map[string]any{"b": 1}},
		}}), "controller.extraEnv.0.value"},
		{"securityContext string", map[string]any{"securityContext": "restricted"}, "securityContext"},
		{"securityContext enabled string", map[string]any{"securityContext": map[string]any{"enabled": "no"}},
			"securityContext.enabled"},
		{"extraEnv unknown key", ctrl(map[string]any{"extraEnv": []any{
			map[string]any{"name": "A", "valuefrom": map[string]any{}},
		}}), "controller.extraEnv.0"},
		{"GIT_REVISION_FROM_COMMIT word", ctrlEnv("GIT_REVISION_FROM_COMMIT", "yes"),
			"controller.env.GIT_REVISION_FROM_COMMIT"},
		// 문자열 값의 판정은 TestSchema_GitAPIURLMatchesTheController 가 공용 표로 확인한다.
		{"GIT_API_URL number", ctrlEnv("GIT_API_URL", 443), "controller.env.GIT_API_URL"},
		{"GIT_REF with a space", ctrlEnv("GIT_REF", "feature branch"), "controller.env.GIT_REF"},
		{"GIT_REF with a query", ctrlEnv("GIT_REF", "main?x=1"), "controller.env.GIT_REF"},
		{"pullPolicy", map[string]any{"image": map[string]any{"pullPolicy": "always"}}, "image.pullPolicy"},
		{"serviceMonitor scheme", map[string]any{"prometheus": map[string]any{
			"serviceMonitor": map[string]any{"scheme": "tcp"},
		}}, "prometheus.serviceMonitor.scheme"},
		{"kubeStateMetrics enabled string", ksmValues(map[string]any{"enabled": "true"}),
			"metrics.kubeStateMetrics.enabled"},
		{"kubeStateMetrics namespace not a name", ksmValues(map[string]any{"namespace": "Monitoring"}),
			"metrics.kubeStateMetrics.namespace"},
		{"kubeStateMetrics subjects not a list", ksmValues(map[string]any{"subjects": "kube-state-metrics"}),
			"metrics.kubeStateMetrics.subjects"},
		{"kubeStateMetrics unknown key", ksmValues(map[string]any{"enable": true}), "metrics.kubeStateMetrics"},
	}
	for _, tc := range cases {

		out, err := render(t, tc.values)
		require.Error(t, err, tc.name)
		assertSchemaError(t, out, tc.field)
	}
}

// documentedValues schema 가 받아야 하는 값들. TestConfig_AcceptedValuesLoad 가 같은 값을 컨트롤러 설정으로도
// 읽어, schema 가 받은 값으로 컨트롤러가 시작하지 못하는 일이 없는지 확인한다.
func documentedValues() []struct {
	name   string
	values map[string]any
} {

	return []struct {
		name   string
		values map[string]any
	}{
		{"MAX_WORKERS empty uses the controller default", ctrlEnv("MAX_WORKERS", "")},
		{"MAX_WORKERS string", ctrlEnv("MAX_WORKERS", "4")},
		{"TTL compound", ctrlEnv("AWS_SM_TTL", "1h30m")},
		{"TTL fraction", ctrlEnv("AWS_PS_TTL", "1.5m")},
		{"TTL at the limit", ctrlEnv("AWS_SM_TTL", "2562047h")},
		{"GIT_REF branch path", ctrlEnv("GIT_REF", "release/v1.2")},
		{"GIT_REF number", ctrlEnv("GIT_REF", 1.2)},
		{"GIT_REF default branch", ctrlEnv("GIT_REF", "")},
		{"GIT_REF with the blanks the controller trims", ctrlEnv("GIT_REF", "\vmain\f")},
		{"TTL with a zero part", ctrlEnv("GIT_CRED_TTL", "0h30m")},
		{"TTL with spaces", ctrlEnv("AWS_PS_TTL", " 10m ")},
		{"metrics off on the probe port", ctrl(map[string]any{"metrics": map[string]any{"enabled": false, "port": 8081}})},
		{"TTL empty uses the controller default", ctrlEnv("GIT_CRED_TTL", "")},
		{"AWS cache at the controller's limit", ctrlEnv("AWS_CACHE_MAX_ENTRIES", 100000)},
		{"ncp ttl", ctrl(map[string]any{"ncp": map[string]any{"enabled": true, "useServerRole": true, "ttl": "90s"}})},
		{"AWS cache empty uses the default", ctrlEnv("AWS_CACHE_MAX_ENTRIES", "")},
		{"GIT_REVISION_FROM_COMMIT bool", ctrlEnv("GIT_REVISION_FROM_COMMIT", true)},
		{"GIT_REVISION_FROM_COMMIT string", ctrlEnv("GIT_REVISION_FROM_COMMIT", "False")},
		// 숫자로 읽히는 값(--set 이나 YAML)도 받는다. 템플릿이 문자열로 렌더링한다.
		{"numeric image tag", map[string]any{"image": map[string]any{"tag": 20241207}}},
		{"numeric GIT_REF", ctrlEnv("GIT_REF", 2024)},
		// value: (빈 값) 은 null 이고, 템플릿은 빈 값으로 렌더링한다.
		{"extraEnv null value", ctrl(map[string]any{"extraEnv": []any{map[string]any{"name": "A", "value": nil}}})},
		{"serviceMonitor empty scheme", map[string]any{"prometheus": map[string]any{
			"serviceMonitor": map[string]any{"scheme": ""},
		}}},
		{"security context disabled", map[string]any{"securityContext": map[string]any{"enabled": false}}},
		{"ncp flags as strings", ctrl(map[string]any{"ncp": map[string]any{
			"enabled": "TRUE", "useServerRole": "true", "podIdentity": "false",
		}})},
		{"replicaCount zero", map[string]any{"replicaCount": 0}},
		{"security context removed", map[string]any{"podSecurityContext": nil, "securityContext": nil}},
		{"unknown key from an older chart", map[string]any{"legacySetting": 1}},
	}
}

func TestSchema_AcceptsDocumentedValues(t *testing.T) {

	for _, tc := range documentedValues() {

		out, err := render(t, tc.values)
		assert.NoError(t, err, "%s: %s", tc.name, out)
	}
}

// GIT_API_URL 의 schema 패턴은 컨트롤러(config.Load)와 같은 값을 받고 거부해야 한다. 공용 표
// (configtest.GitAPIURLCases)를 internal/config 의 테스트도 쓴다. 받는 값은 렌더링된 env 를 config.Load 로 다시 읽어
// 컨트롤러가 시작하는지도 확인한다.
func TestSchema_GitAPIURLMatchesTheController(t *testing.T) {

	for _, tc := range configtest.GitAPIURLCases {

		values := ctrlEnv("GIT_API_URL", tc.Value)
		out, err := render(t, values)
		if !tc.OK {

			if assert.Error(t, err, "%q: the schema accepted what the controller refuses", tc.Value) {

				assertSchemaError(t, out, "controller.env.GIT_API_URL")
			}
			continue
		}
		if assert.NoError(t, err, "%q: the schema refused what the controller accepts: %s", tc.Value, out) {

			_, err = loadRendered(t, values)
			assert.NoError(t, err, "%q", tc.Value)
		}
	}
}

// gitAPIURLTokens GIT_API_URL 의 판정을 가를 수 있는 조각. scheme, authority 와 path 의 구분자, userinfo, 포트,
// IP-literal 과 zone, %-escape, net/url 이 host 에 허용하는 기호와 허용하지 않는 기호, 공백(unicode.IsSpace)과 제어
// 문자, 비ASCII 를 모았다.
var gitAPIURLTokens = []string{
	"https://", "HTTPS://", "http://", "https:", "//", "/", "?", "#", "@", "user:pw",
	":", "::", ":8443", "[", "]", "2001:db8", "fe80::1", "::ffff:", "192.0.2.1", "1", "0", "f", "ffff", "en0",
	"%", "%25", "%2F", "%41", "%C3", "%bc", "%zz",
	"example.com", "a", "Z", ".", "-", "_", "~", "!", "$", "&", "'", "(", ")", "*", "+", ",", ";", "=",
	"\"", "<", ">", "^", "|", "{", "}", "`", "\\",
	" ", "\t", "\n", "\x00", "\x7f", "\u0085", "\u00a0", "\u2028", "\u3000", "\u200b", "ü",
}

// gitAPIURLPattern values.schema.json 의 controller.env.GIT_API_URL 패턴. Helm 의 두 JSON schema 엔진(Helm 3.17 이하의
// xeipuuv/gojsonschema, Helm 3.18+ 와 Helm 4 의 santhosh-tekuri/jsonschema)은 모두 pattern 을 Go 의 regexp 로
// 읽는다. 그래서 helm 을 거치지 않고도 helm 과 같은 판정을 많은 값에 낼 수 있다.
func gitAPIURLPattern(t testing.TB) *regexp.Regexp {

	t.Helper()
	pattern, ok := schemaProperty(t, "controller", "env", "GIT_API_URL")["pattern"].(string)
	require.True(t, ok, "controller.env.GIT_API_URL has no pattern")

	return regexp.MustCompile(pattern)
}

// assertGitAPIURLVerdict schema 패턴과 config.Load 가 v 에 같은 판정을 내리는지 확인한다.
func assertGitAPIURLVerdict(t testing.TB, re *regexp.Regexp, v string) bool {

	t.Helper()
	_, err := config.Load(func(k string) string {
		if k == "GIT_API_URL" {

			return v
		}

		return ""
	})

	return assert.Equal(t, err == nil, re.MatchString(v),
		"%q: the schema and the controller disagree (controller error: %v)", v, err)
}

// GIT_API_URL 의 schema 패턴은 net/url 의 규칙을 옮긴 것이라, 표(configtest.GitAPIURLCases)에 없는 값에서 갈라질 수
// 있다. Go 를 올려 net/url 이 바뀌면(Go 1.26 의 urlstrictcolons 처럼) 표에 없는 값에서만 갈라질 수도 있다. 그래서 표의
// 값을 무작위로 고친 값과 조각을 이어 만든 값을 시드를 고정해 만들어, 컨트롤러가 쓰는 Go(go.mod 의 toolchain,
// Dockerfile 이 같은 버전으로 빌드한다)의 config.Load 와 판정을 견준다. 이 검사가 없을 때는 표 밖의 일치를 한 번
// 돌린 생성 값과 fuzz 로만 확인했고, 그 뒤의 Go 업그레이드는 표의 값만 확인했다.
//
// 템플릿은 GIT_API_URL 을 다시 보지 않는다. 문자열을 쓴 그대로 렌더링하므로 템플릿이 바꾸는 값이 아니고, schema 를
// 건너뛰면(--skip-schema-validation) 컨트롤러가 시작할 때 GIT_API_URL 을 이름으로 알려 주며 거부한다(README).
func TestSchema_GitAPIURLMatchesTheControllerOnGeneratedValues(t *testing.T) {

	re := gitAPIURLPattern(t)
	r := rand.New(rand.NewPCG(1, 2))
	token := func() []rune { return []rune(gitAPIURLTokens[r.IntN(len(gitAPIURLTokens))]) }

	failures := 0
	for i := 0; i < 300000 && failures < 20; i++ {

		var v []rune
		switch i % 2 {
		case 0:
			// 표의 값을 한두 군데 고친다: 조각을 끼워 넣거나, 한 글자를 지우거나 조각으로 바꾼다.
			v = []rune(configtest.GitAPIURLCases[r.IntN(len(configtest.GitAPIURLCases))].Value)
			for range r.IntN(2) + 1 {

				at := r.IntN(len(v) + 1)
				switch op := r.IntN(3); {
				case op == 0 || at == len(v):
					v = slices.Insert(v, at, token()...)
				case op == 1:
					v = slices.Delete(v, at, at+1)
				default:
					v = slices.Replace(v, at, at+1, token()...)
				}
			}
		default:
			// 조각을 이어 붙인다. 대부분 https:// 로 시작해야 scheme 뒤의 규칙까지 간다.
			if r.IntN(4) > 0 {

				v = []rune("https://")
			}
			for range r.IntN(8) + 1 {

				v = append(v, token()...)
			}
		}
		if !assertGitAPIURLVerdict(t, re, string(v)) {

			failures++
		}
	}
}

// FuzzSchemaGitAPIURL 표와 생성 값 밖의 값으로 schema 패턴과 config.Load 를 견준다. 평소의 go test 는 표의 값만
// 시드로 돌리고, Go 나 패턴을 바꿀 때 go test -fuzz=FuzzSchemaGitAPIURL ./test/chart/ 로 더 찾는다. YAML 과 JSON 의
// 문자열은 UTF-8 이므로 values 로 쓸 수 없는 값은 건너뛴다.
func FuzzSchemaGitAPIURL(f *testing.F) {

	for _, tc := range configtest.GitAPIURLCases {

		f.Add(tc.Value)
	}
	re := gitAPIURLPattern(f)
	f.Fuzz(func(t *testing.T, v string) {

		if !utf8.ValidString(v) {

			t.Skip()
		}
		assertGitAPIURLVerdict(t, re, v)
	})
}

// 정수 설정의 schema 는 컨트롤러(config.Load)와 같은 값을 받고 거부해야 한다. 공용 표(configtest.MaxWorkersCases,
// configtest.CacheMaxEntriesCases)를 internal/config 의 테스트도 쓴다. 표의 값은 문자열로 쓰고, 정수로 쓸 수 있는
// 값은 정수로도 쓴다. schema 는 두 모양을 다른 갈래(pattern, minimum/maximum)로 보기 때문이다. 받는 값은 렌더링된
// env 를 config.Load 로 다시 읽어 컨트롤러가 시작하는지도 확인한다.
func TestSchema_IntSettingsMatchTheController(t *testing.T) {

	for _, s := range []struct {
		path   string
		values func(v any) map[string]any
		cases  []configtest.IntCase
	}{
		{"controller.env.MAX_WORKERS", func(v any) map[string]any { return ctrlEnv("MAX_WORKERS", v) },
			configtest.MaxWorkersCases},
		{"controller.env.AWS_CACHE_MAX_ENTRIES", func(v any) map[string]any { return ctrlEnv("AWS_CACHE_MAX_ENTRIES", v) },
			configtest.CacheMaxEntriesCases},
		{"controller.ncp.cacheMaxEntries", func(v any) map[string]any {
			return ctrl(map[string]any{"ncp": withKey(ncpWithSecret(), "cacheMaxEntries", v)})
		}, configtest.CacheMaxEntriesCases},
	} {
		for _, tc := range s.cases {

			forms := []any{tc.Value}
			if n, err := strconv.Atoi(tc.Value); err == nil && strconv.Itoa(n) == tc.Value {

				forms = append(forms, n)
			}
			for _, v := range forms {

				values := s.values(v)
				out, err := render(t, values)
				if !tc.OK {

					if assert.Error(t, err, "%s=%#v: the schema accepted what the controller refuses", s.path, v) {

						assertSchemaError(t, out, s.path)
					}
					continue
				}
				if assert.NoError(t, err, "%s=%#v: the schema refused what the controller accepts: %s", s.path, v, out) {

					_, err = loadRendered(t, values)
					assert.NoError(t, err, "%s=%#v", s.path, v)
				}
			}
		}
	}
}

func TestSchema_MissingKeysRenderDefaults(t *testing.T) {

	// --reuse-values 로 이 설정들이 없던 릴리스에서 올라온 경우와 같다(null 은 키를 지운다).
	d := deployment(t, map[string]any{
		"controller":         map[string]any{"env": nil, "ncp": nil, "extraEnv": nil, "extraArgs": nil},
		"podSecurityContext": nil,
		"securityContext":    nil,
	})
	c := manager(t, d)
	env := envOf(t, c)

	assert.Equal(t, "1", env["MAX_WORKERS"].Value)
	assert.Equal(t, "1024", env["AWS_CACHE_MAX_ENTRIES"].Value)
	assert.Empty(t, env["GIT_REF"].Value)
	require.NotNil(t, d.Spec.Template.Spec.SecurityContext)
	require.NotNil(t, d.Spec.Template.Spec.SecurityContext.RunAsNonRoot)
	assert.True(t, *d.Spec.Template.Spec.SecurityContext.RunAsNonRoot)
	require.NotNil(t, c.SecurityContext)
	require.NotNil(t, c.SecurityContext.ReadOnlyRootFilesystem)
	assert.True(t, *c.SecurityContext.ReadOnlyRootFilesystem)
}

// schema 가 받는 숫자 값은 쓴 그대로 렌더링된다(2.0241207e+07 같은 과학 표기가 아니라).
func TestSchema_NumbersRenderAsWritten(t *testing.T) {

	d := deployment(t, map[string]any{
		"image":      map[string]any{"tag": 20241207},
		"controller": map[string]any{"env": map[string]any{"GIT_REF": 2024, "GIT_REVISION_FROM_COMMIT": "False"}},
	})
	c := manager(t, d)
	env := envOf(t, c)

	assert.True(t, strings.HasSuffix(c.Image, ":20241207"), c.Image)
	assert.Equal(t, "2024", env["GIT_REF"].Value)
	assert.Equal(t, "false", env["GIT_REVISION_FROM_COMMIT"].Value)
}

// schema 를 건너뛰어도 템플릿이 같은 값을 거부한다. schema 는 조기 보고용이고 최종 방어선은 템플릿이다.
func TestSchema_TemplateStillValidatesWithoutSchema(t *testing.T) {

	cases := []struct {
		name   string
		values map[string]any
		path   string
		msg    string
	}{
		{"MAX_WORKERS fraction", ctrlEnv("MAX_WORKERS", 1.5), "controller.env.MAX_WORKERS", "non-integer value 1.5"},
		{"MAX_WORKERS bool", ctrlEnv("MAX_WORKERS", true), "controller.env.MAX_WORKERS", "non-integer value true"},
		{"MAX_WORKERS zero", ctrlEnv("MAX_WORKERS", 0), "controller.env.MAX_WORKERS", "no longer defers to --max-workers"},
		{"ncp flag word", ctrl(map[string]any{"ncp": map[string]any{"enabled": "yes"}}), "controller.ncp.enabled",
			"controller.ncp.enabled must be true or false"},
		{"ncp podIdentity word", ctrl(map[string]any{"ncp": map[string]any{
			"enabled": true, "podIdentity": "on", "useServerRole": true,
		}}), "controller.ncp.podIdentity", "controller.ncp.podIdentity must be true or false"},
		{"GIT_REVISION_FROM_COMMIT word", ctrlEnv("GIT_REVISION_FROM_COMMIT", "yes"),
			"controller.env.GIT_REVISION_FROM_COMMIT", "controller.env.GIT_REVISION_FROM_COMMIT must be true or false"},
		{"extraEnv without name", ctrl(map[string]any{"extraEnv": []any{map[string]any{"value": "x"}}}),
			"controller.extraEnv.0", "controller.extraEnv entries need a name"},
		{"extraEnv unknown key", ctrl(map[string]any{"extraEnv": []any{
			map[string]any{"name": "A", "valuefrom": map[string]any{}},
		}}), "controller.extraEnv.0", "unknown key \"valuefrom\""},
		{"securityContext string", map[string]any{"securityContext": "restricted"}, "securityContext",
			"securityContext must be a map"},
		{"securityContext enabled string", map[string]any{"securityContext": map[string]any{"enabled": "no"}},
			"securityContext.enabled", "securityContext.enabled must be true or false"},
		{"TTL zero", ctrlEnv("AWS_PS_TTL", "0s"), "controller.env.AWS_PS_TTL",
			`controller.env.AWS_PS_TTL "0s" must be greater than zero`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			assertRejected(t, tc.values, tc.path, tc.msg)
		})
	}
}

// schema 로는 판단할 수 없어 템플릿만 거부하는 값. 패턴은 형식만 보므로 합이 time.Duration 에 들어가는지, 두 설정이
// 겹치는지는 알 수 없다. 받으면 helm install 은 성공하고 컨트롤러는 시작하지 못한다.
func TestTemplate_RejectsValuesTheControllerCannotStartWith(t *testing.T) {

	cases := []struct {
		name   string
		values map[string]any
		msg    string
	}{
		{"TTL overflow", ctrlEnv("GIT_CRED_TTL", "99999999999h"),
			`controller.env.GIT_CRED_TTL "99999999999h" is longer than a duration can be`},
		{"TTL just over the limit", ctrlEnv("AWS_SM_TTL", "2562048h"), "is longer than a duration can be"},
		{"TTL summing over the limit", ctrlEnv("AWS_SM_TTL", "2562047h2562047h"), "is longer than a duration can be"},
		{"ncp ttl overflow", ctrl(map[string]any{"ncp": withKey(ncpWithSecret(), "ttl", "9999999999h")}),
			`controller.ncp.ttl "9999999999h" is longer than a duration can be`},
		{"sub-nanosecond TTL", ctrlEnv("AWS_PS_TTL", "0.5ns"), "must be greater than zero"},
		// Go 는 부분마다 나노초 미만을 버린 뒤 더한다. 0.5ns0.5ns 는 0 이다.
		{"sub-nanosecond parts", ctrlEnv("AWS_PS_TTL", "0.5ns0.9ns"), "must be greater than zero"},
		// 스키마의 pattern 은 문자열만 본다. 숫자로 쓴 ref 는 렌더링한 모양(1e+25)을 템플릿이 컨트롤러 규칙으로 본다.
		{"GIT_REF number rendered with an exponent", ctrlEnv("GIT_REF", 1e25), "controller.env.GIT_REF \"1e+25\""},
		{"metrics on the probe port", ctrl(map[string]any{"metrics": map[string]any{"port": 8081}}),
			"controller.metrics.port 8081 is also the probe port"},
		{"probe on the metrics port", ctrl(map[string]any{"probes": map[string]any{"port": 8443}}),
			"controller.metrics.port 8443 is also the probe port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			for _, r := range []func(*testing.T, map[string]any) (string, error){render, renderNoSchema} {

				out, err := r(t, tc.values)
				require.Error(t, err, out)
				assert.Contains(t, out, tc.msg)
			}
		})
	}
}

func ctrl(v map[string]any) map[string]any {

	return map[string]any{"controller": v}
}

func ctrlEnv(key string, v any) map[string]any {

	return ctrl(map[string]any{"env": map[string]any{key: v}})
}

// withKey m 에 key 를 더해 돌려준다.
func withKey(m map[string]any, key string, v any) map[string]any {

	m[key] = v

	return m
}
