package docs

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/ncp/credentials"
)

// README 가 코드와 어긋나지 않는지 확인한다. 문장은 비교하지 않는다(문장을 고칠 때마다 깨지는 테스트는 결국 지워진다).
// 대신 사용자가 그대로 옮겨 쓰는 이름만 본다: Ready reason, 환경 변수 표, 지표 표. 이름은 모두 백틱으로 적혀 있고, 표는
// 마크다운 규칙(빈 줄에서 끝난다)대로 읽는다. 기준은 코드가 실제로 쓰는 값이다(reasons.go 의 상수, config.Load 가 읽는
// 변수, 지표를 정의하는 코드, 차트의 kube-state-metrics 설정).

const repoRoot = "../.."

// backticked 문자열에서 백틱으로 감싼 부분.
var backticked = regexp.MustCompile("`([^`]+)`")

func readme(t *testing.T) string {

	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	require.NoError(t, err)

	return string(b)
}

// tableFirstCells 첫 칸이 header 인 표들의 행마다 첫 칸에서 백틱으로 감싼 이름. 표는 header 줄부터 "|" 로 시작하는
// 줄이 이어지는 데까지다. 마크다운에서 빈 줄은 표를 끝내므로, 빈 줄 뒤의 행은 표 밖의 문단으로 렌더링된다.
func tableFirstCells(t *testing.T, doc, header string) []string {

	t.Helper()
	var names []string
	var tables int
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		if firstCell(lines[i]) != header {

			continue
		}

		tables++
		for i++; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
			if strings.HasPrefix(firstCell(lines[i]), "---") {

				continue
			}

			for _, m := range backticked.FindAllStringSubmatch(firstCell(lines[i]), -1) {
				names = append(names, m[1])
			}
		}
	}
	require.NotZero(t, tables, "README has no table whose first column is %q", header)

	return names
}

// firstCell 표 행의 첫 칸. 표 행이 아니면 "".
func firstCell(line string) string {

	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "|") {

		return ""
	}

	cell, _, _ := strings.Cut(line[1:], "|")

	return strings.TrimSpace(cell)
}

// reasonConstants api/v1alpha1/reasons.go 의 Reason* 상수 값. README 가 "모든 Ready reason 은 reasons.go 의 상수"라고
// 안내하므로 이 파일이 기준이다.
func reasonConstants(t *testing.T) []string {

	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot, "api", "v1alpha1", "reasons.go"), nil, 0)
	require.NoError(t, err)

	var values []string
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {

			continue
		}

		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "Reason") && !strings.HasPrefix(name.Name, "EventReason") {

					continue
				}

				values = append(values, stringLiteral(t, vs.Values[i], name.Name))
			}
		}
	}
	require.NotEmpty(t, values)

	return values
}

// stringLiteral 문자열 리터럴의 값. 리터럴이 아니면(상수 조합 등) 이 테스트가 값을 읽을 수 없으므로 실패한다.
func stringLiteral(t *testing.T, e ast.Expr, what string) string {

	t.Helper()
	lit, ok := e.(*ast.BasicLit)
	require.True(t, ok && lit.Kind == token.STRING, "%s is not a string literal; teach this test to read it", what)
	v, err := strconv.Unquote(lit.Value)
	require.NoError(t, err)

	return v
}

// Ready reason 은 경보와 스크립트가 쓰는 API 다. 상수마다 README 에 백틱으로 적혀 있어야 하고, reason 표의 행은 있는
// 상수여야 한다.
func TestReadme_DocumentsEveryReadyReason(t *testing.T) {

	doc := readme(t)
	reasons := reasonConstants(t)
	for _, r := range reasons {
		assert.True(t, strings.Contains(doc, "`"+r+"`"), "reason %s is not mentioned in README", r)
	}

	for _, r := range tableFirstCells(t, doc, "Reason") {
		assert.Contains(t, reasons, r, "README's reason table lists %s, which api/v1alpha1/reasons.go does not define", r)
	}
}

// 이벤트의 reason 도 경보와 스크립트가 쓰는 API 다. 컨트롤러는 문자열 리터럴이 아니라 reasons.go 의 상수만 써야,
// 위 테스트가 그 값들을 README 와 맞춰 볼 수 있다. Eventf 의 reason 인자와 warning{reason: ...} 를 본다.
func TestControllerEventReasonsAreConstants(t *testing.T) {

	dir := filepath.Join(repoRoot, "internal", "controller")
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)

	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {

			continue
		}

		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Eventf" && len(n.Args) > 3 {

					checked++
					_, literal := n.Args[3].(*ast.BasicLit)
					assert.False(t, literal, "%s: Eventf with a string literal reason; add a constant to reasons.go", path)
				}
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "warning" {
					for _, el := range n.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok && fmt.Sprint(kv.Key) == "reason" {

							checked++
							_, literal := kv.Value.(*ast.BasicLit)
							assert.False(t, literal, "%s: warning with a string literal reason", path)
						}
					}
				}
			}

			return true
		})
	}
	assert.Positive(t, checked, "found no event reasons to check; teach this test the new call shape")
}

// 환경 변수 표는 컨트롤러가 읽는 변수(config.Keys: config.Load 를 실제로 불러 모은 이름)를 모두 담고, 그 밖에는 NCP
// 자격증명을 고를 때 읽는 변수(credentials.New)만 담는다.
func TestReadme_EnvTableMatchesTheController(t *testing.T) {

	documented := tableFirstCells(t, readme(t), "Env var")
	for _, k := range config.Keys() {
		assert.Contains(t, documented, k, "%s is read by the controller but is not a row of README's env var table", k)
	}

	read := slices.Clone(config.Keys())
	_, _ = credentials.New(credentials.Config{Getenv: func(k string) string {

		read = append(read, k)

		return ""
	}})
	for _, k := range documented {
		assert.Contains(t, read, k, "README's env var table lists %s, which the controller does not read", k)
	}
}

// 지표 표는 컨트롤러가 정의하는 지표(internal/metrics)와 차트의 kube-state-metrics 설정이 만드는 지표를 모두 담고,
// 그 밖의 것은 담지 않는다.
func TestReadme_MetricTablesMatchTheCode(t *testing.T) {

	cells := tableFirstCells(t, readme(t), "Metric")
	documented := make([]string, 0, len(cells))
	for _, cell := range cells {
		name, _, _ := strings.Cut(cell, "{")
		documented = append(documented, name)
	}

	defined := controllerMetrics(t)
	for _, m := range defined {
		assert.Contains(t, documented, m, "metric %s is not documented in README's metric tables", m)
	}

	defined = append(defined, kubeStateMetrics(t)...)
	for _, m := range documented {
		assert.Contains(t, defined, m, "README documents metric %s, which nothing exports", m)
	}
}

// controllerMetrics internal/metrics 가 정의하는 지표 이름: prometheus.NewDesc 의 첫 인자와 prometheus.*Opts 의 Name.
// 지표는 등록할 때 이름을 고정하고, 시리즈가 하나도 없는 Vec 은 Gather 에 나오지 않으므로 정의하는 코드를 읽는다.
func controllerMetrics(t *testing.T) []string {

	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, "internal", "metrics", "*.go"))
	require.NoError(t, err)

	var names []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {

			continue
		}

		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if isPrometheus(n.Fun, func(sel string) bool { return sel == "NewDesc" }) {

					names = append(names, stringLiteral(t, n.Args[0], "a prometheus.NewDesc name"))
				}
			case *ast.CompositeLit:
				if !isPrometheus(n.Type, func(sel string) bool { return strings.HasSuffix(sel, "Opts") }) {

					return true
				}

				for _, el := range n.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok && isIdent(kv.Key, "Name") {

						names = append(names, stringLiteral(t, kv.Value, "a prometheus Opts Name"))
					}
				}
			}

			return true
		})
	}
	require.NotEmpty(t, names)

	return names
}

// isPrometheus e 가 prometheus.<sel> 이고 sel 이 match 에 맞는지.
func isPrometheus(e ast.Expr, match func(string) bool) bool {

	sel, ok := e.(*ast.SelectorExpr)

	return ok && isIdent(sel.X, "prometheus") && match(sel.Sel.Name)
}

func isIdent(e ast.Expr, name string) bool {

	id, ok := e.(*ast.Ident)

	return ok && id.Name == name
}

// ksmConfigBlock 차트 템플릿에서 kube-state-metrics 설정(config.yaml 의 literal block)의 첫 줄.
var ksmConfigBlock = regexp.MustCompile(`^(\s*)config\.yaml: \|\s*$`)

// kubeStateMetrics 차트가 kube-state-metrics 에 주는 설정이 만드는 지표 이름(metricNamePrefix_name). 설정 블록에는
// 템플릿 문법이 없으므로 그대로 YAML 로 읽는다. 렌더링한 결과와 같은지는 test/chart 가 확인한다.
func kubeStateMetrics(t *testing.T) []string {

	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "charts", "octovault", "templates", "kube-state-metrics.yaml"))
	require.NoError(t, err)

	var block []string
	indent := -1
	for _, line := range strings.Split(string(b), "\n") {
		if indent < 0 {
			if m := ksmConfigBlock.FindStringSubmatch(line); m != nil {

				indent = len(m[1])
			}

			continue
		}

		if strings.TrimSpace(line) != "" && len(line)-len(strings.TrimLeft(line, " ")) <= indent {

			break
		}

		block = append(block, line)
	}
	require.NotEmpty(t, block, "no config.yaml block in the kube-state-metrics template")

	var cfg struct {
		Spec struct {
			Resources []struct {
				MetricNamePrefix string `json:"metricNamePrefix"`
				Metrics          []struct {
					Name string `json:"name"`
				} `json:"metrics"`
			} `json:"resources"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(dedent(block)), &cfg))

	var names []string
	for _, r := range cfg.Spec.Resources {
		for _, m := range r.Metrics {
			names = append(names, r.MetricNamePrefix+"_"+m.Name)
		}
	}
	require.NotEmpty(t, names)

	return names
}

// dedent 줄마다 공통 들여쓰기를 뗀다.
func dedent(lines []string) string {

	common := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {

			continue
		}

		if n := len(l) - len(strings.TrimLeft(l, " ")); common < 0 || n < common {

			common = n
		}
	}

	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if len(l) < common {

			out = append(out, "")

			continue
		}

		out = append(out, l[common:])
	}

	return strings.Join(out, "\n")
}
