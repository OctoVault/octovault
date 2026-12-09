package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// 저장소의 빌드와 배포 설정(.github/workflows, Makefile, Dockerfile)이 지켜야 하는 규칙을 확인한다. 이 파일들은
// 컴파일되지 않으므로, 규칙을 어긴 변경도 리뷰에서 놓치면 그대로 main 에 들어간다.

const repoRoot = "../.."

// step 워크플로 job 의 step 하나에서 검사에 쓰는 필드.
type step struct {
	Name string            `json:"name"`
	ID   string            `json:"id"`
	If   string            `json:"if"`
	Uses string            `json:"uses"`
	Run  string            `json:"run"`
	With map[string]any    `json:"with"`
	Env  map[string]string `json:"env"`
}

// job 워크플로 job 하나.
type job struct {
	Needs       any               `json:"needs"`
	Permissions map[string]string `json:"permissions"`
	Steps       []step            `json:"steps"`
}

// needs job 이 기다리는 job 들. needs 는 문자열 하나나 목록이다.
func (j job) needs() []string {

	switch v := j.Needs.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, n := range v {

			out = append(out, fmt.Sprint(n))
		}

		return out
	}

	return nil
}

// workflow .github/workflows 의 파일 하나.
type workflow struct {
	Env         map[string]string `json:"env"`
	Permissions map[string]string `json:"permissions"`
	Concurrency any               `json:"concurrency"`
	Jobs        map[string]job    `json:"jobs"`
}

// workflows .github/workflows 의 모든 워크플로를 파일 이름 → 내용으로.
func workflows(t *testing.T) map[string]workflow {

	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	out := map[string]workflow{}
	for _, f := range files {

		b, err := os.ReadFile(f)
		require.NoError(t, err)

		var w workflow
		require.NoError(t, yaml.Unmarshal(b, &w), f)
		out[filepath.Base(f)] = w
	}

	return out
}

// actions/checkout 은 기본으로 GITHUB_TOKEN 을 .git/config 에 남긴다. 그 뒤의 step(서드파티 액션, make 가 받는 도구,
// Docker 빌드 컨텍스트)이 모두 토큰을 읽을 수 있으므로, 어떤 워크플로도 git push 를 하지 않는 한 남기지 않는다.
func TestCheckoutDoesNotPersistCredentials(t *testing.T) {

	found := false
	for name, w := range workflows(t) {
		for jobName, j := range w.Jobs {
			for _, s := range j.Steps {
				if !strings.HasPrefix(s.Uses, "actions/checkout@") {

					continue
				}

				found = true
				assert.Equal(t, false, s.With["persist-credentials"],
					"%s: job %s, step %q must set persist-credentials: false", name, jobName, s.Name)
			}
		}
	}
	assert.True(t, found, "no actions/checkout step found")
}

// readWorkflow .github/workflows 의 파일 하나.
func readWorkflow(t *testing.T, name string) workflow {

	t.Helper()
	w, ok := workflows(t)[name]
	require.True(t, ok, "no .github/workflows/%s", name)

	return w
}

// pushStep job 에서 이미지를 push 하는 docker/build-push-action step 의 위치(push: true 나 outputs 의 push=true). 없으면 -1.
func pushStep(j job) int {
	for i, s := range j.Steps {

		outputs, _ := s.With["outputs"].(string)
		if strings.HasPrefix(s.Uses, "docker/build-push-action@") &&
			(s.With["push"] == true || strings.Contains(outputs, "push=true")) {

			return i
		}
	}

	return -1
}

// stepUsing job 에서 action 을 쓰는 첫 step 의 위치. 없으면 -1.
func stepUsing(j job, action string) int {
	for i, s := range j.Steps {
		if strings.HasPrefix(s.Uses, action+"@") {

			return i
		}
	}

	return -1
}

// 릴리스 이미지는 SBOM 과 provenance 를 함께 올리고, 올린 digest 에 keyless 서명을 단다. 태그는 옮길 수 있으므로
// 사용자는 서명한 digest 로만 "이 저장소의 릴리스 워크플로가 이 커밋에서 만든 이미지" 임을 확인할 수 있다.
func TestReleaseImageIsAttestedAndSigned(t *testing.T) {

	w := readWorkflow(t, "release.yml")
	j, ok := w.Jobs["build_and_push_image"]
	require.True(t, ok)

	build := pushStep(j)
	require.GreaterOrEqual(t, build, 0, "no docker/build-push-action step that pushes")
	b := j.Steps[build]
	assert.Equal(t, true, b.With["sbom"], "build-push-action must attach an SBOM")
	assert.Equal(t, "mode=max", b.With["provenance"], "build-push-action must attach max provenance")
	require.NotEmpty(t, b.ID, "the build step needs an id to read its digest")

	installer := stepUsing(j, "sigstore/cosign-installer")
	require.GreaterOrEqual(t, installer, 0, "no sigstore/cosign-installer step")

	sign := -1
	for i, s := range j.Steps {
		if strings.Contains(s.Run, "cosign sign") {

			sign = i
		}
	}
	require.Greater(t, sign, build, "cosign sign must run after the build")
	require.Greater(t, sign, installer, "cosign sign must run after cosign is installed")

	// 태그가 아니라 검사한 digest 에 서명한다. 태그는 서명과 push 사이에 다른 이미지를 가리킬 수 있다. 재사용하는
	// 이미지도 latest 를 붙이기 전에 이 워크플로의 서명이 있는지 확인하고, 없으면 서명한다. 서명을 넣기 전에 만든
	// 이미지를 승격하면 서명 없는 digest 에 latest 가 붙는다.
	s := j.Steps[sign]
	assert.Contains(t, s.Run, "@${DIGEST}", "cosign must sign by digest")
	assert.Contains(t, s.Env["DIGEST"], "steps."+b.ID+".outputs.digest")
	assert.Contains(t, s.Env["DIGEST"], "steps.existing.outputs.digest")
	assert.Empty(t, s.If, "new and reused images both end up signed")
	assert.Empty(t, j.Steps[installer].If, "cosign is needed for reused images too")
	assert.Contains(t, s.Run, "cosign verify", "a reused image is checked for this workflow's signature first")
	assert.Contains(t, s.Run, "--certificate-oidc-issuer https://token.actions.githubusercontent.com")
	assert.Contains(t, s.Run, "release\\.yml@refs/tags/", "verify against the release workflow's identity")

	// keyless 서명은 OIDC 토큰이 필요하다. id-token: write 는 이 job 에만 준다.
	assert.Equal(t, "write", j.Permissions["id-token"])
	assert.NotContains(t, w.Permissions, "id-token")
	for name, other := range w.Jobs {
		if name != "build_and_push_image" {

			assert.NotContains(t, other.Permissions, "id-token", name)
		}
	}
}

// stepsRunning job 에서 run 에 cmd 가 들어 있는 step 들의 위치.
func stepsRunning(j job, cmd string) []int {

	var out []int
	for i, s := range j.Steps {
		if strings.Contains(s.Run, cmd) {

			out = append(out, i)
		}
	}

	return out
}

// 소스 검사(make vulncheck)는 호출 경로로 판단해, 바이너리에 링크된 취약 심볼과 이미지를 빌드한 Go 를 보지 못한다.
// 이미지를 만드는 두 워크플로는 실제로 나가는 manager 바이너리를 govulncheck -mode=binary 로 검사한다.
func TestImageBinaryIsScanned(t *testing.T) {

	out, err := runMake(t, "-n", "vulncheck-binary", "BINARY=out/linux_amd64/manager")
	require.NoError(t, err, out)
	assert.Regexp(t, `govulncheck@v\S+ -mode=binary "?out/linux_amd64/manager`, out)

	_, err = runMake(t, "-n", "vulncheck-binary")
	assert.Error(t, err, "vulncheck-binary without BINARY must fail, not scan nothing")

	ci := readWorkflow(t, "docker-build.yml").Jobs["docker-build"]
	require.GreaterOrEqual(t, stepUsing(ci, "actions/setup-go"), 0, "docker-build.yml needs Go for govulncheck")
	build := stepsRunning(ci, "docker build")
	scan := stepsRunning(ci, "make vulncheck-binary")
	require.Len(t, build, 1)
	require.Len(t, scan, 1)
	assert.Greater(t, scan[0], build[0], "docker-build.yml must scan the binary of the image it built")

	// 릴리스는 검사를 통과한 바이너리만 태그로 낸다. 새 이미지는 태그 없이 digest 로만 올리고, 그 digest 에서 꺼낸 바이너리를
	// 검사한 뒤에 서명하고 태그를 붙인다. 따로 빌드한 바이너리를 검사하면 검사한 바이트와 올린 바이트가 같다는 보장이 없다.
	// 재사용하는 이미지도 같은 단계에서 다시 검사한다.
	rel := readWorkflow(t, "release.yml").Jobs["build_and_push_image"]
	require.GreaterOrEqual(t, stepUsing(rel, "actions/setup-go"), 0, "release.yml needs Go for govulncheck")
	push := pushStep(rel)
	require.GreaterOrEqual(t, push, 0)
	b := rel.Steps[push]
	assert.NotContains(t, b.With, "tags", "the new image must be pushed without tags")
	assert.Contains(t, b.With["outputs"], "push-by-digest=true", "the new image must be pushed by digest")
	require.NotEmpty(t, b.ID)

	scan = stepsRunning(rel, "make vulncheck-binary")
	require.Len(t, scan, 1)
	s := rel.Steps[scan[0]]
	assert.Greater(t, scan[0], push, "release.yml must scan the binaries of the image it pushed")
	assert.Empty(t, s.If, "new and reused images are scanned alike")
	assert.Contains(t, s.Run, "${IMAGE_REPO}@${DIGEST}", "scan the pushed image by digest")
	assert.Contains(t, s.Env["DIGEST"], "steps."+b.ID+".outputs.digest")
	assert.Contains(t, s.Env["DIGEST"], "steps.existing.outputs.digest")

	tag := stepsRunning(rel, "imagetools create")
	require.Len(t, tag, 1)
	sign := stepsRunning(rel, "cosign sign")
	require.Len(t, sign, 1)
	assert.Greater(t, sign[0], scan[0], "sign only a scanned image")
	assert.Greater(t, tag[0], sign[0], "tag only a scanned and signed image")
	assert.Equal(t, s.Env["DIGEST"], rel.Steps[tag[0]].Env["DIGEST"], "tag the digest that was scanned")
}

// pinnedUses 커밋 SHA 로 고정하고 버전을 주석으로 단 uses 줄. SHA 를 올릴 때 주석의 버전도 함께 바꾼다.
var pinnedUses = regexp.MustCompile(`^\s*(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*$`)

// 워크플로의 모든 액션은 커밋 SHA 와 버전 주석으로 고정한다. 태그는 옮길 수 있어 같은 워크플로가 다른 코드를 돌린다.
func TestActionsArePinnedBySHA(t *testing.T) {

	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	require.NoError(t, err)

	for _, f := range files {

		b, err := os.ReadFile(f)
		require.NoError(t, err)

		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "uses:") {

				assert.Regexp(t, pinnedUses, line, "%s:%d", filepath.Base(f), i+1)
			}
		}
	}
}

// 릴리스를 막을 수 있는 검사(차트 버전, appVersion, 렌더링한 이미지, helm lint)는 무엇이든 올리기 전에 끝난다. 이미지
// job 뒤에서 검사하면 틀린 릴리스도 이미지와 latest 태그를 먼저 내고 차트만 실패한다. 검사 job 은 쓰기 권한이 없다.
func TestReleaseValidatesBeforePublishing(t *testing.T) {

	w := readWorkflow(t, "release.yml")
	v, ok := w.Jobs["validate"]
	require.True(t, ok, "release.yml has no validate job")
	for scope, level := range v.Permissions {

		assert.NotEqual(t, "write", level, "validate must not write: "+scope)
	}
	require.NotEmpty(t, stepsRunning(v, "helm lint"), "validate lints the chart")
	require.NotEmpty(t, stepsRunning(v, "helm template"), "validate checks the rendered image")

	for name, j := range w.Jobs {
		if name == "validate" {

			continue
		}

		assert.Contains(t, j.needs(), "validate", name+" must wait for validate")
		for scope, level := range j.Permissions {
			if level == "write" {

				assert.Empty(t, stepsRunning(j, "helm lint"), name+" (writes "+scope+") must not validate after it can publish")
			}
		}
	}
	assert.Contains(t, w.Jobs["chart"].needs(), "build_and_push_image", "the chart is pushed only after its image")
}

// 같은 태그로 두 번 도는 릴리스(prereleased 뒤 released)는 차례로 돌아야 한다. 함께 돌면 둘 다 이미지를 새로
// 빌드해 같은 태그가 서로 다른 digest 를 차례로 가리킨다. 앞 실행을 취소하면 승인을 받은 릴리스가 중간에 끊긴다.
func TestReleaseRunsOneAtATimePerTag(t *testing.T) {

	c, ok := readWorkflow(t, "release.yml").Concurrency.(map[string]any)
	require.True(t, ok, "release.yml needs a concurrency group")
	group, _ := c["group"].(string)
	assert.Contains(t, group, "github.event.release.tag_name", "one group per release tag")
	assert.Contains(t, group, "github.workflow", "the group must not collide with another workflow's")
	assert.Equal(t, false, c["cancel-in-progress"], "the running release must not be cancelled")
}

// 이미 있는 릴리스 태그의 이미지는 이 릴리스의 커밋에서 만든 것일 때만 재사용한다. 태그를 지우고 다른 커밋에 다시 만들면
// 레지스트리의 태그는 예전 커밋의 이미지를 가리킨다. 확인할 수 없으면 실패한다.
func TestReleaseReusesOnlyThisCommitsImage(t *testing.T) {

	j := readWorkflow(t, "release.yml").Jobs["build_and_push_image"]
	var existing *step
	for i := range j.Steps {
		if j.Steps[i].ID == "existing" {

			existing = &j.Steps[i]
		}
	}
	require.NotNil(t, existing, "no step with id existing")
	assert.Contains(t, existing.Run, "org.opencontainers.image.revision")
	assert.Contains(t, existing.Run, `[ "${revisions}" != "${GITHUB_SHA}" ]`)
	assert.Regexp(t, `(?s)!= "\$\{GITHUB_SHA\}" \]; then.*exit 1.*echo "digest=`, existing.Run,
		"a mismatch fails before the digest is reused")
}
