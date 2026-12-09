package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

// runMake 저장소 루트에서 make 를 돌려 합친 출력(stdout+stderr)과 에러를 돌려준다. 환경의 IMG 와 TAG 는 넘기지 않는다.
// 지정하지 않은 경우의 기본값을 보는 테스트가 있고, 지정은 인자(IMG=..., TAG=...)로 한다.
func runMake(t *testing.T, args ...string) (string, error) {

	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {

		t.Skip("make not found in PATH")
	}

	cmd := exec.Command("make", append([]string{"-C", repoRoot, "--no-print-directory"}, args...)...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "IMG=") && !strings.HasPrefix(kv, "TAG=") {

			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.CombinedOutput()

	return string(out), err
}

// fakeContainerTool 받은 인자를 한 줄씩 log 에 적는 CONTAINER_TOOL. 인자가 fail 로 시작하면 실패한다.
func fakeContainerTool(t *testing.T, fail string) (tool, log string) {

	t.Helper()
	dir := t.TempDir()
	tool, log = filepath.Join(dir, "docker"), filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\ncase \"$*\" in '" + fail + "'*) exit 1;; esac\n"
	require.NoError(t, os.WriteFile(tool, []byte(script), 0o755))

	return tool, log
}

// make docker-buildx 는 이미지를 빌드해 push 한다. 빌드나 push 가 실패하면 make 도 실패해야 하고(그래야 스크립트와 CI 가
// 멈춘다), 그래도 만든 builder 는 지워야 다음 실행의 buildx create 가 "existing instance" 로 실패하지 않는다.
func TestDockerBuildxFailsWhenTheBuildFails(t *testing.T) {

	tool, log := fakeContainerTool(t, "buildx build")
	out, err := runMake(t, "docker-buildx", "CONTAINER_TOOL="+tool, "IMG=example.com/octovault", "TAG=t")
	require.Error(t, err, "a failed buildx build must fail make docker-buildx\n%s", out)

	calls, rerr := os.ReadFile(log)
	require.NoError(t, rerr)
	assert.Contains(t, string(calls), "buildx rm octovault-builder", "the builder must be removed after a failed build")
}

// 성공해도 builder 를 지우고, 사용자의 현재 builder(buildx use)를 바꾸지 않는다.
func TestDockerBuildxRemovesTheBuilder(t *testing.T) {

	tool, log := fakeContainerTool(t, "never")
	out, err := runMake(t, "docker-buildx", "CONTAINER_TOOL="+tool, "IMG=example.com/octovault", "TAG=t")
	require.NoError(t, err, out)

	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	assert.Contains(t, string(calls), "buildx rm octovault-builder")
	assert.NotContains(t, string(calls), "buildx use", "docker-buildx must not switch the user's current builder")
	assert.Contains(t, string(calls), "--builder octovault-builder")
}

// make docker-push 와 docker-buildx 는 IMG 를 주지 않으면 로컬 이름으로만 빌드한다. 기본값이 릴리스 저장소면 메인테이너의
// make docker-push 가 검사도 서명도 거치지 않은 이미지로 사용자가 받는 :latest 를 덮어쓴다. 릴리스 이미지는 release.yml 만 낸다.
func TestPushTargetsDoNotDefaultToTheReleaseImage(t *testing.T) {

	repo := readWorkflow(t, "release.yml").Env["IMAGE_REPO"]
	require.NotEmpty(t, repo, "release.yml env.IMAGE_REPO")

	out, err := runMake(t, "-n", "docker-push", "docker-buildx")
	require.NoError(t, err, out)
	require.Contains(t, out, "push", out)
	assert.NotContains(t, out, repo, "make docker-push/docker-buildx must not push to the release repository by default")
}

// 이전 실행이 builder 를 지우지 못하고 끝났으면(SIGKILL, 러너나 머신 종료) octovault-builder 가 남는다. 그때도
// buildx create 의 "existing instance" 로 실패하지 않고 남은 builder 로 빌드한 뒤 지운다.
func TestDockerBuildxReusesALeftoverBuilder(t *testing.T) {

	tool, log := fakeContainerTool(t, "buildx create")
	out, err := runMake(t, "docker-buildx", "CONTAINER_TOOL="+tool, "IMG=example.com/octovault", "TAG=t")
	require.NoError(t, err, "a builder left by an earlier run must not fail make docker-buildx\n%s", out)

	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	assert.Contains(t, string(calls), "--builder octovault-builder")
	assert.Contains(t, string(calls), "buildx rm octovault-builder")
}

// builder 가 없으면 만든다.
func TestDockerBuildxCreatesTheBuilder(t *testing.T) {

	tool, log := fakeContainerTool(t, "buildx inspect")
	out, err := runMake(t, "docker-buildx", "CONTAINER_TOOL="+tool, "IMG=example.com/octovault", "TAG=t")
	require.NoError(t, err, out)

	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	assert.Contains(t, string(calls), "buildx create --name octovault-builder")
	assert.Contains(t, string(calls), "buildx rm octovault-builder")
}

// kustomize Makefile 이 ./bin 에 받은 kustomize(make test 가 준비한다), 없으면 PATH 의 것. 없으면 건너뛰지만 CI 에서는
// 실패한다.
func kustomize(t *testing.T) string {

	t.Helper()
	local, err := filepath.Abs(filepath.Join(repoRoot, "bin", "kustomize"))
	require.NoError(t, err)
	if _, err := os.Stat(local); err == nil {

		return local
	}

	path, err := exec.LookPath("kustomize")
	if err != nil {
		if os.Getenv("CI") != "" {

			t.Fatal("kustomize not found in ./bin or PATH; make test installs it")
		}
		t.Skip("kustomize not found in ./bin or PATH")
	}

	return path
}

// make deploy 와 build-installer 는 IMG:TAG 이미지로 config/default 를 렌더링한다. 추적되는 config/manager/kustomization.yaml
// 을 고쳐 쓰면 배포할 때마다 커밋되지 않은 변경이 남고, 그대로 커밋되면 다른 사람의 이미지가 기본값이 된다.
// 테스트도 추적 파일을 쓰지 않고 바이트만 비교한다. go test 는 패키지를 병렬로 돌려 test/chart 가 같은 파일을 읽는 중일
// 수 있고, 되돌려 쓰는 사이(os.WriteFile 은 먼저 파일을 비운다)에 읽으면 빈 파일을 본다.
func TestBuildInstallerLeavesConfigUntouched(t *testing.T) {

	tracked := filepath.Join(repoRoot, "config", "manager", "kustomization.yaml")
	before, err := os.ReadFile(tracked)
	require.NoError(t, err)

	images := installerImages(t, "IMG=example.com/octovault", "TAG=v9.9.9")

	after, err := os.ReadFile(tracked)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after), "build-installer must not rewrite config/manager/kustomization.yaml")
	assert.Equal(t, []string{"example.com/octovault:v9.9.9"}, images)
}

// IMG 와 TAG 를 지정하지 않은 make deploy 와 build-installer 는 kustomization 의 이미지(릴리스 저장소)를 배포한다. IMG 의
// 기본값 controller 는 push 대상용 로컬 이름이라, 그것으로 바꾸면 controller:latest 를 받지 못해 ImagePullBackOff 가 된다.
// TAG 만 지정하면 저장소는 그대로 두고 태그만 바꾼다.
func TestBuildInstallerDefaultsToTheReleaseImage(t *testing.T) {

	repo := readWorkflow(t, "release.yml").Env["IMAGE_REPO"]
	require.NotEmpty(t, repo, "release.yml env.IMAGE_REPO")

	assert.Equal(t, []string{repo + ":latest"}, installerImages(t))
	assert.Equal(t, []string{repo + ":v9.9.9"}, installerImages(t, "TAG=v9.9.9"))
	assert.Equal(t, []string{"example.com/octovault:latest"}, installerImages(t, "IMG=example.com/octovault"))
}

// installerImages make build-installer 를 vars 로 돌려, 만든 설치 파일의 Deployment 이미지들을 돌려준다.
func installerImages(t *testing.T, vars ...string) []string {

	t.Helper()
	installer := filepath.Join(t.TempDir(), "install.yaml")
	args := append([]string{"-o", "manifests", "-o", "generate", "-o", "kustomize", "build-installer",
		"KUSTOMIZE=" + kustomize(t), "INSTALLER=" + installer}, vars...)
	out, err := runMake(t, args...)
	require.NoError(t, err, out)

	b, err := os.ReadFile(installer)
	require.NoError(t, err, out)

	var images []string
	for _, doc := range strings.Split(string(b), "\n---\n") {

		var d appsv1.Deployment
		require.NoError(t, yaml.Unmarshal([]byte(doc), &d))
		if d.Kind != "Deployment" {

			continue
		}

		for _, c := range d.Spec.Template.Spec.Containers {

			images = append(images, c.Image)
		}
	}

	return images
}

// make test 는 CI 가 돌리는 테스트다. reconcile, 캐시, 토큰 게이트는 여러 고루틴이 같은 값을 만지므로, 데이터 경쟁은
// -race 없이는 드물게 틀린 값으로만 드러난다. 선행 단계(-o)는 건너뛰고, 실제로 펼쳐지는 go test 명령을 본다.
func TestMakeTestRunsRaceDetector(t *testing.T) {

	out, err := runMake(t, "-n", "ENVTEST=true", "-o", "manifests", "-o", "generate", "-o", "fmt", "-o", "vet",
		"-o", "setup-envtest", "-o", "kustomize", "test")
	require.NoError(t, err, out)

	var goTest string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "go test") {

			goTest = line
		}
	}
	require.NotEmpty(t, goTest, out)
	assert.Contains(t, strings.Fields(goTest), "-race", goTest)
}

// crdState fakeKubectl 의 get crd 결과.
type crdState int

const (
	crdPresent crdState = iota
	crdAbsent
	crdUnreadable // 권한이 없거나 API 서버 오류
)

// fakeKubectl 받은 인자를 한 줄씩 log 에 적는 KUBECTL. get crd 는 crd 에 따라 이름을 적거나, 아무것도 적지 않거나
// (--ignore-not-found), 실패한다. delete octovaults 는 deleteFails 면 실패한다(시간 안에 끝나지 않은 경우).
func fakeKubectl(t *testing.T, crd crdState, deleteFails bool) (tool, log string) {

	t.Helper()
	dir := t.TempDir()
	tool, log = filepath.Join(dir, "kubectl"), filepath.Join(dir, "calls.log")
	status := func(fail bool) string {
		if fail {

			return "1"
		}

		return "0"
	}
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\ncase \"$*\" in\n" +
		"'get crd '*) " + map[crdState]string{
		crdPresent:    "echo customresourcedefinition.apiextensions.k8s.io/octovaults.octovault.it",
		crdAbsent:     "exit 0",
		crdUnreadable: "echo forbidden >&2; exit 1",
	}[crd] + ";;\n" +
		"'delete octovaults'*) exit " + status(deleteFails) + ";;\n" +
		"'delete '*) cat > /dev/null;;\nesac\n"
	require.NoError(t, os.WriteFile(tool, []byte(script), 0o755))

	return tool, log
}

func kubectlCalls(t *testing.T, log string) []string {

	t.Helper()
	b, err := os.ReadFile(log)
	require.NoError(t, err)

	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// make undeploy 는 컨트롤러가 돌 때 OctoVault 를 먼저 지우고 끝날 때까지 기다린 뒤 나머지를 지운다. 한 번에 지우면
// 파이널라이저를 지울 컨트롤러가 먼저 사라져 OctoVault 가 Terminating 에 멈추고, CRD 와 namespace 삭제도 멈춘다.
// 기다려도 끝나지 않으면 컨트롤러를 지우지 않고 실패한다.
func TestUndeployDeletesOctoVaultsFirst(t *testing.T) {

	kustomizePath := kustomize(t)

	t.Run("in order", func(t *testing.T) {

		tool, log := fakeKubectl(t, crdPresent, false)
		out, err := runMake(t, "undeploy", "KUBECTL="+tool, "KUSTOMIZE="+kustomizePath, "UNINSTALL_TIMEOUT=7s")
		require.NoError(t, err, out)

		calls := kubectlCalls(t, log)
		require.Len(t, calls, 3, calls)
		assert.Equal(t, "get crd octovaults.octovault.it --ignore-not-found -o name", calls[0])
		assert.Equal(t, "delete octovaults.octovault.it --all --all-namespaces --wait --timeout=7s", calls[1])
		assert.True(t, strings.HasPrefix(calls[2], "delete --ignore-not-found="), calls[2])
	})

	t.Run("stops when OctoVaults remain", func(t *testing.T) {

		tool, log := fakeKubectl(t, crdPresent, true)
		out, err := runMake(t, "undeploy", "KUBECTL="+tool, "KUSTOMIZE="+kustomizePath)
		require.Error(t, err, out)
		assert.Contains(t, out, "Their finalizer needs the controller")
		assert.Len(t, kubectlCalls(t, log), 2, "the controller and CRDs stay")
	})

	t.Run("stops when the CRD cannot be read", func(t *testing.T) {

		tool, log := fakeKubectl(t, crdUnreadable, false)
		out, err := runMake(t, "undeploy", "KUBECTL="+tool, "KUSTOMIZE="+kustomizePath)
		require.Error(t, err, out)
		assert.Contains(t, out, "Cannot tell whether the OctoVault CRD exists")
		assert.Len(t, kubectlCalls(t, log), 1, "nothing is deleted")
	})

	t.Run("without the CRD", func(t *testing.T) {

		tool, log := fakeKubectl(t, crdAbsent, true)
		out, err := runMake(t, "undeploy", "KUBECTL="+tool, "KUSTOMIZE="+kustomizePath, "ignore-not-found=true")
		require.NoError(t, err, out)
		calls := kubectlCalls(t, log)
		require.Len(t, calls, 2, calls)
		assert.True(t, strings.HasPrefix(calls[1], "delete --ignore-not-found=true"), calls[1])
	})
}
