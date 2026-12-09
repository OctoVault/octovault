package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// golangImage Dockerfile 의 빌더 단계 FROM 줄에서 golang 이미지 태그의 Go 버전과 digest 고정.
var golangImage = regexp.MustCompile(
	`(?m)^FROM\s+(?:--platform=\S+\s+)?golang:(\d+\.\d+(?:\.\d+)?)\S*@sha256:[0-9a-f]{64}\s`)

// goModToolchain go.mod 의 toolchain 줄. 없으면 go 줄이 빌드에 쓰는 Go 다.
func goModToolchain(t *testing.T) string {

	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	require.NoError(t, err)

	var goLine string
	for _, line := range strings.Split(string(b), "\n") {

		f := strings.Fields(line)
		if len(f) != 2 {

			continue
		}

		switch f[0] {
		case "toolchain":
			return strings.TrimPrefix(f[1], "go")
		case "go":
			goLine = f[1]
		}
	}
	require.NotEmpty(t, goLine, "go.mod has no go line")

	return goLine
}

// 이미지는 Dockerfile 의 golang 이미지로, CI(setup-go 의 go-version-file)와 로컬은 go.mod 의 toolchain 으로 빌드한다.
// 둘이 어긋나면 테스트와 govulncheck 가 확인한 Go 와 배포되는 바이너리의 Go(표준 라이브러리)가 다르다. golang 태그는
// digest 와 함께 고정하므로, 태그를 올리는 변경이 toolchain 도 함께 올리지 않으면 여기서 실패한다.
func TestDockerfileGoMatchesToolchain(t *testing.T) {

	b, err := os.ReadFile(filepath.Join(repoRoot, "Dockerfile"))
	require.NoError(t, err)

	m := golangImage.FindAllStringSubmatch(string(b), -1)
	require.Len(t, m, 1, "the Dockerfile must build from exactly one golang:<version>...@sha256:<digest> image")
	assert.Equal(t, goModToolchain(t), m[0][1],
		"Dockerfile golang image and go.mod toolchain must be the same Go version; bump them together")
}
