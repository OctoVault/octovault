// Package reftest 저장소 좌표 검증 규칙의 공용 테스트 표. 테스트에서만 import 한다.
package reftest

import (
	"strings"

	ghclient "github.com/octovault/octovault/internal/github"
)

// ReferenceCase ParseContentRef 와 CRD 패턴이 같은 판정을 내려야 하는 입력 하나.
type ReferenceCase struct {
	Spec ghclient.ContentSpec
	OK   bool
}

// ReferenceCases internal/github 의 파서 테스트(ghclient.ParseContentRef)와 cmd 의 CRD 패턴 테스트가 함께 쓰는 표.
// 두 곳의 규칙이 갈라지면 둘 중 하나가 실패한다.
var ReferenceCases = []ReferenceCase{
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"}, true},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "acme/repo", Path: "app/values.yml"}, true},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: ".github", Path: "/app/.config/values.yaml"}, true},
	{ghclient.ContentSpec{Organization: "github.com/a_b-c.d", Repository: "..x", Path: "a/..b/c.yaml"}, true},
	// GitHub 의 사용자와 조직 이름(GHES 포함)은 39자 이하다.
	{ghclient.ContentSpec{Organization: "github.com/" + strings.Repeat("a", 39), Repository: "repo",
		Path: "values.yaml"}, true},

	{ghclient.ContentSpec{Organization: "github.com/.hidden", Repository: "repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/" + strings.Repeat("a", 40), Repository: "repo",
		Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/..", Repository: "repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme/x", Repository: "repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "acme", Repository: "repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "..", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "acme/.", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "../repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "a/b/repo", Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: strings.Repeat("a", 40) + "/repo",
		Path: "values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "repo",
		Path: "../../../other/repo/contents/values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "app/./values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "app//values.yaml"}, false},
	{ghclient.ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "app/../values.yaml"}, false},
}
