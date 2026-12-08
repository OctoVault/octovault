package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"

	ghclient "github.com/octovault/octovault/internal/github"
)

type stubFetcher struct{}

func (stubFetcher) Fetch(context.Context, ghclient.ContentRef, string) ([]byte, string, error) {

	return nil, "", nil
}

type stubChecker struct{}

func (stubChecker) CheckAccess(context.Context, string, string) (ghclient.AccessResult, error) {

	return ghclient.AccessResult{}, nil
}

// 빠지면 기능이 조용히 꺼지는 의존성(Git, Checker, TargetMetadata)은 Setup 이 manager 를 건드리기 전에 거부한다.
// 이전에는 main 과 테스트가 각자 reconciler 를 만들어서, main 에서 TargetMetadata 를 빠뜨려도 대상 watch 만 꺼진 채
// 모든 테스트가 통과했다.
func TestSetup_RequiresDeps(t *testing.T) {

	full := func() Deps {

		return Deps{Git: stubFetcher{}, Checker: stubChecker{}, TargetMetadata: &informertest.FakeInformers{}}
	}

	for name, tc := range map[string]struct {
		edit func(*Deps)
		want string
	}{
		"git":            {func(d *Deps) { d.Git = nil }, "Git"},
		"checker":        {func(d *Deps) { d.Checker = nil }, "Checker"},
		"targetMetadata": {func(d *Deps) { d.TargetMetadata = nil }, "TargetMetadata"},
	} {
		t.Run(name, func(t *testing.T) {

			d := full()
			tc.edit(&d)
			err := Setup(nil, d)
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("all missing are reported together", func(t *testing.T) {

		err := Setup(nil, Deps{})
		require.Error(t, err)
		for _, want := range []string{"Git", "Checker", "TargetMetadata"} {

			assert.ErrorContains(t, err, want)
		}
	})
}
