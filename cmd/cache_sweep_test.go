package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/octovault/octovault/internal/aws/awssource"
	"github.com/octovault/octovault/internal/github"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// 캐시를 가진 의존성은 manager.Runnable 이라 addRunnables 가 만료된 항목을 지우는 일을 manager 에 붙인다. 하나라도
// 빠지면 그 캐시의 값은 다시 조회하지 않는 한 메모리에 남는다.
func TestCacheOwnersAreRunnables(t *testing.T) {

	for name, dep := range map[string]any{
		"github access checker": (*github.AccessChecker)(nil),
		"aws source":            (*awssource.Source)(nil),
		"ncp secret manager":    (*ncpsm.Provider)(nil),
	} {
		_, ok := dep.(manager.Runnable)
		require.True(t, ok, name)
	}
}
