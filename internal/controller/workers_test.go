package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// 두 컨트롤러의 동시 reconcile 수는 같은 규칙을 따른다: 설정하지 않았거나 0 이하면 1.
func TestWorkers(t *testing.T) {

	for in, want := range map[int]int{-1: 1, 0: 1, 1: 1, 4: 4} {
		assert.Equal(t, want, workers(in), in)
	}

	assert.Equal(t, 1, (&OctoVaultReconciler{}).controllerOptions().MaxConcurrentReconciles)
	assert.Equal(t, 1, (&OctoRepositoryReconciler{}).controllerOptions().MaxConcurrentReconciles)
	assert.Equal(t, 3, (&OctoVaultReconciler{Workers: 3}).controllerOptions().MaxConcurrentReconciles)
	assert.Equal(t, 3, (&OctoRepositoryReconciler{Workers: 3}).controllerOptions().MaxConcurrentReconciles)
}
