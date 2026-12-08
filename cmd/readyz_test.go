package main

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

type fakeSync struct{ synced bool }

func (f fakeSync) WaitForCacheSync(context.Context) bool { return f.synced }

// 준비됨은 모든 캐시가 동기화된 뒤다. 하나라도 아직이면 준비되지 않았다.
func TestCachesSynced(t *testing.T) {

	req := httptest.NewRequest("GET", "/readyz", nil)
	assert.NoError(t, cachesSynced(fakeSync{true}, fakeSync{true})(req))
	assert.ErrorContains(t, cachesSynced(fakeSync{true}, fakeSync{false})(req), "not synced")
}
