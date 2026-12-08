package github_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	ghclient "github.com/octovault/octovault/internal/github"
	"github.com/octovault/octovault/internal/github/reftest"
)

// 공용 표의 판정과 같아야 한다. cmd 의 CRD 테스트가 같은 표로 CRD 패턴을 확인한다.
func TestParseContentRef_Cases(t *testing.T) {
	for _, tc := range reftest.ReferenceCases {
		_, err := ghclient.ParseContentRef(tc.Spec)
		assert.Equal(t, tc.OK, err == nil, "%+v: err=%v", tc.Spec, err)
	}
}
