package extsrc

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// 사본을 고쳐도 원본은 그대로다. 캐시가 이것으로 copy-on-read 를 한다.
func TestValue_CloneDoesNotShareSlices(t *testing.T) {

	orig := Value{Data: []byte("v"), VersionID: "1", VersionStages: []string{"AWSCURRENT"}}

	c := orig.Clone()
	c.Data[0] = 'X'
	c.VersionStages[0] = "CHANGED"

	assert.Equal(t, Value{Data: []byte("v"), VersionID: "1", VersionStages: []string{"AWSCURRENT"}}, orig)
	assert.Equal(t, Value{}, Value{}.Clone(), "nil slices stay nil")
}
