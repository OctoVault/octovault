package ncpsm

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// 서버가 준 message 는 maxMessageLen 문자까지만 에러에 넣는다. 잘랐으면 "..." 로 끝난다.
func TestNewAPIError_TruncatesTheServerMessage(t *testing.T) {

	long := strings.Repeat("가", maxMessageLen+50)
	body, err := json.Marshal(map[string]any{"error": map[string]string{"errorCode": "501001", "message": long}})
	require.NoError(t, err)

	e := newAPIError("id", 404, body)
	require.Equal(t, maxMessageLen, utf8.RuneCountInString(e.Message))
	require.True(t, strings.HasSuffix(e.Message, "..."))

	short := newAPIError("id", 404, []byte(`{"error":{"errorCode":"501001","message":" not found "}}`))
	require.Equal(t, "not found", short.Message)
}
