// Package httpbody HTTP 응답 바디를 읽고 닫는 규칙. GitHub 와 NCP 클라이언트가 함께 쓴다.
package httpbody

import "io"

// MaxErrorBytes 오류 응답에서 읽는 최대 크기. 분류에 필요한 앞부분(GitHub 의 rate limit 안내 문구, NCP 의
// error.errorCode 와 error.message)만 본다.
const MaxErrorBytes = 4 << 10

// MaxDrainBytes DrainAndClose 가 커넥션을 다시 쓰려고 읽어 버리는 바디의 최대 크기. 성공 응답(GitHub 조직 저장소
// 목록은 per_page=1 만 해도 6KB 를 넘는다)도 끝까지 읽을 만큼 크고, 큰 바디 때문에 오래 붙잡히지 않을 만큼 작게
// 잡는다. 이보다 남았으면 그냥 닫고 커넥션을 버린다. 오류 바디를 들여다보는 한도(MaxErrorBytes)와는 목적이 다르다.
const MaxDrainBytes = 64 << 10

// DrainAndClose 커넥션 재사용을 위해 남은 바디를 버리고 닫는다. HTTP/1.1 은 바디를 끝까지 읽어야 커넥션을 풀에
// 돌려준다. Go 1.27 의 Transport 는 닫을 때 스스로 읽지만 go.mod 가 허용하는 Go 1.26 은 그러지 않는다.
func DrainAndClose(body io.ReadCloser) {

	_, _ = io.Copy(io.Discard, io.LimitReader(body, MaxDrainBytes))
	_ = body.Close()
}
