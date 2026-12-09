// Package redirect 외부 API 클라이언트가 리다이렉트를 따라갈지 정한다.
//
// 따라갈지는 http.Client.CheckRedirect 한 곳에서 정한다. RoundTripper 는 리다이렉트된 요청마다 다시 불리지만
// 따라갈지 말지는 정하지 못하고, 헤더를 떼는 것만으로는 응답 본문까지 믿을 수 있는지는 정해지지 않는다.
// 다른 origin 으로 따라가면(https 에서 http 로 가는 경우 포함) 그 응답 본문이 원래 API 의 응답인 것처럼 쓰인다.
//
// 따라가지 않기로 한 리다이렉트는 http.ErrUseLastResponse 로 3xx 응답을 그대로 호출자에게 돌려준다. 호출자는
// 그 응답을 다른 성공이 아닌 응답과 같은 분류기로 다룬다. 같은 요청을 다시 보내도 결과가 같으므로 확정적인
// 실패다.
package redirect

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// MaxRequests 요청 하나가 리다이렉트를 따라가며 보내는 요청 수(처음 요청 포함)의 상한. http.Client 의 기본
// 정책("stopped after 10 redirects")과 같다.
const MaxRequests = 10

// Origin 같은 곳인지 비교하기 위한 형태(scheme 과 호스트, RFC 6454 의 origin). 대소문자를 무시하고 scheme 의
// 기본 포트는 뗀다. "https://ghe.corp:443" 과 "https://GHE.corp" 는 같은 곳이다.
//
// 호스트만 비교하면 같은 호스트의 https → http 리다이렉트(잘못 설정된 GHES 나 프록시)를 같은 곳으로 본다.
// 기본 포트를 떼면 두 URL 의 호스트가 같아지기 때문이다.
func Origin(u *url.URL) string {

	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()

	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {

		return scheme + "://" + host
	}

	return scheme + "://" + net.JoinHostPort(host, port)
}

// SameOrigin c 를 복사해 origin 과 같은 곳으로 가는 리다이렉트만, 모두 MaxRequests 번의 요청까지 따라가게 한다.
// 다른 곳으로 가거나 MaxRequests 를 넘는 리다이렉트는 따라가지 않고 그 3xx 응답을 돌려준다. origin 이 "" 이면(기준을 알 수
// 없으면) 어떤 리다이렉트도 따라가지 않는다. 호출자의 클라이언트는 바꾸지 않는다.
//
// c 에 CheckRedirect 가 있으면 이 검사를 통과한 리다이렉트에 그 정책도 적용한다. 호출자의 정책은 따라갈
// 리다이렉트를 더 줄일 수만 있고 늘리지는 못한다.
//
// 따라가는 요청에서는 조건부 요청 헤더를 뗀다(dropPreconditions).
func SameOrigin(c *http.Client, origin string) *http.Client {

	cp := *c
	prev := c.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if origin == "" || Origin(req.URL) != origin || len(via) >= MaxRequests {

			return http.ErrUseLastResponse
		}

		dropPreconditions(req)

		if prev != nil {

			return prev(req, via)
		}

		return nil
	}

	return &cp
}

// preconditions 조건부 요청 헤더(RFC 9110 13.1).
var preconditions = []string{"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range"}

// dropPreconditions 리다이렉트로 만든 요청에서 조건부 요청 헤더를 뗀다.
//
// 조건(ETag, 수정 시각)은 처음 요청한 대상(URI)의 표현에 대해 받은 것이다(RFC 9110 13.1: precondition 은 대상
// 자원에 대해 평가된다). net/http 는 같은 호스트로 가는 리다이렉트에 인증과 쿠키를 뺀 헤더를 모두 복사하므로, 다른
// 대상에 옛 대상의 조건이 붙어 간다. 그 대상이 같은 validator 로 304 를 주면(GitHub contents 의 ETag 는 파일의 blob
// SHA 라서, 다른 owner 로 옮겨진 저장소의 같은 파일도 같은 ETag 다) 호출자는 본문 없이 옛 대상에 대해 캐시한 결과를
// 쓰고, 응답이 어느 대상의 것인지 확인할 기회를 잃는다. 리다이렉트 뒤의 응답은 언제나 본문이 있는 응답이어야 한다.
func dropPreconditions(req *http.Request) {

	for _, h := range preconditions {

		req.Header.Del(h)
	}
}

// Exhausted resp 가 같은 origin 으로 가는 리다이렉트인데 이미 MaxRequests 번의 요청을 보내서 따라가지 않은
// 것인지(리다이렉트 루프). SameOrigin 이 다른 origin 이라서 따라가지 않은 리다이렉트와 원인이 다르므로, 호출자가
// 다른 이유로 보고할 수 있게 한다. 보낸 요청 수는 Request.Response(그 요청을 만든 리다이렉트 응답)를 거슬러 센다.
// net/http 는 리다이렉트로 만든 요청에만 이 필드를 채운다.
func Exhausted(resp *http.Response) bool {
	if !IsRedirect(resp.StatusCode) || resp.Request == nil || resp.Request.URL == nil {

		return false
	}

	loc, err := resp.Location()
	if err != nil || Origin(loc) != Origin(resp.Request.URL) {

		return false
	}

	sent := 1
	for req := resp.Request; req.Response != nil && req.Response.Request != nil; req = req.Response.Request {

		sent++
	}

	return sent >= MaxRequests
}

// Never c 를 복사해 어떤 리다이렉트도 따라가지 않게 한다. 서명한 요청처럼 다른 경로나 호스트로 다시 보내면
// 안 되는 클라이언트가 쓴다. 호출자의 클라이언트는 바꾸지 않는다.
func Never(c *http.Client) *http.Client {

	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &cp
}

// IsRedirect code 가 http.Client 가 따라가는 리다이렉트 상태 코드인지. 304 Not Modified 는 리다이렉트가 아니다.
func IsRedirect(code int) bool {

	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}

	return false
}
