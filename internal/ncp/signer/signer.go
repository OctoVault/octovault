// Package signer NCP API Gateway 요청 서명(x-ncp-apigw-signature-v2).
//
// 서명 문자열은 METHOD + " " + RequestURI + "\n" + timestamp + "\n" + accessKey 이고,
// Secret Key 로 HMAC-SHA256 한 뒤 Base64 로 인코딩한다.
// RequestURI 는 호스트 뒤의 경로 전체(쿼리 포함)다. ocapi-kr.ncloud.com/secretmanager 처럼 경로
// 접두사가 있는 엔드포인트는 접두사까지 서명해야 한다(실측: 접두사를 빼면 401 Authentication Failed).
// 공식 ncloud-sdk-go-v2 의 hmac 서명기도 url.RequestURI() 에 서명한다.
package signer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"time"
)

const (
	// HeaderTimestamp Unix epoch 밀리초. API Gateway 와 5분 이상 차이 나면 거절된다.
	HeaderTimestamp = "x-ncp-apigw-timestamp"

	// HeaderAccessKey Access Key.
	HeaderAccessKey = "x-ncp-iam-access-key"

	// HeaderSignature 서명.
	HeaderSignature = "x-ncp-apigw-signature-v2"
)

// Key NCP API 인증 키 한 쌍. 임시 자격 증명(Pod Identity, Server Role, STS)도 같은 형태로 쓴다.
type Key struct {
	AccessKey string
	SecretKey string
}

// Valid 두 값이 모두 있는지.
func (k Key) Valid() bool {
	return k.AccessKey != "" && k.SecretKey != ""
}

// Signature method, requestURI, timestamp 에 대한 서명.
func (k Key) Signature(method, requestURI, timestamp string) string {

	mac := hmac.New(sha256.New, []byte(k.SecretKey))
	mac.Write([]byte(method + " " + requestURI + "\n" + timestamp + "\n" + k.AccessKey))

	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// Sign req 에 인증 헤더 3개를 넣는다. 서명 대상 경로는 req.URL.RequestURI() 다.
func Sign(req *http.Request, key Key, now time.Time) {

	ts := strconv.FormatInt(now.UnixMilli(), 10)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderAccessKey, key.AccessKey)
	req.Header.Set(HeaderSignature, key.Signature(req.Method, req.URL.RequestURI(), ts))
}
