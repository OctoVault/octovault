package main

import (
	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/controller"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	"github.com/octovault/octovault/internal/ncp/credentials"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// newNcpSecretManager NCP Secret Manager provider 를 만든다. c.Enabled 가 false 면 nil, nil (NCP 로 가는 요청이
// 전혀 없다).
//
// 정적 키는 NCLOUD_ACCESS_KEY_ID / NCLOUD_SECRET_KEY(환경 변수)나 c.AccessKeyFile / c.SecretKeyFile(마운트한 파일,
// 재시작 없이 교체할 수 있다)로 준다. c.UseServerRole 이면 다른 출처가 없을 때 Server Role 을 쓴다. Pod Identity 는
// 웹훅이 주입한 환경 변수로 알아챈다. 출처 선택 규칙은 internal/ncp/credentials 참고. 엔드포인트는
// ncpsm.Endpoint(한국 리전) 하나뿐이라 설정하지 않는다.
//
// 돌려주는 provider 는 인터페이스 타입이다. 만들지 않았으면 nil 인터페이스라서 그대로 컨트롤러에 넣어도
// "설정되지 않음"(NcpNotConfigured)으로 처리된다.
func newNcpSecretManager(c config.NCP, getenv func(string) string) (
	controller.NcpSecretsProvider, credentials.Source, error) {
	if !c.Enabled {

		return nil, "", nil
	}

	creds, err := credentials.New(credentials.Config{
		AccessKeyFile: c.AccessKeyFile,
		SecretKeyFile: c.SecretKeyFile,
		UseServerRole: c.UseServerRole,
		Getenv:        getenv,
	})
	if err != nil {

		return nil, "", err
	}

	cache := ttlcache.Config{TTL: c.TTL, MaxEntries: c.CacheMaxEntries}
	p, err := ncpsm.New(ncpsm.Endpoint, creds, ncpsm.WithCache(cache))
	if err != nil {

		return nil, "", err
	}

	return p, creds.Source(), nil
}
