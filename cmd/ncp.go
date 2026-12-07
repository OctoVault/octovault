package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/controller"
	"github.com/octovault/octovault/internal/ncp/credentials"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// ncpSecretManagerFromEnv NCP Secret Manager provider 를 환경변수로 만든다.
//
//	NCP_SM_ENABLED          true 일 때만 만든다. 아니면 nil, nil (NCP 로 가는 요청이 전혀 없다).
//	NCP_SM_ENDPOINT         기본 엔드포인트 이름(kr | kr-global | jp). 기본 kr(한국 리전, KMS 리전 격리 키).
//	                        values.yaml 에서 ncpEndpoint 를 생략한 항목이 쓴다. URL 은 받지 않는다.
//	NCP_SM_ALLOWED_ENDPOINTS values.yaml 의 ncpEndpoint 로 고를 수 있는 다른 엔드포인트(쉼표로 구분).
//	                        기본 엔드포인트는 늘 허용된다. 비우면 기본 엔드포인트만 쓴다.
//	NCP_SM_TTL              조회 결과 캐시 TTL. 기본 1m.
//	NCP_CACHE_MAX_ENTRIES   값 캐시 크기(엔드포인트마다). 기본 ttlcache.DefaultMaxEntries, 상한 maxExternalCacheEntries.
//	                        AWS_CACHE_MAX_ENTRIES 가 provider 마다인 것과 같다. 허용한 엔드포인트가 n 개면
//	                        최대 n 배의 값이 메모리에 남을 수 있다.
//	NCLOUD_ACCESS_KEY_ID / NCLOUD_SECRET_KEY            정적 키(환경변수).
//	NCLOUD_ACCESS_KEY_ID_FILE / NCLOUD_SECRET_KEY_FILE  정적 키(마운트한 파일). 재시작 없이 교체할 수 있다.
//	NCP_USE_SERVER_ROLE     true 면 다른 출처가 없을 때 Server Role 을 쓴다.
//
// Pod Identity 는 웹훅이 주입한 환경변수로 알아챈다. 출처 선택 규칙은 internal/ncp/credentials 참고.
//
// 돌려주는 provider 는 인터페이스 타입이다. 만들지 않았으면 nil 인터페이스라서 그대로 컨트롤러에 넣어도
// "설정되지 않음"(NcpNotConfigured)으로 처리된다. 꺼져 있으면 NCP_SM_ENABLED 외의 설정은 읽지 않는다
// (쓰지 않는 설정의 경고를 남기지 않는다).
func ncpSecretManagerFromEnv(getenv func(string) string) (controller.NcpSecretsProvider, credentials.Source, error) {

	enabled, err := boolEnv(getenv, "NCP_SM_ENABLED")
	if err != nil || !enabled {

		return nil, "", err
	}

	useServerRole, err := boolEnv(getenv, "NCP_USE_SERVER_ROLE")
	if err != nil {

		return nil, "", err
	}

	creds, err := credentials.New(credentials.Config{
		AccessKeyFile: strings.TrimSpace(getenv("NCLOUD_ACCESS_KEY_ID_FILE")),
		SecretKeyFile: strings.TrimSpace(getenv("NCLOUD_SECRET_KEY_FILE")),
		UseServerRole: useServerRole,
		Getenv:        getenv,
	})
	if err != nil {

		return nil, "", err
	}

	p, err := ncpsm.NewRouter(ncpsm.RouterConfig{
		Default: getenv("NCP_SM_ENDPOINT"),
		Allowed: splitList(getenv("NCP_SM_ALLOWED_ENDPOINTS")),
	}, creds, ncpsm.WithCache(ncpsm.CacheOptions{
		TTL:        controller.ParseDurationOr(getenv("NCP_SM_TTL"), time.Minute),
		MaxEntries: cacheMaxEntriesEnv(getenv, "NCP_CACHE_MAX_ENTRIES"),
	}))
	if err != nil {

		return nil, "", err
	}

	setupLog.Info("NCP Secret Manager endpoints", "default", p.Default(), "allowed", p.Endpoints())

	return p, creds.Source(), nil
}

// splitList 쉼표로 나누고 빈 항목은 버린다.
func splitList(s string) []string {

	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {

			out = append(out, v)
		}
	}

	return out
}

// boolEnv 비어 있으면 false. 값이 있는데 bool 이 아니면 에러다. 켜려던 기능이 오타 때문에 조용히
// 꺼지면 안 되기 때문이다.
func boolEnv(getenv func(string) string, key string) (bool, error) {

	v := strings.TrimSpace(getenv(key))
	if v == "" {

		return false, nil
	}

	b, err := strconv.ParseBool(v)
	if err != nil {

		return false, fmt.Errorf("%s=%q is not a boolean", key, v)
	}

	return b, nil
}
