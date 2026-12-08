package config

import (
	"flag"
	"fmt"
)

// Flags 환경 변수와 함께 정하는 명령줄 플래그. BindFlags 로 만들고, 플래그를 읽은 뒤 Resolve 로 Config 와 합친다.
// 어느 쪽이 이기는지는 여기 한 곳에서 정한다(Resolve).
type Flags struct {
	fs *flag.FlagSet

	maxWorkers                     int
	requireAllowedNamespaces       bool
	requireExternalSecretAllowlist bool
}

// BindFlags 환경 변수와 합치는 플래그(--max-workers, --require-allowed-namespaces,
// --require-external-secret-allowlist)를 fs 에 등록한다.
func BindFlags(fs *flag.FlagSet) *Flags {

	f := &Flags{fs: fs}
	fs.IntVar(&f.maxWorkers, "max-workers", 1,
		"Number of workers for each controller. Takes precedence over MAX_WORKERS when given.")
	fs.BoolVar(&f.requireAllowedNamespaces, "require-allowed-namespaces", false,
		"If set, an OctoRepository with an empty spec.allowedNamespaces may not be used from any namespace "+
			"(list \"*\" to allow every namespace). Also enabled by REQUIRE_ALLOWED_NAMESPACES=true.")
	fs.BoolVar(&f.requireExternalSecretAllowlist, "require-external-secret-allowlist", false,
		"If set, an external secret is fetched only if the OctoRepository's spec.externalSecrets has an entry for its "+
			"provider whose pattern matches the name and whose namespaces include the OctoVault's namespace "+
			"(pattern \"**\" allows every name, namespace \"*\" every namespace). Also enabled by "+
			"REQUIRE_EXTERNAL_SECRET_ALLOWLIST=true.")

	return f
}

// Resolve 환경 변수에서 읽은 c 와 명령줄 플래그를 합친 설정. 플래그와 합치는 값만 바꾼다.
//
//   - MaxWorkers: 명령줄에 준 값이 환경 변수보다, 환경 변수가 기본값보다 앞선다(--max-workers > MAX_WORKERS >
//     --max-workers 의 기본값 1). 차트는 MAX_WORKERS 를 항상 렌더링하므로, 환경 변수가 앞서면 extraArgs 의
//     --max-workers 는 MAX_WORKERS 를 ""로 비워야만 쓰인다. 명시한 값이 이기게 해서 어느 쪽이 쓰이는지 하나의
//     규칙으로 정한다. 돌려준 MaxWorkers 는 항상 1 이상이다.
//   - RequireAllowedNamespaces, RequireExternalSecretAllowlist: 보안을 강화하는 설정이라 플래그와 환경 변수 중
//     하나만 켜도 켜지고, 한쪽이 다른 쪽을 끄지 못한다(fail-closed).
func (f *Flags) Resolve(c Config) (Config, error) {
	if f.given("max-workers") || c.MaxWorkers <= 0 {
		if f.maxWorkers < 1 {

			return Config{}, fmt.Errorf("--max-workers=%d is not a positive integer", f.maxWorkers)
		}

		c.MaxWorkers = f.maxWorkers
	}

	c.RequireAllowedNamespaces = c.RequireAllowedNamespaces || f.requireAllowedNamespaces
	c.RequireExternalSecretAllowlist = c.RequireExternalSecretAllowlist || f.requireExternalSecretAllowlist

	return c, nil
}

// given name 플래그가 명령줄에 주어졌는지. 기본값과 같은 값을 명시한 경우도 주어진 것이다.
func (f *Flags) given(name string) bool {

	set := false
	f.fs.Visit(func(fl *flag.Flag) {
		if fl.Name == name {

			set = true
		}
	})

	return set
}
