// Package credentials NCP API 호출에 쓸 인증 키를 고르고, 만료되기 전에 갱신한다.
//
// 키 출처는 설정으로 하나만 고른다. 앞 출처가 실패했다고 다음 출처로 넘어가지 않는다. 그러면 운영자가
// 의도하지 않은 자격 증명으로 조용히 바뀔 수 있기 때문이다. 우선순위는 공식 SDK 와 같다:
//
//  1. 정적 키: 환경변수(NCLOUD_ACCESS_KEY_ID/NCLOUD_SECRET_KEY) 또는 파일(Config.AccessKeyFile/SecretKeyFile).
//     둘 다 지정하면 어느 쪽을 쓸지 모호하므로 에러다.
//  2. NKS Pod Identity: 웹훅이 NCLOUD_POD_IDENTITY_TOKEN_FILE / NCLOUD_POD_IDENTITY_API_ENDPOINT 를 주입한 경우.
//  3. Server Role: Config.UseServerRole 일 때만. 메타데이터 주소와 경로
//     (169.254.169.254/latest/meta-data/iam/security-credentials)가 AWS EC2 IMDS 와 같아서, 기본으로 켜면
//     EKS 노드의 AWS 키를 NCP 키로 착각해 쓸 수 있다.
//
// 출처는 두 종류로 다르게 다룬다.
//
//   - 정적 키(Env, File): 만료가 없다. 받아 둔 값으로 버티지 않는다. 키 파일이 깨지면 그 에러를 그대로
//     돌려준다. 옛 키를 조용히 계속 쓰면 결과는 401 뿐이라 원인을 찾을 수 없다.
//   - 임시 키(PodIdentity, ServerRole): 반드시 만료 시각이 있어야 한다. 만료 RefreshWindowMin~Max 전에
//     한 번만(singleflight) 갱신하고, 갱신하는 동안에도 아직 유효한 키는 기다리지 않고 바로 쓴다.
//     갱신이 실패해도 받아 둔 키가 유효한 동안은 그 키를 쓴다. 실패한 뒤에는 FailureBackoffMin 부터 두 배씩
//     RetryInterval 까지 기다렸다가 다시 묻는다. 쓸 키가 없으면 그동안 마지막 실패를 그대로 돌려준다.
//
// 공식 SDK 의 DefaultCredentialsChain 은 Server Role 을 항상 시도하므로 쓰지 않는다. SDK 의 Credentials 도
// 쓰지 않는다. 외부 패키지에서 만든 provider 는 처음 조회에 실패하면 다시 시도하지 않고, 갱신하는 동안
// lock 을 잡고 네트워크를 호출하기 때문이다.
package credentials

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"sync"
	"time"

	sdkcred "github.com/NaverCloudPlatform/ncloud-sdk-go-v2/ncloud/credentials"
	"github.com/NaverCloudPlatform/ncloud-sdk-go-v2/ncloud/metadata"
	"golang.org/x/sync/singleflight"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/ncp/signer"
)

const (
	// RefreshWindowMin, RefreshWindowMax 임시 키를 만료 몇 분 전에 갱신할지. 같은 키를 받는 여러
	// 클라이언트의 갱신이 한꺼번에 몰리지 않도록 이 사이에서 무작위로 고른다(SDK 와 같은 값).
	RefreshWindowMin = 7 * time.Minute
	RefreshWindowMax = 15 * time.Minute

	// RetryInterval 갱신에 실패했을 때 다시 시도하기까지 기다리는 최대 간격. 연속 실패마다
	// FailureBackoffMin 부터 두 배씩 늘려 여기서 멈춘다.
	RetryInterval = time.Minute

	// FailureBackoffMin 첫 실패 뒤 다시 시도하기까지의 간격.
	FailureBackoffMin = 5 * time.Second
)

// Source 키 출처.
type Source string

const (
	SourceEnv         Source = "Env"
	SourceFile        Source = "File"
	SourcePodIdentity Source = "PodIdentity"
	SourceServerRole  Source = "ServerRole"
)

// expiring 만료 시각이 있는 임시 키를 주는 출처.
func (s Source) expiring() bool {
	return s == SourcePodIdentity || s == SourceServerRole
}

// ErrNotConfigured 어떤 출처도 설정되지 않았다.
var ErrNotConfigured = errors.New("ncp credentials not configured")

// Config 키 출처 설정.
type Config struct {
	// AccessKeyFile, SecretKeyFile 정적 키 파일 경로. Secret 을 볼륨으로 마운트하면 Secret 이 바뀔 때
	// kubelet 이 파일도 바꾸므로 재시작 없이 키를 교체할 수 있다(subPath 마운트는 갱신되지 않는다).
	AccessKeyFile string
	SecretKeyFile string

	// UseServerRole 다른 출처가 없을 때 VPC 서버의 Server Role(메타데이터 API)을 쓴다.
	UseServerRole bool

	// Getenv 테스트용. nil 이면 os.Getenv.
	Getenv func(string) string
}

// New 설정에 맞는 출처 하나를 골라 Credentials 를 만든다. 아무것도 설정되지 않았으면 ErrNotConfigured.
// 네트워크는 쓰지 않는다. 첫 키는 Key 를 처음 부를 때 받는다.
func New(cfg Config) (*Credentials, error) {

	getenv := cfg.Getenv
	if getenv == nil {

		getenv = os.Getenv
	}

	envSet := getenv("NCLOUD_ACCESS_KEY_ID") != "" || getenv("NCLOUD_ACCESS_KEY") != "" ||
		getenv("NCLOUD_SECRET_KEY") != "" || getenv("NCLOUD_SECRET_ACCESS_KEY") != ""
	fileSet := cfg.AccessKeyFile != "" || cfg.SecretKeyFile != ""
	tokenFile, endpoint := getenv("NCLOUD_POD_IDENTITY_TOKEN_FILE"), getenv("NCLOUD_POD_IDENTITY_API_ENDPOINT")
	podSet := tokenFile != "" || endpoint != ""

	switch {
	case envSet && fileSet:
		return nil, errors.New("ncp credentials: both environment keys and key files are set; use one")
	case fileSet:
		if cfg.AccessKeyFile == "" || cfg.SecretKeyFile == "" {

			return nil, errors.New("ncp credentials: both the access key file and the secret key file are required")
		}

		return newCredentials(SourceFile,
			&FileProvider{AccessKeyFile: cfg.AccessKeyFile, SecretKeyFile: cfg.SecretKeyFile}), nil
	case envSet:
		return newCredentials(SourceEnv, &envProvider{getenv: getenv}), nil
	case podSet:
		// 둘 중 하나만 있으면 Pod Identity 를 쓰려는 것이지만(SDK 와 같은 판단) 쓸 수는 없다. 웹훅이 반만 주입했거나
		// 손으로 잘못 넣은 설정이다. 시작할 때 막는다. 그대로 두면 키를 받을 때마다 같은 이유로 실패한다.
		if tokenFile == "" || endpoint == "" {

			return nil, errors.New("ncp credentials: Pod Identity needs both NCLOUD_POD_IDENTITY_TOKEN_FILE and " +
				"NCLOUD_POD_IDENTITY_API_ENDPOINT")
		}

		// scheme 이 없는 주소("localhost:8080" 은 scheme "localhost" 로 읽힌다)는 요청마다 "unsupported protocol
		// scheme" 으로 실패한다. 고쳐야 풀리는 설정이므로 시작할 때 막는다.
		if u, err := url.Parse(endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {

			return nil, fmt.Errorf("ncp credentials: NCLOUD_POD_IDENTITY_API_ENDPOINT %q is not an absolute http or https URL",
				endpoint)
		}

		return newCredentials(SourcePodIdentity, &podIdentityProvider{tokenFile: tokenFile, endpoint: endpoint}), nil
	case cfg.UseServerRole:
		return newCredentials(SourceServerRole, &sdkcred.ServerRoleProvider{ApiClient: metadata.NewApiClient()}), nil
	}

	return nil, ErrNotConfigured
}

// resetter 받아 둔 값을 버리고 다음 Retrieve 에서 다시 읽게 할 수 있는 정적 출처(FileProvider).
type resetter interface {
	Reset()
}

// Credentials 고른 출처의 키를 돌려준다.
type Credentials struct {
	source   Source
	provider sdkcred.Provider
	now      func() time.Time
	group    singleflight.Group

	// 아래는 임시 키에만 쓴다.
	mu          sync.Mutex
	value       sdkcred.Value
	refreshAt   time.Time
	invalidated bool

	// unprovenReplacement value 는 거절된 키를 버리고 받은 키이고, 아직 NCP 가 이 키로 서명한 요청을 받아들인 적이
	// 없다. 이 상태에서 거절되면 키를 바꿔서 풀리는 실패가 아니다(출처가 같은 키를 다시 줬거나 새 키도 틀렸다).
	// 한 번이라도 받아들여지면(Accepted) false 가 된다. 그 뒤의 거절은 키가 그사이 폐기되거나 바뀐 것이라 다시
	// 바꿔 볼 만하다. 평소의 갱신으로 받은 키도 false 다.
	unprovenReplacement bool

	// failures, lastErr 연속 실패 수와 마지막 실패. 쓸 수 있는 키가 없을 때 refreshAt 전에는 다시 묻지 않고
	// lastErr 를 돌려준다. 메타데이터/Pod Identity 엔드포인트가 실패하는 동안 reconcile 마다 호출이 나가지 않게 한다.
	failures int
	lastErr  error
}

func newCredentials(source Source, p sdkcred.Provider) *Credentials {
	return &Credentials{source: source, provider: p, now: time.Now}
}

// Source 고른 출처.
func (c *Credentials) Source() Source {
	return c.source
}

// Key 지금 쓸 키. ctx 는 키를 새로 받아야 할 때 기다리는 시간에만 걸린다.
func (c *Credentials) Key(ctx context.Context) (signer.Key, error) {
	if !c.source.expiring() {

		return c.staticKey()
	}

	return c.expiringKey(ctx)
}

// 키를 얻지 못한 실패는 apierr 로 분류해 돌려준다. 컨트롤러는 그것으로 Ready=Unknown(일시적)과 Ready=False 를
// 고르고, status 메시지는 요약만 쓴다.
//
// SDK(ncloud-sdk-go-v2)는 Pod Identity 와 Server Role 엔드포인트의 실패를 %v 로 납작하게 만들어 돌려준다. 그래서
// 네트워크 오류인지 타입으로 알 수 없고, 문구에는 접속한 주소와 포트, 서버가 준 본문이 섞여 시도마다 달라진다.
//   - Pod Identity 는 SDK 에 넘긴 HTTP 클라이언트로 교환 요청의 결과를 기록해 원인으로 나눈다(podIdentityProvider).
//     엔드포인트가 답하지 않거나 5xx 면 일시적, 토큰을 거절하거나(4xx) 토큰 파일을 읽지 못하면 영구 실패다.
//   - Server Role 은 SDK 의 메타데이터 클라이언트가 HTTP 클라이언트를 받지 않아 원인을 알 수 없다. 출처로 나눈다.
//     노드의 메타데이터 엔드포인트에서 받아 오므로, 받지 못하면 일시적 실패로 보고 고정된 요약을 쓴다.
// 원문은 어느 쪽이든 로그로 간다. 출처를 쓸 수 없는 설정은 시작할 때 막는다(New). 정적 키와 받아 온 임시 키의 검사
// 실패는 이 패키지가 만든 바뀌지 않는 문구이고, 고치기 전에는 같으므로 영구 실패다.

// errorPrefix 실패 요약의 앞부분. 어느 출처에서 났는지 알린다.
func (c *Credentials) errorPrefix() string {
	return fmt.Sprintf("ncp credentials (%s)", c.source)
}

// staticKey 정적 키는 매번 출처에 묻는다. FileProvider 는 파일이 바뀌었을 때만 다시 읽는다.
// 에러는 그대로 돌려준다(받아 둔 옛 키로 버티지 않는다).
func (c *Credentials) staticKey() (signer.Key, error) {

	v, err := c.provider.Retrieve()
	if err == nil && (v.AccessKey == "" || v.SecretKey == "") {

		err = errors.New("empty access key or secret key")
	}
	if err != nil {

		return signer.Key{}, apierr.New(c.errorPrefix()+": "+err.Error(), err)
	}

	return signer.Key{AccessKey: v.AccessKey, SecretKey: v.SecretKey}, nil
}

func (c *Credentials) expiringKey(ctx context.Context) (signer.Key, error) {

	c.mu.Lock()
	now := c.now()
	usable := c.hasValue() && !c.expired(now) && !c.invalidated
	due := !now.Before(c.refreshAt)
	cached := c.key()
	failed := c.lastErr
	c.mu.Unlock()

	if usable {
		if due {

			// 기다리지 않는다. 결과는 refresh 가 저장한다.
			c.group.DoChan("refresh", c.refresh)
		}

		return cached, nil
	}

	// 쓸 키가 없고 최근에 실패했다. 다시 시도할 때가 될 때까지 같은 실패를 돌려준다.
	if failed != nil && !due {

		return signer.Key{}, failed
	}

	ch := c.group.DoChan("refresh", c.refresh)
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {

			return signer.Key{}, apierr.Temporary(c.errorPrefix()+": timed out waiting for a key", ctx.Err())
		}

		return signer.Key{}, fmt.Errorf("%s: %w", c.errorPrefix(), ctx.Err())
	case res := <-ch:
		if res.Err != nil {

			return signer.Key{}, res.Err
		}

		return res.Val.(signer.Key), nil
	}
}

// refresh singleflight 로 한 번에 하나만 돈다. lock 은 결과를 저장할 때만 잡는다.
func (c *Credentials) refresh() (any, error) {

	v, err := c.provider.Retrieve()
	now := c.now()
	if err != nil {

		err = c.retrieveFailure(err)
	} else if invalid := validateExpiring(v, now); invalid != nil {

		err = apierr.New(c.errorPrefix()+": "+invalid.Error(), invalid)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if err != nil {

		c.failures++
		c.lastErr = err
		c.refreshAt = now.Add(failureBackoff(c.failures))
		if c.hasValue() && !c.expired(now) && !c.invalidated {

			return c.key(), nil
		}

		return nil, c.lastErr
	}

	c.value = v
	c.refreshAt = refreshTime(v.Expiration, now)
	c.unprovenReplacement = c.invalidated
	c.invalidated = false
	c.failures, c.lastErr = 0, nil

	return c.key(), nil
}

// retrieveFailure 임시 키를 받지 못한 실패에 출처를 붙인다. 출처가 원인으로 분류한 실패(podIdentityProvider)는 그
// 분류를 따르고, 분류하지 못한 실패(Server Role)는 일시적 실패다.
func (c *Credentials) retrieveFailure(err error) error {
	if classified, ok := errors.AsType[*apierr.Error](err); ok {

		return &apierr.Error{Msg: c.errorPrefix() + ": " + classified.Msg, Temporary: classified.Temporary, Err: err}
	}

	return apierr.Temporary(c.errorPrefix()+": could not get a temporary key from the credential endpoint", err)
}

// failureBackoff n 번 연속 실패한 뒤 기다릴 간격. FailureBackoffMin 부터 두 배씩, RetryInterval 까지.
func failureBackoff(n int) time.Duration {

	d := FailureBackoffMin
	for i := 1; i < n && d < RetryInterval; i++ {
		d *= 2
	}

	return min(d, RetryInterval)
}

// validateExpiring 임시 키는 만료 시각이 있어야 한다. 없으면 만료가 없는 키로 오인해 계속 쓰거나,
// 조회마다 다시 받게 된다.
func validateExpiring(v sdkcred.Value, now time.Time) error {
	switch {
	case v.AccessKey == "" || v.SecretKey == "":
		return errors.New("empty access key or secret key")
	case v.Expiration.IsZero():
		return errors.New("temporary credentials have no expiration")
	case !v.Expiration.After(now):
		// 만료 시각은 문구에 넣지 않는다. 받을 때마다 달라 status 를 다시 쓰게 한다.
		return errors.New("temporary credentials already expired")
	}

	return nil
}

// Invalidate NCP 가 key 로 서명한 요청을 인증 실패로 거절했을 때 부른다. 다음 Key 가 key 와 다른 키를 줄지
// 알린다. 호출자는 그것으로 이 401 이 키를 바꾸는 사이의 일시적 실패인지 정한다.
//
// 임시 키는 지금 받아 둔 키가 key 와 같을 때만 버린다. 그 사이 다른 요청이 이미 새 키를 받아 왔다면 그 키는
// 건드리지 않는다. 버린 키 대신 받은 키가 한 번도 받아들여지지 않은 채(Accepted) 다시 거절되면 false 다. 출처가
// 같은 키를 다시 주거나 새 키도 틀린 것이라, 키를 바꿔서는 풀리지 않는다(시계가 5분 넘게 어긋난 경우도 그렇다).
// 받아들여진 적이 있는 키의 거절은 그사이 키가 폐기되거나 Role 이 바뀐 것이라 true 다.
// 답은 key 마다 하나다. 같은 키로 동시에 나간 요청들이 새 키를 받기 전에 모두 거절돼도, 몇 번째 거절이든 그 키가
// 거절된 키 대신 받은 키인지로만 정한다. 다음 Key 는 어느 쪽이든 새로 받는다.
// 정적 파일 키는 파일을 다시 읽어, 내용이 바뀌었을 때만 true 다(kubelet 이 마운트한 Secret 을 갱신했다).
func (c *Credentials) Invalidate(key signer.Key) bool {
	if !c.source.expiring() {

		return c.rereadStatic(key)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.value.AccessKey != key.AccessKey || c.value.SecretKey != key.SecretKey {

		// 그사이 다른 요청이 이미 새 키를 받아 왔다. 다음 Key 는 그 키다.
		return true
	}

	// 이미 버린 키의 거절이 또 와도 같은 답이다. 새 키는 아직 받지 않았고, 다음 Key 가 받는다.
	// 거절된 키 대신 받은 키가 한 번도 받아들여지지 않고 거절됐으면(같은 키가 다시 왔거나 새 키도 틀렸다) 키를
	// 바꿔서 풀리는 실패가 아니다. 그래도 버린다. 다음 Key 에서 다시 받아 본다.
	c.invalidated = true

	return !c.unprovenReplacement
}

// Accepted NCP 가 key 로 서명한 요청을 받아들였을 때(인증을 통과해 성공 응답을 줬을 때) 부른다. 지금 받아 둔
// 키가 key 와 같으면 그 키는 맞는 키로 확인된 것이다. 그 뒤에 이 키가 거절되면 Invalidate 는 true 다.
// 정적 키는 Invalidate 가 파일 내용으로 정하므로 할 일이 없다.
func (c *Credentials) Accepted(key signer.Key) {
	if !c.source.expiring() {

		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.value.AccessKey == key.AccessKey && c.value.SecretKey == key.SecretKey {

		c.unprovenReplacement = false
	}
}

// rereadStatic 정적 키 파일을 다시 읽어 key 와 다른 키가 있는지. 환경변수 키는 프로세스가 도는 동안 바뀌지 않는다.
func (c *Credentials) rereadStatic(key signer.Key) bool {

	r, ok := c.provider.(resetter)
	if !ok {

		return false
	}

	r.Reset()
	// 읽지 못하면 다음 Key 가 그 에러를 돌려준다.
	v, err := c.provider.Retrieve()

	return err == nil && (v.AccessKey != key.AccessKey || v.SecretKey != key.SecretKey)
}

func (c *Credentials) hasValue() bool {
	return c.value.AccessKey != "" && c.value.SecretKey != ""
}

func (c *Credentials) key() signer.Key {
	return signer.Key{AccessKey: c.value.AccessKey, SecretKey: c.value.SecretKey}
}

func (c *Credentials) expired(now time.Time) bool {
	return !now.Before(c.value.Expiration)
}

// refreshTime 만료 RefreshWindowMin~Max 전 중 무작위 시각. 남은 시간이 그보다 짧은 키를 받아도
// 곧바로 다시 요청하지 않도록 최소 RetryInterval 뒤로 잡는다.
func refreshTime(exp, now time.Time) time.Time {

	window := RefreshWindowMin + rand.N(RefreshWindowMax-RefreshWindowMin)
	at := exp.Add(-window)
	if floor := now.Add(RetryInterval); at.Before(floor) {

		return floor
	}

	return at
}
