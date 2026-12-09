package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkcred "github.com/NaverCloudPlatform/ncloud-sdk-go-v2/ncloud/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/ncp/signer"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// writeFile kubelet 처럼 임시 파일에 쓴 뒤 rename 해서 바꾼다(새 inode).
func writeFile(t *testing.T, dir, name, content string) string {

	t.Helper()

	p := filepath.Join(dir, name)
	tmp := p + ".tmp"
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0o600))
	require.NoError(t, os.Rename(tmp, p))

	return p
}

func TestNew_SelectsExactlyOneSource(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK-FILE\n")
	skf := writeFile(t, dir, "sk", "SK-FILE\n")

	cases := []struct {
		name    string
		cfg     Config
		want    Source
		wantErr string
	}{
		{name: "nothing, and server role is not a default", cfg: Config{Getenv: envOf(nil)},
			wantErr: ErrNotConfigured.Error()},
		{name: "env",
			cfg:  Config{Getenv: envOf(map[string]string{"NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"})},
			want: SourceEnv},
		{name: "file", cfg: Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)}, want: SourceFile},
		{name: "env and file are ambiguous", cfg: Config{AccessKeyFile: akf, SecretKeyFile: skf,
			Getenv: envOf(map[string]string{"NCLOUD_ACCESS_KEY_ID": "a"})}, wantErr: "both environment keys and key files"},
		{name: "half a file pair", cfg: Config{AccessKeyFile: akf, Getenv: envOf(nil)},
			wantErr: "both the access key file and the secret key file"},
		{name: "static keys win over pod identity", cfg: Config{Getenv: envOf(map[string]string{
			"NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s", "NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t"})}, want: SourceEnv},
		{name: "pod identity", cfg: Config{Getenv: envOf(map[string]string{
			"NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t", "NCLOUD_POD_IDENTITY_API_ENDPOINT": "http://x"})}, want: SourcePodIdentity},
		{name: "pod identity wins over server role", cfg: Config{UseServerRole: true, Getenv: envOf(map[string]string{
			"NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t", "NCLOUD_POD_IDENTITY_API_ENDPOINT": "http://x"})},
			want: SourcePodIdentity},
		{name: "half a pod identity pair is not a usable source, and does not fall back to server role",
			cfg: Config{UseServerRole: true, Getenv: envOf(map[string]string{
				"NCLOUD_POD_IDENTITY_API_ENDPOINT": "http://x"})},
			wantErr: "Pod Identity needs both NCLOUD_POD_IDENTITY_TOKEN_FILE and NCLOUD_POD_IDENTITY_API_ENDPOINT"},
		{name: "only the token file", cfg: Config{Getenv: envOf(map[string]string{
			"NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t"})}, wantErr: "Pod Identity needs both"},
		{name: "pod identity endpoint without a scheme", cfg: Config{Getenv: envOf(map[string]string{
			"NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t", "NCLOUD_POD_IDENTITY_API_ENDPOINT": "localhost:8080"})},
			wantErr: `NCLOUD_POD_IDENTITY_API_ENDPOINT "localhost:8080" is not an absolute http or https URL`},
		{name: "pod identity endpoint without a host", cfg: Config{Getenv: envOf(map[string]string{
			"NCLOUD_POD_IDENTITY_TOKEN_FILE": "/t", "NCLOUD_POD_IDENTITY_API_ENDPOINT": "http:///creds"})},
			wantErr: "is not an absolute http or https URL"},
		{name: "server role only when enabled", cfg: Config{UseServerRole: true, Getenv: envOf(nil)}, want: SourceServerRole},
	}
	for _, tc := range cases {
		c, err := New(tc.cfg)
		if tc.wantErr != "" {

			require.ErrorContains(t, err, tc.wantErr, tc.name)
			continue
		}

		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, c.Source(), tc.name)
	}
}

// fakeMetadata NCP 메타데이터 API 흉내. 역할 목록과 그 역할의 임시 키를 준다.
func fakeMetadata(t *testing.T, creds map[string]any) *atomic.Int32 {

	t.Helper()

	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/latest/meta-data/iam/security-credentials/":
			_, _ = w.Write([]byte("role1"))
		case "/latest/meta-data/iam/security-credentials/role1":
			_ = json.NewEncoder(w).Encode(creds)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NCLOUD_METADATA_API_ENDPOINT", srv.URL)

	return hits
}

// Server Role 을 켜면 메타데이터 API 에서 임시 키를 받는다. 켜지 않으면 New 가 ErrNotConfigured 라
// 메타데이터를 부를 Credentials 자체가 없다(TestNew_SelectsExactlyOneSource).
func TestServerRole_UsesMetadataWhenEnabled(t *testing.T) {

	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	hits := fakeMetadata(t, map[string]any{"AccessKeyId": "ROLE-AK", "SecretAccessKey": "ROLE-SK", "Expiration": exp})

	c, err := New(Config{UseServerRole: true, Getenv: envOf(nil)})
	require.NoError(t, err)
	require.Zero(t, hits.Load(), "New must not call the network")

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, signer.Key{AccessKey: "ROLE-AK", SecretKey: "ROLE-SK"}, k)
	require.Positive(t, hits.Load())

	// 아직 유효하면 다시 부르지 않는다.
	before := hits.Load()
	_, err = c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, before, hits.Load())
}

// 임시 키에 만료가 없으면 정적 키로 오인해 계속 쓰거나 매번 다시 받게 되므로 에러로 본다.
func TestServerRole_RejectsCredentialsWithoutExpiration(t *testing.T) {

	fakeMetadata(t, map[string]any{"AccessKeyId": "ROLE-AK", "SecretAccessKey": "ROLE-SK"})

	c, err := New(Config{UseServerRole: true, Getenv: envOf(nil)})
	require.NoError(t, err)

	_, err = c.Key(context.Background())
	require.ErrorContains(t, err, "no expiration")
}

// 키 파일이 바뀌면(마운트한 Secret 갱신) 다음 호출부터 새 키를 쓴다.
func TestFileSource_PicksUpRotation(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK1")
	skf := writeFile(t, dir, "sk", "SK1")

	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, signer.Key{AccessKey: "AK1", SecretKey: "SK1"}, k)

	writeFile(t, dir, "ak", "AK2")
	writeFile(t, dir, "sk", "SK2")

	k, err = c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, signer.Key{AccessKey: "AK2", SecretKey: "SK2"}, k)
}

// 같은 파일을 덮어써도(같은 inode) 수정 시각이 바뀌면 다시 읽는다.
func TestFileSource_PicksUpInPlaceRewrite(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK1")
	skf := writeFile(t, dir, "sk", "SK1")

	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)
	_, err = c.Key(context.Background())
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(akf, []byte("AK9"), 0o600))
	later := time.Now().Add(2 * time.Second)
	require.NoError(t, os.Chtimes(akf, later, later))

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "AK9", k.AccessKey)
}

// 파일이 바뀌지 않았으면 다시 읽지 않는다(stat 만 한다). Reset 하면 다시 읽는다.
func TestFileSource_ReadsOnlyWhenChanged(t *testing.T) {
	if os.Geteuid() == 0 {

		t.Skip("root ignores file permissions")
	}

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK1")
	skf := writeFile(t, dir, "sk", "SK1")

	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)
	_, err = c.Key(context.Background())
	require.NoError(t, err)

	// 읽을 수 없게 해도 stat 은 되고 내용은 그대로라 받아 둔 값을 쓴다.
	require.NoError(t, os.Chmod(akf, 0))
	t.Cleanup(func() { _ = os.Chmod(akf, 0o600) })

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "AK1", k.AccessKey)

	c.Invalidate(k)
	_, err = c.Key(context.Background())
	require.ErrorContains(t, err, "read key file")
}

// 키 파일이 깨지면 옛 키로 버티지 않고 에러를 낸다. 옛 키를 계속 쓰면 결과는 401 뿐이라 원인을 알 수 없다.
func TestFileSource_BrokenFileIsAnErrorNotTheOldKey(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK1")
	skf := writeFile(t, dir, "sk", "SK1")

	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)
	_, err = c.Key(context.Background())
	require.NoError(t, err)

	require.NoError(t, os.Remove(skf))
	_, err = c.Key(context.Background())
	require.ErrorContains(t, err, "stat key file")

	writeFile(t, dir, "sk", "  \n")
	_, err = c.Key(context.Background())
	require.ErrorContains(t, err, "is empty")
}

// 시작할 때 파일이 아직 없어도, 나중에 생기면 쓸 수 있어야 한다.
func TestFileSource_RecoversWhenFileAppearsLater(t *testing.T) {

	dir := t.TempDir()
	c, err := New(Config{AccessKeyFile: filepath.Join(dir, "ak"), SecretKeyFile: filepath.Join(dir, "sk"),
		Getenv: envOf(nil)})
	require.NoError(t, err)

	_, err = c.Key(context.Background())
	require.Error(t, err)

	writeFile(t, dir, "ak", "AK")
	writeFile(t, dir, "sk", "SK")

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "AK", k.AccessKey)
}

// 에러 메시지에 키 값이 들어가면 안 된다.
func TestFileSource_ErrorsDoNotContainKeys(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK-SECRET-VALUE")
	skf := writeFile(t, dir, "sk", "   \n")

	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)

	_, err = c.Key(context.Background())
	require.ErrorContains(t, err, "is empty")
	require.NotContains(t, err.Error(), "AK-SECRET-VALUE")
}

// fakeProvider 임시 키 출처 흉내. block 이 있으면 Retrieve 가 그 채널이 닫힐 때까지 기다린다.
type fakeProvider struct {
	mu     sync.Mutex
	calls  int
	values []sdkcred.Value
	errs   []error
	block  chan struct{}
}

func (f *fakeProvider) Name() string { return "fake" }

func (f *fakeProvider) Retrieve() (sdkcred.Value, error) {

	f.mu.Lock()
	i := f.calls
	f.calls++
	block := f.block
	f.mu.Unlock()

	if block != nil {

		<-block
	}
	if i < len(f.errs) && f.errs[i] != nil {

		return sdkcred.Value{}, f.errs[i]
	}

	return f.values[min(i, len(f.values)-1)], nil
}

func (f *fakeProvider) callCount() int {

	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

// clock 테스트에서 시각을 옮긴다. 백그라운드 갱신 고루틴도 읽으므로 잠근다.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *clock) add(d time.Duration) {

	c.mu.Lock()
	defer c.mu.Unlock()

	c.t = c.t.Add(d)
}

func newExpiring(fp *fakeProvider, clk *clock) *Credentials {

	c := newCredentials(SourcePodIdentity, fp)
	c.now = clk.now

	return c
}

// waitFor 백그라운드 갱신이 끝날 때까지 기다린다.
func waitFor(t *testing.T, cond func() bool) {

	t.Helper()

	require.Eventually(t, cond, 2*time.Second, 5*time.Millisecond)
}

// 갱신 시각이 지나면 백그라운드에서 갱신하고, 그동안에도 받아 둔 키를 기다리지 않고 바로 준다.
func TestExpiringKeys_RefreshDoesNotBlockWhileKeyIsValid(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	fp := &fakeProvider{values: []sdkcred.Value{
		{AccessKey: "A1", SecretKey: "S1", Expiration: clk.now().Add(time.Hour)},
		{AccessKey: "A2", SecretKey: "S2", Expiration: clk.now().Add(2 * time.Hour)},
	}}
	c := newExpiring(fp, clk)

	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A1", k.AccessKey)

	clk.add(40 * time.Minute) // 만료 20분 전: 아직 갱신하지 않는다
	_, err = c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, fp.callCount())

	// 만료 5분 전: 갱신 시각이 지났다. 갱신이 막혀 있어도 받아 둔 키를 바로 준다.
	clk.add(15 * time.Minute)
	release := make(chan struct{})
	fp.mu.Lock()
	fp.block = release
	fp.mu.Unlock()

	done := make(chan signer.Key, 1)
	go func() {

		k, _ := c.Key(context.Background())
		done <- k
	}()
	select {
	case k := <-done:
		require.Equal(t, "A1", k.AccessKey)
	case <-time.After(time.Second):
		t.Fatal("Key blocked on a refresh while the cached key was still valid")
	}

	close(release)
	waitFor(t, func() bool {

		k, _ := c.Key(context.Background())
		return k.AccessKey == "A2"
	})
	require.Equal(t, 2, fp.callCount())
}

// 키가 없을 때 기다리는 시간은 호출자의 ctx 로 끊긴다.
func TestExpiringKeys_WaitRespectsContext(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	release := make(chan struct{})
	defer close(release)
	fp := &fakeProvider{block: release,
		values: []sdkcred.Value{{AccessKey: "A", SecretKey: "S", Expiration: clk.now().Add(time.Hour)}}}
	c := newExpiring(fp, clk)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := c.Key(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// 갱신이 실패해도 받아 둔 키가 유효하면 그 키를 쓰고, 만료되면 에러를 낸다.
func TestExpiringKeys_KeepValidKeyOnRefreshFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
		boom := errors.New("exchange failed")
		fp := &fakeProvider{
			values: []sdkcred.Value{{AccessKey: "A1", SecretKey: "S1", Expiration: clk.now().Add(time.Hour)}},
			errs:   []error{nil, boom, boom, boom},
		}
		c := newExpiring(fp, clk)

		_, err := c.Key(context.Background())
		require.NoError(t, err)

		clk.add(55 * time.Minute)
		k, err := c.Key(context.Background())
		require.NoError(t, err)
		require.Equal(t, "A1", k.AccessKey)
		synctest.Wait() // 백그라운드 갱신이 끝날 때까지
		require.Equal(t, 2, fp.callCount())

		// 실패 뒤 RetryInterval 안에는 다시 요청하지 않는다.
		_, _ = c.Key(context.Background())
		synctest.Wait() // 갱신을 시작했다면 끝날 때까지
		require.Equal(t, 2, fp.callCount())

		clk.add(6 * time.Minute) // 만료 지남
		_, err = c.Key(context.Background())
		require.ErrorIs(t, err, boom)
		require.True(t, strings.Contains(err.Error(), string(SourcePodIdentity)))
	})
}

// 거절된 키를 Invalidate 하면 다음 Key 는 새 키를 받는다. 이미 바뀐 뒤 들어온 옛 키의 Invalidate 는 무시한다.
func TestExpiringKeys_Invalidate(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	fp := &fakeProvider{values: []sdkcred.Value{
		{AccessKey: "A1", SecretKey: "S1", Expiration: clk.now().Add(time.Hour)},
		{AccessKey: "A2", SecretKey: "S2", Expiration: clk.now().Add(time.Hour)},
	}}
	c := newExpiring(fp, clk)

	k1, err := c.Key(context.Background())
	require.NoError(t, err)

	c.Invalidate(k1)
	k2, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A2", k2.AccessKey)

	// 늦게 도착한 옛 키의 실패는 새 키를 버리지 않는다.
	c.Invalidate(k1)
	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A2", k.AccessKey)
	require.Equal(t, 2, fp.callCount())
}

func TestExpiringKeys_RejectsZeroExpiration(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	fp := &fakeProvider{values: []sdkcred.Value{{AccessKey: "A", SecretKey: "S"}}}
	c := newExpiring(fp, clk)

	_, err := c.Key(context.Background())
	require.ErrorContains(t, err, "no expiration")
}

func TestRefreshTime_Bounds(t *testing.T) {

	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	for range 100 {
		at := refreshTime(exp, now)
		require.False(t, at.Before(exp.Add(-RefreshWindowMax)))
		require.False(t, at.After(exp.Add(-RefreshWindowMin)))
	}

	// 남은 시간이 갱신 구간보다 짧으면 RetryInterval 뒤로 잡는다.
	require.Equal(t, now.Add(RetryInterval), refreshTime(now.Add(3*time.Minute), now))
}

// 쓸 키가 없을 때 실패는 backoff 동안 같은 에러로 돌려주고, 엔드포인트를 다시 부르지 않는다.
// 간격은 FailureBackoffMin 부터 두 배씩 늘고, 성공하면 처음으로 돌아간다.
func TestExpiringKeys_FailuresBackOffWithoutAKey(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	boom := errors.New("metadata unavailable")
	fp := &fakeProvider{
		errs:   []error{boom, boom, boom},
		values: []sdkcred.Value{{AccessKey: "A", SecretKey: "S", Expiration: clk.now().Add(time.Hour)}},
	}
	c := newExpiring(fp, clk)
	key := func() error {

		_, err := c.Key(context.Background())
		return err
	}

	require.ErrorIs(t, key(), boom)
	for range 5 {
		require.ErrorIs(t, key(), boom)
	}
	require.Equal(t, 1, fp.callCount(), "failures are not retried before the backoff ends")

	clk.add(FailureBackoffMin)
	require.ErrorIs(t, key(), boom)
	require.Equal(t, 2, fp.callCount())

	clk.add(FailureBackoffMin) // 두 번째 실패 뒤에는 두 배를 기다린다.
	require.ErrorIs(t, key(), boom)
	require.Equal(t, 2, fp.callCount())

	clk.add(FailureBackoffMin)
	require.ErrorIs(t, key(), boom)
	require.Equal(t, 3, fp.callCount())

	clk.add(4 * FailureBackoffMin)
	require.NoError(t, key())
	require.Equal(t, 4, fp.callCount())
	c.mu.Lock()
	assert.Zero(t, c.failures)
	assert.NoError(t, c.lastErr)
	c.mu.Unlock()
}

func TestFailureBackoff(t *testing.T) {

	assert.Equal(t, FailureBackoffMin, failureBackoff(1))
	assert.Equal(t, 2*FailureBackoffMin, failureBackoff(2))
	assert.Equal(t, 8*FailureBackoffMin, failureBackoff(4))
	assert.Equal(t, RetryInterval, failureBackoff(5))
	assert.Equal(t, RetryInterval, failureBackoff(1000))
}

// 임시 키 엔드포인트의 실패는 일시적이고 요약이 시도마다 같다. SDK 는 접속 주소와 포트를 담은 문구를 %v 로
// 납작하게 만들어 돌려주므로, 그 문구는 로그(Detail)에만 남는다.
func TestExpiringKeys_EndpointFailureIsTemporaryWithAStableSummary(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	reset := func(port int) error {
		return fmt.Errorf("pod identity exchange request failed: read tcp 10.0.3.7:%d->10.0.0.1:443: connection "+
			"reset by peer", port)
	}
	fp := &fakeProvider{errs: []error{reset(51234), reset(51235)}}
	c := newExpiring(fp, clk)

	_, first := c.Key(context.Background())
	clk.add(FailureBackoffMin)
	_, second := c.Key(context.Background())

	require.True(t, apierr.IsTemporary(first), "got %v", first)
	require.Equal(t, first.Error(), second.Error())
	require.NotContains(t, first.Error(), "51234")
	require.Contains(t, apierr.Detail(first), "51234", "the SDK text stays available for logs")
}

// 출처가 원인으로 분류한 실패(Pod Identity 엔드포인트의 거절)는 그 분류와 요약을 따르고, provider 가 보낸 문구는
// 로그(Detail)에 남는다.
func TestExpiringKeys_ClassifiedFailureKeepsTheProviderText(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	rejected := apierr.New("credential endpoint rejected the Pod Identity token (403 Forbidden)",
		errors.New("AccessDenied: no role for 10.0.0.7"))
	c := newExpiring(&fakeProvider{errs: []error{rejected}}, clk)

	_, err := c.Key(context.Background())
	require.Error(t, err)
	assert.False(t, apierr.IsTemporary(err))
	assert.Contains(t, err.Error(), rejected.Msg)
	assert.Equal(t, "AccessDenied: no role for 10.0.0.7", apierr.Detail(err))
}

// 받아 온 임시 키가 검사를 통과하지 못하면 고치기 전에는 같으므로 영구 실패다. 만료 시각은 요약에 넣지 않는다.
func TestExpiringKeys_InvalidKeyIsPermanent(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	fp := &fakeProvider{values: []sdkcred.Value{{AccessKey: "A", SecretKey: "S", Expiration: clk.now().Add(-time.Minute)}}}
	c := newExpiring(fp, clk)

	_, err := c.Key(context.Background())
	require.Error(t, err)
	require.False(t, apierr.IsTemporary(err))
	require.Equal(t, "ncp credentials (PodIdentity): temporary credentials already expired", err.Error())
}

// 정적 키를 읽지 못하는 것은 설정 문제이므로 영구 실패다.
func TestFileSource_FailureIsPermanent(t *testing.T) {

	dir := t.TempDir()
	c, err := New(Config{AccessKeyFile: filepath.Join(dir, "ak"), SecretKeyFile: filepath.Join(dir, "sk"),
		Getenv: envOf(nil)})
	require.NoError(t, err)

	_, err = c.Key(context.Background())
	require.Error(t, err)
	_, ok := errors.AsType[*apierr.Error](err)
	require.True(t, ok, "classified through apierr")
	require.False(t, apierr.IsTemporary(err))
}

// Invalidate 는 다음 Key 가 다른 키인지 알린다. 거절된 임시 키는 버리고 새로 받으므로 다르다. 그 대신 받은 키도
// 거절되면(같은 키가 다시 왔거나 새 키도 틀렸다) 키를 바꿔서 풀리는 실패가 아니다.
func TestExpiringKeys_InvalidateReportsWhetherTheKeyChanges(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	exp := clk.now().Add(time.Hour)
	fp := &fakeProvider{values: []sdkcred.Value{
		{AccessKey: "A1", SecretKey: "S1", Expiration: exp},
		{AccessKey: "A2", SecretKey: "S2", Expiration: exp},
		{AccessKey: "A2", SecretKey: "S2", Expiration: exp},
		{AccessKey: "A3", SecretKey: "S3", Expiration: exp.Add(time.Hour)},
	}}
	c := newExpiring(fp, clk)

	k1, err := c.Key(context.Background())
	require.NoError(t, err)
	require.True(t, c.Invalidate(k1), "a rejected key is dropped and a new one is fetched")

	k2, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A2", k2.AccessKey)
	require.True(t, c.Invalidate(k1), "a late failure of the old key: the next key is already another one")
	require.False(t, c.Invalidate(k2), "the replacement was rejected too")

	// 거절된 키 대신 다시 받았는데 같은 키가 왔다.
	k, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, k2, k)
	require.False(t, c.Invalidate(k))

}

// 거절된 키 대신 받은 키도 평소의 갱신(만료 전)으로 바뀌면, 새 키가 거절될 때 다시 한 번 바꿔 볼 수 있다.
func TestExpiringKeys_InvalidateAfterARegularRefresh(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	fp := &fakeProvider{values: []sdkcred.Value{
		{AccessKey: "A1", SecretKey: "S1", Expiration: clk.now().Add(time.Hour)},
		{AccessKey: "A2", SecretKey: "S2", Expiration: clk.now().Add(time.Hour)},
		{AccessKey: "A3", SecretKey: "S3", Expiration: clk.now().Add(2 * time.Hour)},
	}}
	c := newExpiring(fp, clk)

	k1, err := c.Key(context.Background())
	require.NoError(t, err)
	require.True(t, c.Invalidate(k1))
	k2, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A2", k2.AccessKey)

	// 갱신 시각이 지나 백그라운드에서 A3 를 받는다.
	clk.add(55 * time.Minute)
	_, err = c.Key(context.Background())
	require.NoError(t, err)
	waitFor(t, func() bool { return fp.callCount() == 3 })

	k3, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A3", k3.AccessKey)
	require.True(t, c.Invalidate(k3))
}

// 거절된 키 대신 받은 키가 거절될 때 다시 바꿔 볼 만한지는 그 키가 받아들여진 적이 있는지로 정한다. 한 번도
// 받아들여지지 않았으면 같은 키가 다시 왔거나 새 키도 틀린 것이라 false 다. 받아들여진 뒤의 거절은 그사이 키가
// 폐기되거나 Role 이 바뀐 것이라 true 다. 갱신 시각(refreshAt)까지 기다릴 이유가 없다.
func TestExpiringKeys_ReplacementIsProvenByAnAcceptedRequest(t *testing.T) {

	cases := []struct {
		name string
		// accept A2 가 거절되기 전에 Accepted 로 알릴 키(A1: 거절된 키, A2: 그 대신 받은 키). 비면 알리지 않는다.
		accept string
		// elapsed A2 를 받고 거절되기까지 흐른 시간. 갱신 시각 전이다.
		elapsed time.Duration
		want    bool
	}{
		{name: "rejected before any success", want: false},
		{name: "rejected before any success, much later", elapsed: 40 * time.Minute, want: false},
		{name: "accepted, then rejected", accept: "A2", elapsed: 30 * time.Minute, want: true},
		{name: "accepted right away, then rejected", accept: "A2", want: true},
		{name: "only a late success of the rejected key", accept: "A1", elapsed: 30 * time.Minute, want: false},
	}
	for _, tc := range cases {
		clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
		exp := clk.now().Add(time.Hour)
		fp := &fakeProvider{values: []sdkcred.Value{
			{AccessKey: "A1", SecretKey: "S1", Expiration: exp},
			{AccessKey: "A2", SecretKey: "S2", Expiration: exp},
			{AccessKey: "A3", SecretKey: "S3", Expiration: exp},
		}}
		c := newExpiring(fp, clk)

		k1, err := c.Key(context.Background())
		require.NoError(t, err, tc.name)
		require.True(t, c.Invalidate(k1), tc.name)
		k2, err := c.Key(context.Background())
		require.NoError(t, err, tc.name)
		require.Equal(t, "A2", k2.AccessKey, tc.name)

		switch tc.accept {
		case k1.AccessKey:
			c.Accepted(k1)
		case k2.AccessKey:
			c.Accepted(k2)
		}
		clk.add(tc.elapsed)
		require.Equal(t, tc.want, c.Invalidate(k2), tc.name)
		require.Equal(t, tc.want, c.Invalidate(k2), tc.name+": the same answer for every request that used it")

		k3, err := c.Key(context.Background())
		require.NoError(t, err, tc.name)
		require.Equal(t, "A3", k3.AccessKey, tc.name+": the rejected key is dropped either way")
		require.Equal(t, 3, fp.callCount(), tc.name)
	}
}

// 같은 키의 거절이 새 키를 받기 전에 여러 번 와도(동시에 나간 요청들) 답은 같다. 그 키가 거절된 키 대신 받은
// 키인지로만 정한다. 다음 Key 는 어느 쪽이든 새로 받는다.
func TestExpiringKeys_InvalidateIsIdempotentPerKey(t *testing.T) {

	clk := &clock{t: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	exp := clk.now().Add(time.Hour)
	fp := &fakeProvider{values: []sdkcred.Value{
		{AccessKey: "A1", SecretKey: "S1", Expiration: exp},
		{AccessKey: "A2", SecretKey: "S2", Expiration: exp},
	}}
	c := newExpiring(fp, clk)

	k1, err := c.Key(context.Background())
	require.NoError(t, err)
	require.True(t, c.Invalidate(k1))
	require.True(t, c.Invalidate(k1),
		"a second rejection of the same key before the refresh: the next key is still a new one")

	k2, err := c.Key(context.Background())
	require.NoError(t, err)
	require.Equal(t, "A2", k2.AccessKey)
	require.False(t, c.Invalidate(k2), "the replacement was rejected")
	require.False(t, c.Invalidate(k2), "and stays rejected for every request that used it")
}

// 정적 키도 같은 키의 거절이 여러 번 오면 같은 답을 준다. 파일이 바뀌었으면 모두 true, 환경변수 키는 모두 false 다.
func TestStaticKeys_InvalidateIsIdempotentPerKey(t *testing.T) {

	dir := t.TempDir()
	akf := writeFile(t, dir, "ak", "AK1")
	skf := writeFile(t, dir, "sk", "SK1")
	c, err := New(Config{AccessKeyFile: akf, SecretKeyFile: skf, Getenv: envOf(nil)})
	require.NoError(t, err)
	k1, err := c.Key(context.Background())
	require.NoError(t, err)

	require.False(t, c.Invalidate(k1), "the files did not change")
	require.False(t, c.Invalidate(k1))

	writeFile(t, dir, "ak", "AK2")
	require.True(t, c.Invalidate(k1), "the mounted Secret was updated")
	require.True(t, c.Invalidate(k1))

	env, err := New(Config{Getenv: envOf(map[string]string{"NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"})})
	require.NoError(t, err)
	ke, err := env.Key(context.Background())
	require.NoError(t, err)
	require.False(t, env.Invalidate(ke))
	require.False(t, env.Invalidate(ke))
}
