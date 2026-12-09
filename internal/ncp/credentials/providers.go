package credentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	sdkcred "github.com/NaverCloudPlatform/ncloud-sdk-go-v2/ncloud/credentials"

	"github.com/octovault/octovault/internal/apierr"
)

// FileProvider 파일에서 정적 키를 읽는다. 두 파일 중 하나라도 바뀌었을 때(다른 파일로 교체, 수정 시각
// 이나 크기 변경)만 다시 읽고, 그 외에는 stat 만 한다. kubelet 은 마운트한 Secret 을 갱신할 때 심볼릭
// 링크를 새 파일로 바꾸므로 os.Stat(링크를 따라감)으로 알아챌 수 있다.
// 에러 메시지에는 경로만 넣고 파일 내용은 넣지 않는다.
type FileProvider struct {
	AccessKeyFile string
	SecretKeyFile string

	mu     sync.Mutex
	stamps [2]os.FileInfo
	value  sdkcred.Value
}

func (p *FileProvider) Name() string {
	return string(SourceFile)
}

// Retrieve 파일을 stat 할 수 없거나 읽을 수 없으면, 전에 읽은 값이 있어도 에러를 돌려준다.
func (p *FileProvider) Retrieve() (sdkcred.Value, error) {

	p.mu.Lock()
	defer p.mu.Unlock()

	var now [2]os.FileInfo
	for i, path := range []string{p.AccessKeyFile, p.SecretKeyFile} {
		fi, err := os.Stat(path)
		if err != nil {

			// *fs.PathError 라 메시지에는 경로와 원인만 들어간다.
			return sdkcred.Value{}, fmt.Errorf("stat key file: %w", err)
		}
		now[i] = fi
	}

	if p.value.AccessKey != "" && sameFile(p.stamps[0], now[0]) && sameFile(p.stamps[1], now[1]) {

		return p.value, nil
	}

	ak, err := readKeyFile(p.AccessKeyFile)
	if err != nil {

		return sdkcred.Value{}, err
	}

	sk, err := readKeyFile(p.SecretKeyFile)
	if err != nil {

		return sdkcred.Value{}, err
	}

	p.value = sdkcred.Value{AccessKey: ak, SecretKey: sk}
	p.stamps = now

	return p.value, nil
}

// Reset 다음 Retrieve 에서 파일이 바뀌지 않았어도 다시 읽게 한다.
func (p *FileProvider) Reset() {

	p.mu.Lock()
	defer p.mu.Unlock()

	p.value = sdkcred.Value{}
	p.stamps = [2]os.FileInfo{}
}

func sameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {

		return false
	}

	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func readKeyFile(path string) (string, error) {

	b, err := os.ReadFile(path)
	if err != nil {

		return "", fmt.Errorf("read key file: %w", err)
	}

	v := strings.TrimSpace(string(b))
	if v == "" {

		return "", fmt.Errorf("key file %s is empty", path)
	}

	return v, nil
}

// envProvider SDK 의 EnvProvider 와 같은 환경변수를 읽는다. 테스트에서 환경을 바꿀 수 있도록 getenv 를 받는다.
type envProvider struct {
	getenv func(string) string
}

func (p *envProvider) Name() string {
	return string(SourceEnv)
}

func (p *envProvider) Retrieve() (sdkcred.Value, error) {

	ak := firstNonEmpty(p.getenv("NCLOUD_ACCESS_KEY_ID"), p.getenv("NCLOUD_ACCESS_KEY"))
	sk := firstNonEmpty(p.getenv("NCLOUD_SECRET_KEY"), p.getenv("NCLOUD_SECRET_ACCESS_KEY"))
	if ak == "" {

		return sdkcred.Value{}, errors.New("NCLOUD_ACCESS_KEY_ID (or NCLOUD_ACCESS_KEY) is not set")
	}
	if sk == "" {

		return sdkcred.Value{}, errors.New("NCLOUD_SECRET_KEY (or NCLOUD_SECRET_ACCESS_KEY) is not set")
	}

	return sdkcred.Value{AccessKey: ak, SecretKey: sk}, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {

			return v
		}
	}

	return ""
}

// podIdentityTimeout 교환 요청 하나에 허용하는 시간. SDK 의 PodIdentityProvider 기본값과 같다.
const podIdentityTimeout = 3 * time.Second

// podIdentityProvider NKS Pod Identity 의 ServiceAccount 토큰을 임시 키로 바꾼다.
//
// 교환은 SDK 의 PodIdentityProvider 가 한다. 프로토콜은 다시 구현하지 않는다. 그런데 SDK 는 실패를 %v 로 납작한
// 문자열로 돌려주므로 원인(토큰 파일, 연결, 상태 코드, 응답 내용)을 타입으로 알 수 없다. 그래서 SDK 가 쓰는 HTTP
// 클라이언트를 넘겨, 그 transport 에서 교환 요청이 어떻게 끝났는지 기록하고(exchange) 그것으로 분류한다. 문구를
// 파싱하지 않는다.
type podIdentityProvider struct {
	tokenFile string
	endpoint  string

	// transport 교환 요청을 보낼 transport. nil 이면 http.DefaultTransport. 테스트가 바꾼다.
	transport http.RoundTripper

	// timeout 교환 요청 하나에 허용하는 시간. 0 이면 podIdentityTimeout. 테스트가 바꾼다.
	timeout time.Duration
}

func (p *podIdentityProvider) Name() string {
	return string(SourcePodIdentity)
}

// Retrieve 실패는 *apierr.Error 로 분류해 돌려준다(exchange.classify). 호출마다 새 기록과 클라이언트를 쓴다.
func (p *podIdentityProvider) Retrieve() (sdkcred.Value, error) {

	ex := &exchange{}
	next := p.transport
	if next == nil {

		next = http.DefaultTransport
	}

	timeout := p.timeout
	if timeout == 0 {

		timeout = podIdentityTimeout
	}

	// 시간 제한은 http.Client.Timeout 이 아니라 요청의 context 로 건다(recordingTransport). Client.Timeout 은
	// 사용자 정의 transport 에는 context 가 아닌 Request.Cancel 을 닫는 별도 타이머로 걸려, 시간이 다 됐을 때
	// transport 가 보는 context 가 아직 끝나지 않았을 수 있다. 그러면 timeout 이 원인 없는 "request canceled" 로
	// 기록돼 network error 로 분류된다(net/http setRequestCancel).
	sdk := &sdkcred.PodIdentityProvider{
		TokenFile:   p.tokenFile,
		APIEndpoint: p.endpoint,
		HTTPClient: &http.Client{Transport: &recordingTransport{
			next: next, ex: ex, deadline: time.Now().Add(timeout),
		}},
	}

	v, err := sdk.Retrieve()
	if err != nil {

		return sdkcred.Value{}, ex.classify(err)
	}

	return v, nil
}

// exchange 교환 요청 하나가 어떻게 끝났는지. recordingTransport 가 채운다. 리다이렉트를 따라갔다면 마지막 요청이다.
type exchange struct {
	sent    bool  // 요청을 보내려 했다. false 면 SDK 가 토큰 파일을 읽거나 요청을 만들다 실패했다
	sendErr error // 응답을 받지 못했다
	status  int   // 받은 응답의 상태 코드
	readErr error // 응답 바디를 읽다 실패했다(io.EOF 는 실패가 아니다)
}

// classify SDK 가 돌려준 실패(err, 로그용 원문)를 기록한 원인으로 분류한다. 요약은 고정된 문구다. 엔드포인트의 주소와
// 서버가 준 본문은 원문에만 있다.
//
// 일시적 실패는 같은 요청이 그대로 성공할 수 있고 원인이 알려진 일시적 원인일 때뿐이다(apierr 의 규칙). 엔드포인트가
// 답하지 않거나(apierr.Transport) 408, 429, 5xx 로 답한 것이다. 토큰 파일을 읽지 못한 것, 엔드포인트가 토큰을
// 거절한 것(그 밖의 4xx: ServiceAccount 가 Service Role 에 연결되지 않음 등), 200 인데 쓸 수 없는 응답은 고쳐야
// 풀리는 영구 실패다.
func (e *exchange) classify(err error) error {

	const prefix = "credential endpoint"

	switch {
	case !e.sent:
		return apierr.New("cannot read the Pod Identity token file or build the request "+
			"(NCLOUD_POD_IDENTITY_TOKEN_FILE, NCLOUD_POD_IDENTITY_API_ENDPOINT)", err)

	case e.sendErr != nil:
		cause := apierr.Transport(e.sendErr)

		return &apierr.Error{Msg: prefix + ": " + cause.Msg, Temporary: cause.Temporary, Err: err}

	// 상태 코드가 먼저다. 실패 응답의 본문은 SDK 가 문구에 붙이려고 읽을 뿐이라, 그걸 읽다 실패해도 서버의 답은 같다.
	case apierr.TemporaryStatus(e.status):
		return apierr.Temporary(prefix+" answered "+apierr.StatusMessage(e.status), err)

	case e.status != http.StatusOK:
		return apierr.New(prefix+" rejected the Pod Identity token ("+apierr.StatusMessage(e.status)+
			"); check that the ServiceAccount is linked to a Service Role", err)

	case e.readErr != nil:
		cause := apierr.Transport(e.readErr)

		return &apierr.Error{Msg: prefix + ": " + cause.Msg, Temporary: cause.Temporary, Err: err}

	default:
		return apierr.New(prefix+" returned a response without usable credentials", err)
	}
}

// recordingTransport 교환 요청의 결과를 exchange 에 기록한다. 응답 바디를 읽다 난 실패도 기록한다.
//
// 교환의 시간 제한(deadline)은 요청마다 context 로 건다. 리다이렉트를 따라가도 같은 시각이다. 시간이 다 되어 끝난
// 요청은 context 가 끝난 뒤에만 실패하므로, 그 원인(context.DeadlineExceeded)을 언제나 함께 기록할 수 있다.
type recordingTransport struct {
	next     http.RoundTripper
	ex       *exchange
	deadline time.Time
}

func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	*t.ex = exchange{sent: true}

	ctx, cancel := context.WithDeadline(req.Context(), t.deadline)
	req = req.WithContext(ctx)

	resp, err := t.next.RoundTrip(req)
	if err != nil {

		t.ex.sendErr = withContextCause(ctx, err)
		cancel()

		return nil, err
	}

	t.ex.status = resp.StatusCode
	resp.Body = &recordingBody{ReadCloser: resp.Body, ex: t.ex, ctx: ctx, cancel: cancel}

	return resp, nil
}

// withContextCause 요청이 실패한 원인. context 가 끝나 실패한 요청에 transport 가 원인 없는 문구("request
// canceled")만 돌려주어도, apierr.Transport 가 timeout 으로 분류할 수 있게 context 의 원인을 함께 남긴다.
func withContextCause(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {

		return errors.Join(err, ctxErr)
	}

	return err
}

// recordingBody 응답 바디. 읽다 난 실패를 기록하고, 닫히면 요청의 context 를 정리한다.
type recordingBody struct {
	io.ReadCloser
	ex     *exchange
	ctx    context.Context
	cancel context.CancelFunc
}

func (b *recordingBody) Read(p []byte) (int, error) {

	n, err := b.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {

		b.ex.readErr = withContextCause(b.ctx, err)
	}

	return n, err
}

func (b *recordingBody) Close() error {

	err := b.ReadCloser.Close()
	b.cancel()

	return err
}

// 컴파일 시 확인.
var (
	_ resetter         = (*FileProvider)(nil)
	_ sdkcred.Provider = (*FileProvider)(nil)
	_ sdkcred.Provider = (*podIdentityProvider)(nil)
)
