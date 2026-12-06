package credentials

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	sdkcred "github.com/NaverCloudPlatform/ncloud-sdk-go-v2/ncloud/credentials"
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

// 컴파일 시 확인.
var (
	_ resetter         = (*FileProvider)(nil)
	_ sdkcred.Provider = (*FileProvider)(nil)
)
