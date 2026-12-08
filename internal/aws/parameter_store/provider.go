package awsps

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/octovault/octovault/internal/aws/awserr"
)

// Meta 파라미터 버전. 값이 바뀌었는지 판단하는 데 쓴다.
type Meta struct {
	Version int64
}

type Provider struct {
	client *ssm.Client
	cache  *ttlcache.Cache[cacheEntry]
}

type cacheEntry struct {
	value []byte
	meta  Meta
}

// New cfg(컨트롤러가 한 번 읽은 AWS 설정, Secrets Manager 와 같은 것)와 캐시 설정으로 Provider 를 만든다.
func New(cfg aws.Config, cache ttlcache.Config) *Provider {

	return &Provider{
		client: ssm.NewFromConfig(awserr.WithCredentialErrors(cfg)),
		cache: ttlcache.NewFromConfig(cache,
			ttlcache.WithEvictHook[cacheEntry](ovmetrics.CacheEvictHook(extsrc.ProviderAwsParameterStore)),
			// 값은 슬라이스라 그대로 넘기면 호출자가 고친 내용이 캐시와 다른 호출자에게 보인다.
			ttlcache.WithClone(func(e cacheEntry) cacheEntry { e.value = bytes.Clone(e.value); return e })),
	}
}

func (p *Provider) GetParameter(ctx context.Context, name string, withDecryption bool) ([]byte, Meta, error) {

	if strings.TrimSpace(name) == "" {
		return nil, Meta{}, errors.New("parameter name required")
	}

	// 복호화 여부에 따라 응답 값이 달라지므로(SecureString 은 암호문/평문) 캐시 키에 포함한다.
	ent, err := p.cache.Get(ctx, cacheKey(name, withDecryption), func(ctx context.Context) (cacheEntry, error) {
		return p.fetch(ctx, name, withDecryption)
	})
	if err != nil {

		return nil, Meta{}, err
	}

	return ent.value, ent.meta, nil
}

func (p *Provider) fetch(ctx context.Context, name string, withDecryption bool) (cacheEntry, error) {

	// SSM 호출
	out, err := p.client.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           aws.String(name),
		WithDecryption: aws.Bool(withDecryption),
	})

	if err != nil {

		var nf *ssmtypes.ParameterNotFound
		var iae *ssmtypes.InvalidKeyId

		switch {
		case errors.As(err, &nf):
			return cacheEntry{}, fmt.Errorf("aws ssm: parameter %q not found: %w", name, awserr.Classify(err))
		case errors.As(err, &iae):
			return cacheEntry{}, fmt.Errorf("aws ssm: invalid kms key for %q: %w", name, awserr.Classify(err))
		default:
			return cacheEntry{}, fmt.Errorf("aws ssm: get parameter: %w", awserr.Classify(err))
		}
	}

	if out.Parameter == nil || out.Parameter.Value == nil {

		return cacheEntry{}, fmt.Errorf("aws ssm: parameter %q has no value", name)
	}

	meta := Meta{Version: out.Parameter.Version}

	return cacheEntry{value: []byte(aws.ToString(out.Parameter.Value)), meta: meta}, nil
}

func cacheKey(name string, withDecryption bool) string {
	return fmt.Sprintf("%s\x00%t", name, withDecryption)
}
