package awssm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	sm "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/octovault/octovault/internal/aws/awserr"
)

type Meta struct {
	VersionID     string
	VersionStages []string
}

type Provider struct {
	client *sm.Client
	cache  *ttlcache.Cache[cacheEntry]
}

type cacheEntry struct {
	value []byte
	meta  Meta
}

// CacheOptions 조회 결과 캐시 설정.
type CacheOptions struct {
	// TTL 0 이하면 1분.
	TTL time.Duration

	// MaxEntries 0 이하면 ttlcache.DefaultMaxEntries.
	MaxEntries int

	// Now 만료 판단에 쓰는 시계. nil 이면 time.Now(테스트에서 시간을 직접 움직일 때 쓴다).
	Now func() time.Time
}

func New(ctx context.Context, region string, cache CacheOptions, optFns ...func(*config.LoadOptions) error) (*Provider, error) {

	var opts []func(*config.LoadOptions) error
	opts = append(opts, optFns...)

	if region != "" {

		opts = append(opts, config.WithRegion(region))
	}

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {

		return nil, fmt.Errorf("load aws config: %w", err)
	}

	return newProvider(sm.NewFromConfig(cfg), cache), nil
}

// newProvider client 와 캐시 설정으로 Provider 를 만든다. 캐시(크기 한도, eviction 지표)는
// 여기서만 구성하므로 테스트도 같은 경로를 탄다.
func newProvider(client *sm.Client, cache CacheOptions) *Provider {

	ttl := cache.TTL
	if ttl <= 0 {

		ttl = time.Minute
	}

	return &Provider{
		client: client,
		cache:  newCache(ttl, cache),
	}
}

// newCache 조회 결과 캐시. 크기 한도와 eviction 지표를 여기서만 구성한다.
func newCache(ttl time.Duration, o CacheOptions) *ttlcache.Cache[cacheEntry] {

	opts := []ttlcache.Option[cacheEntry]{
		ttlcache.WithMaxEntries[cacheEntry](o.MaxEntries),
		ttlcache.WithEvictHook[cacheEntry](ovmetrics.CacheEvictHook(extsrc.ProviderAwsSecretsManager)),
	}
	if o.Now != nil {

		opts = append(opts, ttlcache.WithClock[cacheEntry](o.Now))
	}

	return ttlcache.New(ttl, opts...)
}

func (p *Provider) GetSecret(ctx context.Context, name string) ([]byte, Meta, error) {

	if name == "" {

		return nil, Meta{}, errors.New("secret name required")
	}

	ent, err := p.cache.Get(ctx, name, func(ctx context.Context) (cacheEntry, error) {
		return p.fetch(ctx, name)
	})
	if err != nil {

		return nil, ent.meta, err
	}

	// 캐시가 가진 슬라이스를 그대로 넘기면 호출자가 고친 내용이 다음 호출자에게 그대로 보인다.
	return bytes.Clone(ent.value), ent.meta, nil
}

func (p *Provider) fetch(ctx context.Context, name string) (cacheEntry, error) {

	out, err := p.client.GetSecretValue(ctx, &sm.GetSecretValueInput{SecretId: aws.String(name)})
	if err != nil {

		var rnfe *types.ResourceNotFoundException
		var ne *types.DecryptionFailure
		var pe *types.InvalidRequestException
		switch {
		case errors.As(err, &rnfe):
			return cacheEntry{}, fmt.Errorf("aws sm: secret %q not found", name)
		case errors.As(err, &ne):
			return cacheEntry{}, fmt.Errorf("aws sm: decryption failure for %q: %w", name, awserr.Classify(err))
		case errors.As(err, &pe):
			return cacheEntry{}, fmt.Errorf("aws sm: invalid request for %q: %w", name, awserr.Classify(err))
		default:
			return cacheEntry{}, fmt.Errorf("aws sm: get secret value: %w", awserr.Classify(err))
		}
	}

	meta := Meta{
		VersionID:     aws.ToString(out.VersionId),
		VersionStages: out.VersionStages,
	}

	var val []byte
	if out.SecretString != nil {

		val = []byte(*out.SecretString)
	} else if out.SecretBinary != nil {

		val = out.SecretBinary
	} else {

		return cacheEntry{meta: meta}, fmt.Errorf("aws sm: secret %q has neither SecretString nor SecretBinary", name)
	}

	return cacheEntry{value: val, meta: meta}, nil
}
