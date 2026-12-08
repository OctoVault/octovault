package awsps

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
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

	ttl := cache.TTL
	if ttl <= 0 {

		ttl = time.Minute
	}

	return &Provider{
		client: ssm.NewFromConfig(cfg),
		cache:  newCache(ttl, cache),
	}, nil
}

// newCache 조회 결과 캐시. 크기 한도와 eviction 지표를 여기서만 구성한다.
func newCache(ttl time.Duration, o CacheOptions) *ttlcache.Cache[cacheEntry] {

	opts := []ttlcache.Option[cacheEntry]{
		ttlcache.WithMaxEntries[cacheEntry](o.MaxEntries),
		ttlcache.WithEvictHook[cacheEntry](ovmetrics.CacheEvictHook(extsrc.ProviderAwsParameterStore)),
	}
	if o.Now != nil {

		opts = append(opts, ttlcache.WithClock[cacheEntry](o.Now))
	}

	return ttlcache.New(ttl, opts...)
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

	// 캐시가 가진 슬라이스를 그대로 넘기면 호출자가 고친 내용이 다음 호출자에게 그대로 보인다.
	return bytes.Clone(ent.value), ent.meta, nil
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
			return cacheEntry{}, fmt.Errorf("aws ssm: parameter %q not found", name)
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
