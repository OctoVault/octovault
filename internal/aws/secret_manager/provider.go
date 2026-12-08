package awssm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/aws/aws-sdk-go-v2/aws"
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

// New cfg(컨트롤러가 한 번 읽은 AWS 설정, Parameter Store 와 같은 것)와 캐시 설정으로 Provider 를 만든다.
func New(cfg aws.Config, cache ttlcache.Config) *Provider {

	return &Provider{
		client: sm.NewFromConfig(awserr.WithCredentialErrors(cfg)),
		cache: ttlcache.NewFromConfig(cache,
			ttlcache.WithEvictHook[cacheEntry](ovmetrics.CacheEvictHook(extsrc.ProviderAwsSecretsManager)),
			ttlcache.WithClone(cacheEntry.clone)),
	}
}

// clone 캐시 밖으로 나가는 사본. 값과 VersionStages 는 슬라이스라 그대로 넘기면 호출자가 고친 내용이 캐시와 다른
// 호출자에게 보인다.
func (e cacheEntry) clone() cacheEntry {

	e.value = bytes.Clone(e.value)
	e.meta.VersionStages = slices.Clone(e.meta.VersionStages)

	return e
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

	return ent.value, ent.meta, nil
}

func (p *Provider) fetch(ctx context.Context, name string) (cacheEntry, error) {

	out, err := p.client.GetSecretValue(ctx, &sm.GetSecretValueInput{SecretId: aws.String(name)})
	if err != nil {

		var rnfe *types.ResourceNotFoundException
		var ne *types.DecryptionFailure
		var pe *types.InvalidRequestException
		switch {
		case errors.As(err, &rnfe):
			return cacheEntry{}, fmt.Errorf("aws sm: secret %q not found: %w", name, awserr.Classify(err))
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
