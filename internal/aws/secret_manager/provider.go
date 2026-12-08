// Package awssm AWS Secrets Manager 에서 시크릿 값을 읽는다.
package awssm

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	sm "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/aws/awssource"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/ttlcache"
)

// New cfg(컨트롤러가 한 번 읽은 AWS 설정, Parameter Store 와 같은 것)와 캐시 설정으로 Secrets Manager 소스를
// 만든다. ref.Name 은 시크릿 이름이나 ARN 이고 캐시 키도 그것이다. VersionID 와 VersionStages 는 응답의 것이다.
func New(cfg aws.Config, cache ttlcache.Config) *awssource.Source {

	api := sm.NewFromConfig(awserr.WithCredentialErrors(cfg))

	return awssource.New(cache, awssource.API[*sm.GetSecretValueOutput]{
		Provider: extsrc.ProviderAwsSecretsManager,
		CacheKey: func(ref extsrc.Ref) string { return ref.Name },
		Call: func(ctx context.Context, ref extsrc.Ref) (*sm.GetSecretValueOutput, error) {
			return api.GetSecretValue(ctx, &sm.GetSecretValueInput{SecretId: aws.String(ref.Name)})
		},
		Describe: describe,
		Value:    value,
	})
}

func describe(ref extsrc.Ref, err error) string {
	switch {
	case errors.As(err, new(*types.ResourceNotFoundException)):
		return fmt.Sprintf("aws sm: secret %q not found", ref.Name)
	case errors.As(err, new(*types.DecryptionFailure)):
		return fmt.Sprintf("aws sm: decryption failure for %q", ref.Name)
	case errors.As(err, new(*types.InvalidRequestException)):
		return fmt.Sprintf("aws sm: invalid request for %q", ref.Name)
	default:
		return "aws sm: get secret value"
	}
}

func value(ref extsrc.Ref, out *sm.GetSecretValueOutput) (extsrc.Value, error) {

	v := extsrc.Value{VersionID: aws.ToString(out.VersionId), VersionStages: out.VersionStages}
	switch {
	case out.SecretString != nil:
		v.Data = []byte(*out.SecretString)
	case out.SecretBinary != nil:
		v.Data = out.SecretBinary
	default:
		return extsrc.Value{}, fmt.Errorf("aws sm: secret %q has neither SecretString nor SecretBinary", ref.Name)
	}

	return v, nil
}
