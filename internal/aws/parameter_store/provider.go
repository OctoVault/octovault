// Package awsps AWS Systems Manager Parameter Store 에서 파라미터 값을 읽는다.
package awsps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/aws/awssource"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/ttlcache"
)

// New cfg(컨트롤러가 한 번 읽은 AWS 설정, Secrets Manager 와 같은 것)와 캐시 설정으로 Parameter Store 소스를
// 만든다. ref.Name 은 파라미터 이름이나 ARN 이고, ref.WithDecryption 으로 SecureString 을 복호화할지 정한다.
// VersionID 는 파라미터 버전(정수)이다. 값이 바뀌었는지 판단하는 데 쓴다.
func New(cfg aws.Config, cache ttlcache.Config) *awssource.Source {

	api := ssm.NewFromConfig(awserr.WithCredentialErrors(cfg))

	return awssource.New(cache, awssource.API[*ssm.GetParameterOutput]{
		Provider: extsrc.ProviderAwsParameterStore,
		CacheKey: cacheKey,
		Call: func(ctx context.Context, ref extsrc.Ref) (*ssm.GetParameterOutput, error) {
			return api.GetParameter(ctx, &ssm.GetParameterInput{
				Name:           aws.String(ref.Name),
				WithDecryption: aws.Bool(ref.WithDecryption),
			})
		},
		Describe: describe,
		Value:    value,
	})
}

// cacheKey 복호화 여부에 따라 응답 값이 달라지므로(SecureString 은 암호문/평문) 캐시 키에 포함한다.
func cacheKey(ref extsrc.Ref) string {
	return fmt.Sprintf("%s\x00%t", ref.Name, ref.WithDecryption)
}

func describe(ref extsrc.Ref, err error) string {
	switch {
	case errors.As(err, new(*ssmtypes.ParameterNotFound)):
		return fmt.Sprintf("aws ssm: parameter %q not found", ref.Name)
	case errors.As(err, new(*ssmtypes.InvalidKeyId)):
		return fmt.Sprintf("aws ssm: invalid kms key for %q", ref.Name)
	default:
		return "aws ssm: get parameter"
	}
}

func value(ref extsrc.Ref, out *ssm.GetParameterOutput) (extsrc.Value, error) {
	if out.Parameter == nil || out.Parameter.Value == nil {

		return extsrc.Value{}, fmt.Errorf("aws ssm: parameter %q has no value", ref.Name)
	}

	return extsrc.Value{
		Data:      []byte(aws.ToString(out.Parameter.Value)),
		VersionID: versionID(out.Parameter),
	}, nil
}

// versionID 값의 버전. 보통은 파라미터 버전(정수)이다. Secrets Manager 참조(/aws/reference/secretsmanager/...)는
// 파라미터가 아니라 Parameter.Version 이 늘 0 이라, 그대로 쓰면 시크릿을 교체해도 status 의 버전(@0)이 바뀌지 않는다.
// 그 응답의 SourceResult 는 Secrets Manager 의 GetSecretValue 응답(JSON)이고, 그 VersionId 가 시크릿의 버전이다.
// SourceResult 에는 시크릿 값(SecretString)도 들어 있으므로 VersionId 만 읽고, 읽지 못해도 그 내용이나 파서의
// 에러(입력을 인용한다)를 어디에도 남기지 않고 파라미터 버전을 쓴다.
func versionID(p *ssmtypes.Parameter) string {
	if src := aws.ToString(p.SourceResult); src != "" {

		var ref struct {
			VersionID string `json:"VersionId"`
		}
		if json.Unmarshal([]byte(src), &ref) == nil && ref.VersionID != "" {

			return ref.VersionID
		}
	}

	return strconv.FormatInt(p.Version, 10)
}
