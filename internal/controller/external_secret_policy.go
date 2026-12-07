package controller

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/extsrc"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// ReasonExternalSecretNotAllowed values.yaml 항목이 참조한 외부 시크릿이 OctoRepository 의
// spec.externalSecrets 허용 목록에 없다(또는 컨트롤러가 목록을 요구하는데 비어 있다). provider 는 부르지 않는다.
const ReasonExternalSecretNotAllowed = "ExternalSecretNotAllowed"

// externalSecretPolicy OctoVault 하나를 동기화하는 동안 외부 시크릿 조회에 적용할 OctoRepository 의 정책.
//
// Registry 는 컨트롤러에 하나라서 OctoRepository 마다 다른 정책은 context 로 넘긴다(withExternalSecretPolicy).
type externalSecretPolicy struct {
	// repo 정책을 가진 OctoRepository 이름. 메시지에만 쓴다.
	repo string

	allowlist octovaultv1alpha1.ExternalSecretsAllowlist

	// requireList true 면 비어 있는 provider 목록은 아무것도 허용하지 않는다(--require-external-secret-allowlist).
	requireList bool
}

type externalSecretPolicyKey struct{}

// withExternalSecretPolicy ctx 로 하는 외부 시크릿 조회에 orepo 의 허용 목록을 적용한다.
func withExternalSecretPolicy(ctx context.Context, orepo *octovaultv1alpha1.OctoRepository, requireList bool) context.Context {

	p := externalSecretPolicy{repo: orepo.Name, requireList: requireList}
	if orepo.Spec.ExternalSecrets != nil {

		p.allowlist = *orepo.Spec.ExternalSecrets
	}

	return context.WithValue(ctx, externalSecretPolicyKey{}, p)
}

// externalSecretAllowlist 조회 전에 OctoRepository 의 허용 목록을 확인하는 extsrc.Middleware.
//
// 정책이 context 에 없으면 거부한다(fail-closed). 정책을 넣지 않은 새 조회 경로가 생겨도 허용 목록을
// 건너뛰지 못하게 한다.
func externalSecretAllowlist(spec extsrc.Spec, next extsrc.Source) extsrc.Source {
	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		p, ok := ctx.Value(externalSecretPolicyKey{}).(externalSecretPolicy)
		if !ok {

			return extsrc.Value{}, &extsrc.DeniedError{Reason: ReasonExternalSecretNotAllowed,
				Message: fmt.Sprintf("data item %q: no OctoRepository policy to check the %s reference against", ref.Key, spec.Provider)}
		}
		if err := p.check(spec.Provider, ref); err != nil {

			return extsrc.Value{}, err
		}

		return next.Fetch(ctx, ref)
	})
}

// check ref.Name 이 provider 의 허용 목록에 맞는지. 맞지 않으면 *extsrc.DeniedError.
// 메시지에는 data 키, provider, OctoRepository 와 필드 이름만 넣는다. 허용 패턴은 넣지 않는다.
//
// 항목이 실제로 읽는 시크릿의 provider 와 이름으로 본다(policyTarget). Parameter Store 의 Secrets Manager 참조는
// Secrets Manager 시크릿이므로 awsSecretsManager 목록으로 본다.
func (p externalSecretPolicy) check(provider string, ref extsrc.Ref) error {

	provider, name := policyTarget(provider, ref.Name)
	patterns, field, known := p.patterns(provider)
	if !known {

		// 허용 목록 필드가 없는 provider 는 허용 여부를 판단할 수 없으므로 막는다.
		return &extsrc.DeniedError{Reason: ReasonExternalSecretNotAllowed,
			Message: fmt.Sprintf("data item %q: OctoRepository %q has no allowlist for %s", ref.Key, p.repo, provider)}
	}

	if len(patterns) == 0 {
		if !p.requireList {

			return nil
		}

		return &extsrc.DeniedError{Reason: ReasonExternalSecretNotAllowed,
			Message: fmt.Sprintf("data item %q: OctoRepository %q has no spec.externalSecrets.%s allowlist and the controller "+
				"requires one (--require-external-secret-allowlist)", ref.Key, p.repo, field)}
	}

	if slices.ContainsFunc(patterns, func(pattern string) bool { return allowedBy(provider, pattern, name) }) {

		return nil
	}

	return &extsrc.DeniedError{Reason: ReasonExternalSecretNotAllowed,
		Message: fmt.Sprintf("data item %q: the %s reference is not allowed by OctoRepository %q (spec.externalSecrets.%s)",
			ref.Key, provider, p.repo, field)}
}

// patterns provider 의 허용 패턴과 그 필드 이름(json). 이 컨트롤러가 모르는 provider 면 known 이 false 다.
func (p externalSecretPolicy) patterns(provider string) (patterns []string, field string, known bool) {
	switch provider {
	case extsrc.ProviderAwsSecretsManager:
		return p.allowlist.AwsSecretsManager, "awsSecretsManager", true
	case extsrc.ProviderAwsParameterStore:
		return p.allowlist.AwsParameterStore, "awsParameterStore", true
	case extsrc.ProviderNcpSecretManager:
		return p.allowlist.NcpSecretManager, "ncpSecretManager", true
	}

	return nil, "", false
}

// smReferencePrefix Parameter Store 로 Secrets Manager 시크릿을 읽는 예약 경로. 뒤에 secret-id 가 온다.
const smReferencePrefix = "/aws/reference/secretsmanager/"

// policyTarget 항목이 실제로 읽는 시크릿의 provider 와 이름.
//
// Parameter Store 의 /aws/reference/secretsmanager/<secret-id> 는 Secrets Manager 시크릿을 돌려준다. 이것을
// awsParameterStore 목록으로 보면 awsSecretsManager 목록을 우회해 다른 팀의 시크릿을 읽을 수 있다. 그래서
// Secrets Manager 의 secret-id 로 바꿔 본다. 파라미터 ARN(arn:<partition>:ssm:<region>:<account>:parameter/...)
// 으로 쓴 것도 같다. 예약 경로의 대소문자는 가리지 않는다(넓게 잡아도 막는 쪽이라 안전하다).
func policyTarget(provider, name string) (string, string) {
	if provider != extsrc.ProviderAwsParameterStore {

		return provider, name
	}

	param := name
	if strings.HasPrefix(param, "arn:") {
		if _, rest, ok := strings.Cut(param, ":parameter/"); ok {

			param = "/" + rest
		}
	}

	if len(param) > len(smReferencePrefix) && strings.EqualFold(param[:len(smReferencePrefix)], smReferencePrefix) {

		return extsrc.ProviderAwsSecretsManager, param[len(smReferencePrefix):]
	}

	return provider, name
}

// allowedBy pattern 이 provider 의 name 을 허용하는지.
//
// NCP 는 name 이 16자 이상이면 시크릿 ID 로 읽는다(ncpsm.IsSecretIDRef). ID 는 hex 라 이름용 패턴("d*", "cafe**")이
// 다른 팀 시크릿의 ID 와도 맞을 수 있으므로, ID 는 목록에 그대로 적힌 경우에만 허용한다.
func allowedBy(provider, pattern, name string) bool {
	if provider == extsrc.ProviderNcpSecretManager && ncpsm.IsSecretIDRef(name) {

		return pattern == name
	}

	return secretNameMatches(pattern, name)
}

// secretNameMatches name 이 pattern 에 맞는지. 대소문자를 구분한다.
//
//   - "**" 로 끝나면 그 앞부분으로 시작하는 모든 이름(앞부분은 글자 그대로 비교한다. "**" 만 있으면 전부).
//   - 그 밖에는 "/" 로 나눈 마디마다 path.Match glob 으로 맞춘다. 마디 수가 같아야 하므로 "*", "?", "[...]"
//     어느 것도 "/" 를 넘지 않는다(path.Match 의 문자 클래스는 그대로 쓰면 "/" 와도 맞는다).
//
// 잘못된 glob(닫히지 않은 "[" 등)이나 "**" 앞부분에 glob 문자가 있는 패턴은 아무것도 맞지 않는다.
// CRD 가 대부분 거부하지만, 거부를 우회해 들어온 값이 더 넓게 허용되면 안 된다.
func secretNameMatches(pattern, name string) bool {

	if prefix, ok := strings.CutSuffix(pattern, "**"); ok {

		return !strings.ContainsAny(prefix, `*?[\`) && strings.HasPrefix(name, prefix)
	}

	patternSegs := strings.Split(pattern, "/")
	nameSegs := strings.Split(name, "/")
	if len(patternSegs) != len(nameSegs) {

		return false
	}

	for i, seg := range patternSegs {
		if ok, err := path.Match(seg, nameSegs[i]); err != nil || !ok {

			return false
		}
	}

	return true
}
