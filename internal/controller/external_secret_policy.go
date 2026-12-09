package controller

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/extsrc"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

// externalSecretPolicy OctoVault 하나를 동기화하는 동안 외부 시크릿 조회에 적용할 OctoRepository 의 정책.
//
// Registry 는 컨트롤러에 하나라서 OctoVault 마다 다른 정책은 context 로 넘긴다(withExternalSecretPolicy).
type externalSecretPolicy struct {
	// repo 정책을 가진 OctoRepository 이름. 메시지에만 쓴다.
	repo string

	// namespace 동기화하는 OctoVault 의 네임스페이스. 이 네임스페이스에 적용되는 항목만 본다.
	namespace string

	allowlist octovaultv1alpha1.ExternalSecretsAllowlist

	// requireList true 면 비어 있는 provider 목록은 아무것도 허용하지 않는다(--require-external-secret-allowlist).
	requireList bool
}

type externalSecretPolicyKey struct{}

// newExternalSecretPolicy namespace 의 OctoVault 가 orepo 로 하는 외부 시크릿 조회에 적용할 정책.
func newExternalSecretPolicy(orepo *octovaultv1alpha1.OctoRepository, namespace string,
	requireList bool) externalSecretPolicy {

	p := externalSecretPolicy{repo: orepo.Name, namespace: namespace, requireList: requireList}
	if orepo.Spec.ExternalSecrets != nil {

		p.allowlist = *orepo.Spec.ExternalSecrets
	}

	return p
}

// withExternalSecretPolicy ctx 로 하는 외부 시크릿 조회에 p 를 적용한다.
func withExternalSecretPolicy(ctx context.Context, p externalSecretPolicy) context.Context {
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

			return extsrc.Value{}, &extsrc.DeniedError{Reason: octovaultv1alpha1.ReasonExternalSecretNotAllowed,
				Message: fmt.Sprintf("data item %q: no OctoRepository policy to check the %s reference against",
					ref.Key, spec.Provider)}
		}
		if err := p.check(spec.Provider, ref); err != nil {

			return extsrc.Value{}, err
		}

		return next.Fetch(ctx, ref)
	})
}

// check ref.Name 이 provider 의 허용 목록에 맞는지. 맞지 않으면 *extsrc.DeniedError.
// 메시지에는 data 키, provider, 네임스페이스, OctoRepository 와 필드 이름만 넣는다. 허용 패턴은 넣지 않는다.
//
// 항목이 실제로 읽는 시크릿의 provider 와 이름으로 본다(policyTarget). Parameter Store 의 Secrets Manager 참조는
// Secrets Manager 시크릿이므로 awsSecretsManager 목록으로 본다.
//
// 목록이 비어 있지 않으면 OctoVault 의 네임스페이스에 적용되는 항목 가운데 패턴이 맞는 것이 있어야 한다.
// OctoRepository 를 함께 쓰는 다른 네임스페이스의 항목으로는 허용되지 않는다.
func (p externalSecretPolicy) check(provider string, ref extsrc.Ref) error {

	provider, name := policyTarget(provider, ref.Name)
	rules, field, known := p.rules(provider)
	if !known {

		// 허용 목록 필드가 없는 provider 는 허용 여부를 판단할 수 없으므로 막는다.
		return &extsrc.DeniedError{Reason: octovaultv1alpha1.ReasonExternalSecretNotAllowed,
			Message: fmt.Sprintf("data item %q: OctoRepository %q has no allowlist for %s", ref.Key, p.repo, provider)}
	}

	if len(rules) == 0 {
		if !p.requireList {

			return nil
		}

		return &extsrc.DeniedError{Reason: octovaultv1alpha1.ReasonExternalSecretNotAllowed,
			Message: fmt.Sprintf("data item %q: OctoRepository %q has no spec.externalSecrets.%s allowlist and the controller "+
				"requires one (--require-external-secret-allowlist)", ref.Key, p.repo, field)}
	}

	applies := false
	for _, rule := range rules {
		if !ruleAppliesTo(rule, p.namespace) {

			continue
		}

		applies = true
		if allowedBy(provider, rule.Pattern, name) {

			return nil
		}
	}

	if !applies {

		return &extsrc.DeniedError{Reason: octovaultv1alpha1.ReasonExternalSecretNotAllowed,
			Message: fmt.Sprintf("data item %q: OctoRepository %q has no spec.externalSecrets.%s entry for namespace %q",
				ref.Key, p.repo, field, p.namespace)}
	}

	msg := fmt.Sprintf("data item %q: the %s reference is not allowed for namespace %q by OctoRepository %q "+
		"(spec.externalSecrets.%s)",
		ref.Key, provider, p.namespace, p.repo, field)
	if isARN(name) {

		msg += "; an ARN is allowed only by a pattern that starts with \"arn:\""
	}

	return &extsrc.DeniedError{Reason: octovaultv1alpha1.ReasonExternalSecretNotAllowed, Message: msg}
}

// rules provider 의 허용 항목과 그 필드 이름(json). 이 컨트롤러가 모르는 provider 면 known 이 false 다.
func (p externalSecretPolicy) rules(provider string) (rules []octovaultv1alpha1.ExternalSecretRule,
	field string, known bool) {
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

// ruleAppliesTo rule 이 ns 의 OctoVault 에 적용되는지(namespaces 에 ns 나 "*" 가 있는지).
//
// CRD 가 빈 namespaces 를 거부하지만, 거부를 우회해 들어온 빈 목록은 어느 네임스페이스에도 적용하지 않는다.
func ruleAppliesTo(rule octovaultv1alpha1.ExternalSecretRule, ns string) bool {
	return namespaceAllowed(rule.Namespaces, ns, true)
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

	param, account := name, ""
	// arn:<partition>:ssm:<region>:<account>:parameter/<name>
	if a, err := arn.Parse(param); err == nil && strings.HasPrefix(a.Resource, "parameter/") {

		param = strings.TrimPrefix(a.Resource, "parameter")
		account = arn.ARN{Partition: a.Partition, Service: "secretsmanager", Region: a.Region, AccountID: a.AccountID,
			Resource: "secret"}.String()
	}

	if len(param) <= len(smReferencePrefix) || !strings.EqualFold(param[:len(smReferencePrefix)], smReferencePrefix) {

		return provider, name
	}

	// 파라미터 ARN 으로 쓴 참조는 그 ARN 의 계정과 리전에 있는 시크릿을 읽는다. 이름만 남기면 이름 패턴이 다른
	// 계정의 시크릿을 허용하게 되므로, 같은 계정과 리전의 Secrets Manager ARN 으로 바꿔 ARN 패턴으로만 허용한다.
	secret := param[len(smReferencePrefix):]
	if account != "" && !isARN(secret) {

		secret = account + ":" + secret
	}

	return extsrc.ProviderAwsSecretsManager, secret
}

// isARN name 이 ARN 인지. AWS 는 이름 자리에 ARN 도 받는다.
func isARN(name string) bool {
	return strings.HasPrefix(name, "arn:")
}

// allowedBy pattern 이 provider 의 name 을 허용하는지.
//
// "**" 하나는 모든 것을 일부러 허용하는 값이라 provider 와 name 의 형태(NCP ID, ARN)에 상관없이 가장 먼저 허용한다.
// 아래의 ID·ARN 규칙은 이름용 패턴이 뜻하지 않게 맞는 것을 막는 규칙이지, 모두 허용한 목록을 좁히는 규칙이 아니다.
//
// NCP 는 name 이 16자 이상이면 시크릿 ID 로 읽는다(ncpsm.IsSecretIDRef). ID 는 hex 라 이름용 패턴("d*", "cafe**")이
// 다른 팀 시크릿의 ID 와도 맞을 수 있으므로, ID 는 목록에 그대로 적힌 경우에만 허용한다.
//
// AWS 이름은 컨트롤러 자격증명의 계정과 리전에서 찾지만, ARN 은 다른 계정(리소스 정책으로 공유된 시크릿)도
// 가리킬 수 있다. 그래서 ARN 은 "arn:" 으로 시작하는 패턴으로만 허용한다(arnMatches). 이름 패턴이 ARN 원문에
// glob 으로 맞으면 "*" 하나가 "arn:aws:secretsmanager:...:999999999999:secret:db-AbCdEf" 같은 다른 계정의 ARN 과도
// 맞는다.
func allowedBy(provider, pattern, name string) bool {
	if pattern == "**" {

		return true
	}

	if provider == extsrc.ProviderNcpSecretManager && ncpsm.IsSecretIDRef(name) {

		return pattern == name
	}

	if isARN(name) || isARN(pattern) {

		return isARN(name) && isARN(pattern) && arnMatches(pattern, name)
	}

	return secretNameMatches(pattern, name)
}

// arnMatches ARN 패턴이 ARN 에 맞는지.
//
//   - "**" 로 끝나면 이름 패턴과 같다. 그 앞부분(글자 그대로)으로 시작하는 ARN 이 맞는다.
//   - 그 밖에는 ARN 의 필드(partition, service, region, account; aws/arn.Parse)를 각각 path.Match glob 으로,
//     나머지(resource, 예: "secret:team-a/db-AbCdEf")를 이름 패턴 규칙으로 맞춘다. 그래서 "*" 가 다른 필드나
//     "/" 를 넘지 않는다.
func arnMatches(pattern, name string) bool {
	if strings.HasSuffix(pattern, "**") {

		return secretNameMatches(pattern, name)
	}

	p, errP := arn.Parse(pattern)
	n, errN := arn.Parse(name)
	if errP != nil || errN != nil {

		return false
	}

	fields := [][2]string{{p.Partition, n.Partition}, {p.Service, n.Service}, {p.Region, n.Region},
		{p.AccountID, n.AccountID}}
	for _, f := range fields {
		if ok, err := path.Match(f[0], f[1]); err != nil || !ok {

			return false
		}
	}

	return secretNameMatches(p.Resource, n.Resource)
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
