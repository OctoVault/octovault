package github

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// GitHub 저장소 좌표의 형식. CRD 의 kubebuilder 패턴도 같은 규칙이어야 한다(cmd 의 CRD 패턴 테스트가 비교한다).
//
// owner 는 "." 로 시작할 수 없고 39자 이하다(GitHub 과 GHES 의 사용자, 조직 이름 상한). 저장소 이름은 ".github" 처럼 "." 로 시작할 수 있지만 "." 와 ".." 는 아니다.
// 둘 다 URL 경로 세그먼트로 들어가므로, 세그먼트로 해석되는 "." 와 ".." 를 받으면 다른 엔드포인트를 가리킨다.
const (
	OwnerNamePattern      = `[A-Za-z0-9_-][A-Za-z0-9_.-]{0,38}`
	RepositoryNamePattern = `([A-Za-z0-9_-][A-Za-z0-9_.-]*|\.[A-Za-z0-9_-][A-Za-z0-9_.-]*|\.\.[A-Za-z0-9_.-]+)`

	// OrganizationHost OctoRepository.spec.organization 의 접두사.
	OrganizationHost = "github.com/"
)

var (
	ownerNameRE      = regexp.MustCompile("^" + OwnerNamePattern + "$")
	repositoryNameRE = regexp.MustCompile("^" + RepositoryNamePattern + "$")

	// ErrInvalidReference 사용자가 적은 organization, repository, path 가 형식에 맞지 않는다.
	ErrInvalidReference = errors.New("invalid repository reference")
)

// OwnerMismatchError repository 에 적은 owner 가 OctoRepository 의 organization 과 다르다.
type OwnerMismatchError struct {
	RepositoryOwner string
	Organization    string
}

func (e *OwnerMismatchError) Error() string {

	return fmt.Sprintf("repository owner %q does not match organization %q", e.RepositoryOwner, e.Organization)
}

// ContentSpec 사용자가 CR 에 적은 그대로의 값. ParseContentRef 로 검증해 ContentRef 를 얻는다.
type ContentSpec struct {
	Organization string // "github.com/<owner>"
	Repository   string // "<repo>" 또는 "<owner>/<repo>"
	Path         string // 저장소 안의 파일 경로. 앞의 "/" 하나는 무시한다.
	Ref          string // 브랜치, 태그, 커밋. 비우면 Fetcher 의 기본 ref.
}

// ContentRef 검증을 마친 파일 좌표. ParseContentRef 로만 만들 수 있다.
//
// GitHub 은 요청 경로의 "." 와 ".." 세그먼트를 정규화한다(/repos/a/b/contents/../../../c/d/contents/f 는
// c/d 의 f 를 돌려준다). 그래서 이 값은 owner 확인과 URL 조립이 같은 검증된 값을 쓰게 하는 경계다.
// 필드를 내보내지 않으므로 검증을 거치지 않은 값으로 요청을 만들 수 없다.
type ContentRef struct {
	owner string
	repo  string
	path  string
	ref   string
}

func (r ContentRef) Owner() string { return r.owner }

func (r ContentRef) Repo() string { return r.repo }

func (r ContentRef) Path() string { return r.path }

func (r ContentRef) Ref() string { return r.ref }

// valid 영값(ParseContentRef 를 거치지 않은 값)이 아닌지.
func (r ContentRef) valid() bool {

	return r.owner != "" && r.repo != "" && r.path != ""
}

// ParseOwner "github.com/<owner>" 에서 owner 를 꺼낸다.
func ParseOwner(organization string) (string, error) {

	org := strings.TrimSpace(organization)

	owner, ok := strings.CutPrefix(org, OrganizationHost)
	if !ok || !ownerNameRE.MatchString(owner) {

		return "", fmt.Errorf("%w: organization must be in the format %s<owner>, got %q", ErrInvalidReference,
			OrganizationHost, org)
	}

	return owner, nil
}

// ParseContentRef 사용자가 적은 값을 검증해 ContentRef 를 만든다.
//
// repository 에 owner 를 적었으면 organization 의 owner 와 같아야 한다(대소문자 무시, GitHub 과 같음).
// 다르면 *OwnerMismatchError 를 돌려준다.
func ParseContentRef(spec ContentSpec) (ContentRef, error) {

	owner, err := ParseOwner(spec.Organization)
	if err != nil {

		return ContentRef{}, err
	}

	repo, err := parseRepository(owner, spec.Repository)
	if err != nil {

		return ContentRef{}, err
	}

	fp, err := ParseFilePath(spec.Path)
	if err != nil {

		return ContentRef{}, err
	}

	return ContentRef{owner: owner, repo: repo, path: fp, ref: strings.TrimSpace(spec.Ref)}, nil
}

func parseRepository(owner, repository string) (string, error) {

	repo := strings.TrimSpace(repository)

	if repoOwner, name, found := strings.Cut(repo, "/"); found {
		if !ownerNameRE.MatchString(repoOwner) {

			return "", fmt.Errorf("%w: repository must be <repo> or <owner>/<repo>, got %q", ErrInvalidReference, repository)
		}

		if !strings.EqualFold(repoOwner, owner) {

			return "", &OwnerMismatchError{RepositoryOwner: repoOwner, Organization: owner}
		}

		repo = name
	}

	if !repositoryNameRE.MatchString(repo) {

		return "", fmt.Errorf("%w: repository must be <repo> or <owner>/<repo>, got %q", ErrInvalidReference, repository)
	}

	return repo, nil
}

// ParseFilePath 저장소 안의 파일 경로를 검증한다. 앞의 "/" 하나는 떼고, 빈 세그먼트("a//b", 끝의 "/")와
// "." 와 ".." 세그먼트를 거부한다. 세그먼트는 요청 때 url.PathEscape 로 이스케이프되므로 "%2e%2e" 나 "..;"
// 같은 변형은 서버에 리터럴로 전달되고 정규화되지 않는다.
func ParseFilePath(p string) (string, error) {

	fp := strings.TrimPrefix(p, "/")
	if fp == "" {

		return "", fmt.Errorf("%w: path is empty", ErrInvalidReference)
	}

	for seg := range strings.SplitSeq(fp, "/") {
		if seg == "" || seg == "." || seg == ".." {

			return "", fmt.Errorf("%w: path must not contain empty, '.' or '..' segments, got %q", ErrInvalidReference, p)
		}
	}

	return fp, nil
}
