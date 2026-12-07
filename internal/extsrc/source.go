package extsrc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/octovault/octovault/internal/extsrc/jsonkey"
)

// Ref values.yaml 의 외부 소스 항목 하나. 공통 검증(type, name, 전용 필드)을 마친 값이다.
type Ref struct {
	// Key 대상 data 의 키.
	Key string

	// Name 외부 소스의 시크릿/파라미터 식별자. 앞뒤 공백을 뗀 값이며 비어 있지 않다.
	Name string

	// Stage NcpSecretManager 의 스테이지. Spec.StageSupported 인 소스만 받으며, Spec.NormalizeStage 로 검사하고
	// 정규화한 값이다. middleware 도 이 값을 본다.
	Stage string

	// WithDecryption AwsParameterStore 의 복호화 여부.
	WithDecryption bool
}

// Value 외부 소스에서 가져온 값과, status.externalRefs 에 남길 버전 정보.
type Value struct {
	Data          []byte
	VersionID     string
	VersionStages []string
}

// Source 외부 소스 하나에서 값을 가져온다. jsonKey 추출은 하지 않는다(파이프라인이 Spec.Extract 로 한 번 한다).
type Source interface {
	Fetch(ctx context.Context, ref Ref) (Value, error)
}

// SourceFunc 함수를 Source 로 쓴다.
type SourceFunc func(ctx context.Context, ref Ref) (Value, error)

// Fetch f 를 호출한다.
func (f SourceFunc) Fetch(ctx context.Context, ref Ref) (Value, error) {
	return f(ctx, ref)
}

// DeniedError middleware 가 정책으로 ref 를 거부했다(예: OctoRepository 별 허용 목록). provider 를 부르지
// 않았으므로 조회 실패가 아니다. 파이프라인은 Reason 과 Message 를 그대로 status 로 낸다. Message 에는
// 정책 내용(허용 패턴 등)을 넣지 않는다. status 는 values.yaml 작성자보다 넓게 읽힐 수 있다.
//
// middleware 가 다른 에러를 돌려주면 그 provider 의 조회 실패(Reasons.FetchFailed)로 나간다.
type DeniedError struct {
	Reason  string
	Message string
}

func (e *DeniedError) Error() string { return e.Message }

// Reasons 실패 단계별 status Ready 조건 reason. 공개 API 이므로 provider 마다 이전 값을 그대로 쓴다.
type Reasons struct {
	// NotConfigured 컨트롤러에 provider 가 설정되지 않았다.
	NotConfigured string

	// FetchFailed 값을 가져오지 못했다.
	FetchFailed string

	// JSONKeyFailed jsonKey 로 값을 꺼내지 못했다.
	JSONKeyFailed string
}

// Spec 외부 소스 타입 하나의 고정된 설명. 파이프라인은 provider 마다 다른 것을 여기서만 읽는다.
type Spec struct {
	// Provider status.externalRefs[].provider 와 지표 provider 라벨 값(Provider* 상수).
	Provider string

	// Types 이 소스를 고르는 values.yaml data.type 이름들. 대소문자와 앞뒤 공백은 보지 않는다.
	Types []string

	// StageSupported stage 필드를 받는지.
	StageSupported bool

	// NormalizeStage stage 를 검사하고 정규화한다. StageSupported 이면 필요하다. 파이프라인이 조회와
	// middleware 보다 먼저 부르고, 에러는 잘못된 입력(InvalidData)으로 알린다.
	NormalizeStage func(stage string) (string, error)

	// Extract jsonKey 로 값을 꺼낸다. nil 이면 jsonkey.Extract.
	Extract func(value []byte, jsonKey string) ([]byte, error)

	Reasons Reasons

	// NotConfiguredMessage provider 가 설정되지 않았을 때의 메시지. key 는 data 키다.
	NotConfiguredMessage func(key string) string

	// MissingNameMessage name 이 비었을 때의 메시지. key 는 data 키다.
	MissingNameMessage func(key string) string

	// FetchSubject 조회 실패 메시지 "failed to fetch from <FetchSubject> %q: %v" 의 대상 이름.
	FetchSubject string

	// JSONKeySubject jsonKey 실패 메시지 "<JSONKeySubject> %q jsonKey=%q: %v" 의 대상 이름.
	JSONKeySubject string
}

// ExtractJSONKey s.Extract 가 있으면 그것으로, 없으면 jsonkey.Extract 로 꺼낸다.
func (s Spec) ExtractJSONKey(value []byte, jsonKey string) ([]byte, error) {
	if s.Extract != nil {

		return s.Extract(value, jsonKey)
	}

	return jsonkey.Extract(value, jsonKey)
}

func (s *Spec) validate() error {
	switch {
	case s.Provider == "":
		return errors.New("extsrc: spec without Provider")
	case len(s.Types) == 0:
		return fmt.Errorf("extsrc: %s: no Types", s.Provider)
	case s.Reasons.NotConfigured == "" || s.Reasons.FetchFailed == "" || s.Reasons.JSONKeyFailed == "":
		return fmt.Errorf("extsrc: %s: every reason is required", s.Provider)
	case s.NotConfiguredMessage == nil || s.MissingNameMessage == nil || s.FetchSubject == "" || s.JSONKeySubject == "":
		return fmt.Errorf("extsrc: %s: every message is required", s.Provider)
	case s.StageSupported && s.NormalizeStage == nil:
		return fmt.Errorf("extsrc: %s: StageSupported needs NormalizeStage", s.Provider)
	}

	for _, t := range s.Types {
		if normalizeType(t) == "" {

			return fmt.Errorf("extsrc: %s: empty type name", s.Provider)
		}
	}

	return nil
}

func normalizeType(typ string) string {
	return strings.ToLower(strings.TrimSpace(typ))
}
