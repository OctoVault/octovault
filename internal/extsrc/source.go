package extsrc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Ref values.yaml 의 외부 소스 항목 하나. 공통 검증(type, name, 전용 필드)을 마친 값이다.
type Ref struct {
	// Key 대상 data 의 키.
	Key string

	// Name 외부 소스의 시크릿/파라미터 식별자. 앞뒤 공백을 뗀 값이며 비어 있지 않다.
	Name string

	// Stage NcpSecretManager 의 스테이지. FieldStage 를 받는 소스만 받으며, Spec.NormalizeStage 로 검사하고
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

// Clone 슬라이스(Data, VersionStages)까지 새로 만든 사본. 값을 캐시하는 provider 가 돌려줄 때마다 쓴다
// (ttlcache.WithClone). 그대로 넘기면 호출자가 고친 내용이 캐시와 다른 호출자에게 보인다.
func (v Value) Clone() Value {

	v.Data = bytes.Clone(v.Data)
	v.VersionStages = slices.Clone(v.VersionStages)

	return v
}

// Source 외부 소스 하나에서 값을 가져온다. jsonKey 추출은 하지 않는다(파이프라인이 jsonkey.Extract 로 한 번 한다).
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

	// Fields 이 소스가 받는 선택 필드. 여기 없는 필드를 쓴 항목은 조용히 무시하지 않고 잘못된 입력으로 거부한다
	// (예: Secrets Manager 항목의 withDecryption 은 아무 일도 하지 않는다).
	Fields []Field

	// NormalizeStage stage 를 검사하고 정규화한다. FieldStage 를 받으면 필요하다. 파이프라인이 조회와
	// middleware 보다 먼저 부르고, 에러는 잘못된 입력(InvalidData)으로 알린다.
	NormalizeStage func(stage string) (string, error)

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

// Field values.yaml 항목의 선택 필드 가운데 소스마다 받는지가 다른 것. 값은 values.yaml 의 필드 이름이다.
type Field string

const (
	FieldJSONKey        Field = "jsonKey"
	FieldStage          Field = "stage"
	FieldWithDecryption Field = "withDecryption"
)

// Accepts 이 소스가 f 를 받는지.
func (s Spec) Accepts(f Field) bool {
	return slices.Contains(s.Fields, f)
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
	case s.Accepts(FieldStage) && s.NormalizeStage == nil:
		return fmt.Errorf("extsrc: %s: FieldStage needs NormalizeStage", s.Provider)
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
