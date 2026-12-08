package controller

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
	"k8s.io/apimachinery/pkg/util/validation"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// values.yaml 모델
// ConfigMap/Secret 공용: metadata.type
// ConfigMap: spec.data[].{key.value}
// Secret: spec.data[].{key,type,value,name}
//
// yaml.v3 로 YAML 을 그대로 푼다(decodeValues). 키 이름은 태그와 대소문자까지 같아야 한다.
//
// 중첩 타입에 이름을 붙인 것은 모르는 키 에러 메시지에 타입 이름이 나오기 때문이다(익명 구조체면 필드 정의가
// 통째로 찍힌다).
type valuesDoc struct {
	Metadata valuesMetadata `yaml:"metadata"`
	Spec     valuesSpec     `yaml:"spec"`
}

// valuesMetadata values.yaml 의 metadata.
type valuesMetadata struct {
	Type        string            `yaml:"type"`
	Annotations map[string]string `yaml:"annotations"`
	Labels      map[string]string `yaml:"labels"`
}

// valuesSpec values.yaml 의 spec.
type valuesSpec struct {
	Data []valuesItem `yaml:"data"`
}

// valuesItem values.yaml 의 spec.data 항목 하나.
type valuesItem struct {
	Key     string `yaml:"key"`
	Value   string `yaml:"value"`   // Text일 때 사용
	Type    string `yaml:"type"`    // "Text" | "AwsSecretManager" | "AwsParameterStore" | "NcpSecretManager"
	Name    string `yaml:"name"`    // 외부 소스의 시크릿/파라미터 식별자(NCP 는 시크릿 이름 또는 ID)
	JSONKey string `yaml:"jsonKey"` // 값이 JSON 일 때 꺼낼 키

	// WithDecryption AwsParameterStore 의 복호화 여부. 생략하면 true 로 본다
	// (이전 버전은 항상 복호화했으므로 기존 values.yaml 의 동작을 바꾸지 않는다).
	WithDecryption *bool `yaml:"withDecryption"`

	// Stage NcpSecretManager 의 스테이지(active | previous | pending). 생략하면 active.
	Stage string `yaml:"stage"`
}

func (r *OctoVaultReconciler) validate(valuesYAML, schemaJSON []byte) *syncFailure {
	if r.Validator == nil {

		return nil
	}

	if err := r.Validator.Validate(valuesYAML, schemaJSON); err != nil {

		return &syncFailure{reason: octovaultv1alpha1.ReasonValidateFailed, msg: fmt.Sprintf("failed to validate values: %v", err)}
	}

	return nil
}

// parseValues values.yaml 을 풀고 검사한다. metadata.type 은 여기서 한 번 targetKind 로 바꾸므로, 그 뒤로는
// 검사하지 않은 문자열로 종류를 찾는 곳이 없다.
func parseValues(valuesYAML []byte) (valuesDoc, targetKind, *syncFailure) {

	doc, err := decodeValues(valuesYAML)
	if err != nil {

		return doc, nil, &syncFailure{reason: octovaultv1alpha1.ReasonParseFailed, msg: fmt.Sprintf("yaml parse failed: %v", err)}
	}

	kind := targetKindOf(strings.TrimSpace(doc.Metadata.Type))
	if kind == nil {

		return doc, nil, &syncFailure{reason: octovaultv1alpha1.ReasonInvalidType, msg: "metadata.type must be 'ConfigMap' or 'Secret'"}
	}

	if f := validateDataKeys(doc.Spec.Data); f != nil {

		return doc, nil, f
	}

	return doc, kind, nil
}

// validateDataKeys data 항목의 키가 대상(ConfigMap/Secret)에 쓸 수 있는 키인지 본다. 키는 앞뒤 공백을 뗀
// 값으로 본다(대상에 쓰는 키와 같은 기준).
//   - 비어 있거나 API 서버가 받지 않는 키(공백, '/' 등)는 values.yaml 을 고치기 전까지 apply 가 같은 이유로
//     실패한다.
//   - 겹치는 키를 받으면 뒤 항목이 앞 항목을 조용히 덮어쓰는데, status.externalRefs 에는 둘 다 남아 실제
//     값과 어긋난다.
//
// 문서 모양 검사이므로 parseValues 에서 한다. 그래서 외부 소스 조회나 다른 검사보다 먼저 실패한다.
func validateDataKeys(items []valuesItem) *syncFailure {

	firstIdx := make(map[string]int, len(items))
	for i, it := range items {

		k := strings.TrimSpace(it.Key)
		if k == "" {

			return &syncFailure{reason: octovaultv1alpha1.ReasonInvalidData, msg: fmt.Sprintf("data[%d].key must be non-empty", i)}
		}
		if errs := validation.IsConfigMapKey(k); len(errs) > 0 {

			return &syncFailure{reason: octovaultv1alpha1.ReasonInvalidData, msg: fmt.Sprintf("data[%d].key %q is not a valid key: %s", i, k, strings.Join(errs, "; "))}
		}
		if j, dup := firstIdx[k]; dup {

			return &syncFailure{reason: octovaultv1alpha1.ReasonInvalidData, msg: fmt.Sprintf("duplicate data.key %q: data[%d].key %q and data[%d].key %q", k, j, items[j].Key, i, it.Key)}
		}
		firstIdx[k] = i
	}

	return nil
}

// decodeValues values.yaml 을 푼다. 쓴 것과 다른 값이 조용히 동기화되지 않도록 다음은 에러다.
//   - 모르는 키(오타, 지원하지 않는 필드)와 같은 매핑 안의 중복 키. 병합 키(<<)로 가져온 키를 다시 쓰는 것은
//     덮어쓰기라 허용한다.
//   - 내용이 있는 문서(---로 나뉜)가 둘 이상. 하나만 쓰므로 나머지가 버려진다. 빈 문서는 앞뒤 어디에 있어도 된다.
//
// sigs.k8s.io/yaml 을 쓰지 않는 이유: YAML 1.1 로 읽어 JSON 으로 바꾸므로 따옴표 없는 n/on/yes 가 bool 이 되어
// 문자열 필드에 "false"/"true" 로 들어가고, encoding/json 이 키 대소문자를 가리지 않아 jsonKey 와 jsonkey 가
// 함께 있으면 하나가 조용히 버려진다.
func decodeValues(valuesYAML []byte) (valuesDoc, error) {

	var doc valuesDoc
	idx, err := contentDocumentIndex(valuesYAML)
	if err != nil || idx < 0 {

		// idx < 0: 빈 파일. metadata.type 이 없으므로 parseValues 가 InvalidType 으로 알린다.
		return doc, err
	}

	// 내용이 있는 문서까지 차례로 읽는다. 앞의 빈 문서는 0 값으로 풀리고 버려진다.
	dec := yaml.NewDecoder(bytes.NewReader(valuesYAML))
	dec.KnownFields(true)
	for range idx + 1 {
		doc = valuesDoc{}
		if err := dec.Decode(&doc); err != nil {

			return valuesDoc{}, err
		}
	}

	return doc, nil
}

// contentDocumentIndex 내용이 있는 문서의 순번(0부터). 없으면 -1, 둘 이상이면 에러.
func contentDocumentIndex(valuesYAML []byte) (int, error) {

	dec := yaml.NewDecoder(bytes.NewReader(valuesYAML))
	found, count := -1, 0
	for i := 0; ; i++ {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {

			break
		}
		if err != nil {

			return -1, err
		}
		if isEmptyDocument(&n) {

			continue
		}

		count++
		if found < 0 {

			found = i
		}
	}
	if count > 1 {

		return -1, fmt.Errorf("values.yaml must contain a single YAML document; found %d documents with content", count)
	}

	return found, nil
}

// isEmptyDocument 끝에 붙은 --- 처럼 내용이 없는(null) 문서인지.
func isEmptyDocument(n *yaml.Node) bool {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {

		n = n.Content[0]
	}

	return n.Kind == 0 || (n.Kind == yaml.ScalarNode && n.Tag == "!!null")
}
