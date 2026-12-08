package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// schemaFingerprints SchemaRevision 에서의 CRD 스키마 지문(설명 문구를 뺀 spec.versions 의 sha256).
//
// 이 테스트가 실패하면 CRD 스키마가 바뀐 것이다. 옛 CRD 를 쓰는 클러스터에서 컨트롤러가 시작을 거부하도록
// SchemaRevision 을 1 올리고, 두 타입의 +kubebuilder:metadata:annotations 마커를 같은 값으로 고친 뒤
// make manifests helm-sync-crds 를 돌리고, 테스트가 알려주는 새 지문으로 아래 값을 바꾼다.
var schemaFingerprints = map[string]string{
	"octovault.it_octorepositories.yaml": "c4855370901cff24e743b5f9272a927ad0abf7dadb816bd1828ccaf09cc7fbcf",
	"octovault.it_octovaults.yaml":       "21c67c2c6fac055396807c4ef3645bd0de844f7067e7502e8359fabcbc5b2fa3",
}

func TestSchemaRevision(t *testing.T) {
	for file, want := range schemaFingerprints {

		b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", file))
		require.NoError(t, err)

		var crd map[string]any
		require.NoError(t, yaml.Unmarshal(b, &crd))

		meta, _ := crd["metadata"].(map[string]any)
		annotations, _ := meta["annotations"].(map[string]any)
		assert.Equal(t, strconv.Itoa(SchemaRevision), annotations[SchemaRevisionAnnotation],
			"%s: the +kubebuilder:metadata:annotations marker must carry SchemaRevision", file)

		spec, _ := crd["spec"].(map[string]any)
		assert.Equal(t, want, fingerprint(t, spec["versions"]),
			"%s: the CRD schema changed. Bump SchemaRevision and both markers, then update schemaFingerprints", file)
	}
}

// fingerprint description 을 뺀 값의 sha256. 문구만 고친 것은 스키마 변경이 아니다.
func fingerprint(t *testing.T, v any) string {

	t.Helper()
	b, err := json.Marshal(withoutDescriptions(v)) // map 키는 정렬되어 직렬화된다.
	require.NoError(t, err)

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

func withoutDescriptions(v any) any {
	switch x := v.(type) {
	case map[string]any:

		out := make(map[string]any, len(x))
		for k, e := range x {
			if k == "description" {

				continue
			}

			out[k] = withoutDescriptions(e)
		}

		return out
	case []any:

		out := make([]any, len(x))
		for i, e := range x {

			out[i] = withoutDescriptions(e)
		}

		return out
	}

	return v
}
