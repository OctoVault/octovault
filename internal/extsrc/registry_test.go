package extsrc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSpec(provider string, types ...string) Spec {
	return Spec{
		Provider:             provider,
		Types:                types,
		Reasons:              Reasons{NotConfigured: "NC", FetchFailed: "FF", JSONKeyFailed: "JK"},
		NotConfiguredMessage: func(string) string { return "not configured" },
		MissingNameMessage:   func(key string) string { return "item " + key + " has no name" },
		FetchSubject:         "test source",
		JSONKeySubject:       "test",
	}
}

func valueSource(v string) SourceProvider {
	return func() Source {
		return SourceFunc(func(context.Context, Ref) (Value, error) { return Value{Data: []byte(v)}, nil })
	}
}

func notConfigured() Source { return nil }

func TestRegistry_LookupByAnyTypeName(t *testing.T) {

	reg := NewRegistry()
	reg.Register(testSpec("A", "AType", "alias"), valueSource("a"))
	reg.Register(testSpec("B", "BType"), notConfigured)

	for _, typ := range []string{"AType", "atype", "  ALIAS "} {

		spec, src, ok := reg.Lookup(typ)
		require.True(t, ok, typ)
		assert.Equal(t, "A", spec.Provider, typ)
		v, err := src.Fetch(context.Background(), Ref{})
		require.NoError(t, err)
		assert.Equal(t, "a", string(v.Data))
	}

	spec, src, ok := reg.Lookup("btype")
	assert.True(t, ok)
	assert.Equal(t, "B", spec.Provider)
	assert.Nil(t, src, "a source registered without a provider is not configured")

	_, _, ok = reg.Lookup("unknown")
	assert.False(t, ok)
}

func TestRegistry_RejectsDuplicateAndIncompleteSpecs(t *testing.T) {

	reg := NewRegistry()
	reg.Register(testSpec("A", "x"), notConfigured)
	assert.Panics(t, func() { reg.Register(testSpec("B", " X "), notConfigured) }, "type names are compared case-insensitively")

	incomplete := testSpec("C", "c")
	incomplete.Reasons.JSONKeyFailed = ""
	assert.Panics(t, func() { reg.Register(incomplete, notConfigured) })

	noTypes := testSpec("D")
	assert.Panics(t, func() { reg.Register(noTypes, notConfigured) })

	stageWithoutNormalizer := testSpec("E", "e")
	stageWithoutNormalizer.StageSupported = true
	assert.Panics(t, func() { reg.Register(stageWithoutNormalizer, notConfigured) })

	assert.Panics(t, func() { reg.Register(testSpec("F", "f"), nil) })
}

// Source 는 Lookup 때 얻는다. 등록한 뒤 provider 가 설정되거나 바뀌어도 그대로 따른다.
func TestRegistry_SourceIsResolvedOnEveryLookup(t *testing.T) {

	var current Source
	reg := NewRegistry()
	reg.Register(testSpec("A", "a"), func() Source { return current })

	_, src, _ := reg.Lookup("a")
	assert.Nil(t, src)

	current = valueSource("later")()
	_, src, _ = reg.Lookup("a")
	require.NotNil(t, src, "a provider configured after registration is used")
	v, err := src.Fetch(context.Background(), Ref{})
	require.NoError(t, err)
	assert.Equal(t, "later", string(v.Data))
}

// middleware 는 조회 전에 끼어들 수 있어야 한다(예: OctoRepository 별 허용 목록). 만들 때 정하고 앞의 것이
// 바깥이며, 설정되지 않은 소스는 감싸지 않는다.
func TestRegistry_Middleware(t *testing.T) {

	called := false
	source := SourceFunc(func(context.Context, Ref) (Value, error) {

		called = true

		return Value{Data: []byte("v")}, nil
	})

	var order []string
	trace := func(name string) Middleware {
		return func(spec Spec, next Source) Source {
			return SourceFunc(func(ctx context.Context, ref Ref) (Value, error) {

				order = append(order, name+":"+spec.Provider)

				return next.Fetch(ctx, ref)
			})
		}
	}
	denied := errors.New("denied")
	deny := func(spec Spec, next Source) Source {
		return SourceFunc(func(ctx context.Context, ref Ref) (Value, error) {
			if ref.Name == "forbidden" {

				return Value{}, denied
			}

			return next.Fetch(ctx, ref)
		})
	}
	reg := NewRegistry(trace("outer"), trace("inner"), deny)
	reg.Register(testSpec("A", "a"), func() Source { return source })
	reg.Register(testSpec("B", "b"), notConfigured)

	_, src, _ := reg.Lookup("a")
	_, err := src.Fetch(context.Background(), Ref{Name: "forbidden"})
	require.ErrorIs(t, err, denied)
	assert.False(t, called, "a denied ref never reaches the provider")
	assert.Equal(t, []string{"outer:A", "inner:A"}, order)

	_, err = src.Fetch(context.Background(), Ref{Name: "ok"})
	require.NoError(t, err)
	assert.True(t, called)

	_, src, _ = reg.Lookup("b")
	assert.Nil(t, src)
}

func TestSpec_ExtractJSONKey(t *testing.T) {

	spec := testSpec("A", "a")
	got, err := spec.ExtractJSONKey([]byte(`{"db":{"password":"p"}}`), "db.password")
	require.NoError(t, err)
	assert.Equal(t, "p", string(got), "jsonkey.Extract is the default")

	spec.Extract = func([]byte, string) ([]byte, error) { return []byte("custom"), nil }
	got, err = spec.ExtractJSONKey(nil, "k")
	require.NoError(t, err)
	assert.Equal(t, "custom", string(got))
}

func TestDeniedError(t *testing.T) {

	var err error = &DeniedError{Reason: "NotAllowed", Message: "data item \"K\" is not allowed"}
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	assert.Equal(t, "NotAllowed", denied.Reason)
	assert.Equal(t, "data item \"K\" is not allowed", err.Error())
}
