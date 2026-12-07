package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 보안 설정은 플래그나 환경 변수 중 하나만 켜도 켜지고, 한쪽이 다른 쪽을 끄지 못한다.
// 잘못된 값은 조용히 꺼지지 않고 에러다.
func TestSecurityToggle(t *testing.T) {

	env := func(v string) func(string) string { return func(string) string { return v } }

	for _, tc := range []struct {
		flag bool
		env  string
		want bool
	}{
		{false, "", false}, {true, "", true}, {false, "true", true},
		{true, "false", true}, {false, "false", false}, {false, " TRUE ", true},
	} {
		got, err := securityToggle(tc.flag, env(tc.env), "K")
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, "flag=%v env=%q", tc.flag, tc.env)
	}

	_, err := securityToggle(true, env("yes"), "K")
	assert.Error(t, err, "a non-boolean value must not be read as off")
}

func TestPositiveIntEnv(t *testing.T) {

	const key = "OCTOVAULT_TEST_POSITIVE_INT"

	t.Setenv(key, "")
	n, ok := positiveIntEnv(os.Getenv, key, 7)
	assert.Equal(t, 7, n)
	assert.True(t, ok, "unset is not an error")

	for _, bad := range []string{"0", "-3", "lots", "2e+06"} {
		t.Setenv(key, bad)
		n, ok := positiveIntEnv(os.Getenv, key, 7)
		assert.Equal(t, 7, n, bad)
		assert.False(t, ok, "%q must be reported", bad)
	}

	t.Setenv(key, " 4096 ")
	n, ok = positiveIntEnv(os.Getenv, key, 7)
	assert.Equal(t, 4096, n)
	assert.True(t, ok)
}
