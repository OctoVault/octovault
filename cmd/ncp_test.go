package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/ncp/credentials"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestNewNcpSecretManager(t *testing.T) {

	dir := t.TempDir()
	akf := filepath.Join(dir, "ak")
	skf := filepath.Join(dir, "sk")
	require.NoError(t, os.WriteFile(akf, []byte("AK"), 0o600))
	require.NoError(t, os.WriteFile(skf, []byte("SK"), 0o600))

	cases := []struct {
		name       string
		env        map[string]string
		wantNil    bool
		wantSource credentials.Source
		wantErr    string
	}{
		{
			name:    "disabled by default even with keys",
			env:     map[string]string{"NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"},
			wantNil: true,
		},
		{name: "explicitly disabled", env: map[string]string{"NCP_SM_ENABLED": "false"}, wantNil: true},
		{
			name:    "enabled without credentials",
			env:     map[string]string{"NCP_SM_ENABLED": "true"},
			wantErr: credentials.ErrNotConfigured.Error(),
		},
		{
			name:       "env keys",
			env:        map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"},
			wantSource: credentials.SourceEnv,
		},
		{
			name: "key files",
			env: map[string]string{
				"NCP_SM_ENABLED": "1", "NCLOUD_ACCESS_KEY_ID_FILE": akf, "NCLOUD_SECRET_KEY_FILE": skf,
			},
			wantSource: credentials.SourceFile,
		},
		{
			name:       "server role opt-in",
			env:        map[string]string{"NCP_SM_ENABLED": "true", "NCP_USE_SERVER_ROLE": "true"},
			wantSource: credentials.SourceServerRole,
		},
	}
	for _, tc := range cases {

		cfg, err := config.Load(envMap(tc.env))
		require.NoError(t, err, tc.name)

		p, src, err := newNcpSecretManager(cfg.NCP, envMap(tc.env))
		// assert.Nil 은 nil 포인터를 담은 인터페이스도 nil 로 본다. 컨트롤러는 == nil 로 보므로 똑같이 본다.
		if tc.wantErr != "" {

			require.ErrorContains(t, err, tc.wantErr, tc.name)
			assert.True(t, p == nil, tc.name)
			continue
		}

		require.NoError(t, err, tc.name)
		if tc.wantNil {

			assert.True(t, p == nil, tc.name)
			continue
		}
		require.NotNil(t, p, tc.name)
		assert.Equal(t, tc.wantSource, src, tc.name)
		assert.IsType(t, &ncpsm.Provider{}, p, tc.name)
	}
}
