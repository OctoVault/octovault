package main

import (
	"flag"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 명령줄에 준 --max-workers 가 MAX_WORKERS 보다, MAX_WORKERS 가 플래그 기본값보다 앞선다.
func TestWorkers(t *testing.T) {

	cases := []struct {
		name      string
		env       int
		args      []string
		want      int
		wantError string
	}{
		{name: "default", want: 1},
		{name: "env", env: 4, want: 4},
		{name: "flag", args: []string{"--max-workers=3"}, want: 3},
		{name: "given flag wins over env", env: 4, args: []string{"--max-workers=2"}, want: 2},
		{name: "given flag equal to the default still wins", env: 4, args: []string{"--max-workers=1"}, want: 1},
		{name: "zero flag", args: []string{"--max-workers=0"}, wantError: "--max-workers=0"},
		{name: "negative flag", env: 4, args: []string{"--max-workers=-3"}, wantError: "--max-workers=-3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			n := fs.Int("max-workers", 1, "")
			require.NoError(t, fs.Parse(tc.args))

			got, err := workers(tc.env, *n, isFlagSet(fs, "max-workers"))
			if tc.wantError != "" {

				assert.ErrorContains(t, err, tc.wantError)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
