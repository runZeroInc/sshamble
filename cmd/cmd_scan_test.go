package cmd

import (
	"maps"
	"testing"
)

func TestSelectChecks(t *testing.T) {
	tests := []struct {
		name       string
		checks     string
		categories string
		want       map[string]struct{}
	}{
		{
			name:       "category filters checks",
			checks:     "password-any,pubkey-any,unknown",
			categories: "password",
			want:       map[string]struct{}{checkPasswordAny: {}},
		},
		{
			name:       "checks filter categories",
			checks:     " PASSWORD-ANY , userenum-none-timing ",
			categories: " PASSWORD, USERENUM, pubkey ",
			want:       map[string]struct{}{checkPasswordAny: {}, checkUserAuthNoneTiming: {}},
		},
		{
			name:       "no matching checks",
			checks:     "password-any,unknown",
			categories: "pubkey",
			want:       map[string]struct{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := &ScanConfig{}
			conf.selectChecks(tt.checks, tt.categories)
			if !maps.Equal(conf.EnabledChecks, tt.want) {
				t.Errorf("selected checks = %v, want %v", conf.EnabledChecks, tt.want)
			}
		})
	}
}
