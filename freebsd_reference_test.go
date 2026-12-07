package main

import (
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/baseimage"
)

func TestReferenceFreeBSDPersonas(t *testing.T) {
	for _, tc := range []struct{ dist, host, arch string }{
		{"freebsd-amd64", "bilbo", "amd64"}, {"freebsd-arm64", "smaug", "arm64"},
	} {
		t.Run(tc.dist, func(t *testing.T) {
			if !isValidPersona(tc.dist) || baseimage.ForDist(tc.dist) == nil {
				t.Fatal("persona cannot load its base image")
			}
			p, err := buildTreePersona(tc.dist, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			info := p.Info()
			if info.Name != tc.dist || info.Hostname != tc.host || info.Arch != tc.arch {
				t.Fatalf("identity = %s %s %s", info.Name, info.Hostname, info.Arch)
			}
		})
	}
}
