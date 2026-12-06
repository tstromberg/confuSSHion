// Package rhapsody implements the Rhapsody workstation personality.
package rhapsody

import (
	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Config sets the hostname, network, and local role.
type Config = workstation.Config

// Env exposes the release-specific workstation and its VFS.
type Env struct{ *workstation.Env }

// New creates an isolated, lived-in installation of this operating system.
func New(nodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	profile := workstation.Rhapsody()
	e, err := workstation.New(nodes, cfg, &profile)
	if err != nil {
		return nil, err
	}
	return &Env{Env: e}, nil
}
