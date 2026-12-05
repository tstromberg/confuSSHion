// Package env defines the shared interface for VFS-backed honeypot OS
// personalities (such as Solaris 11.2 SPARC and Debian 13 RISC-V).
package env

import (
	"context"
	"io"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// User describes a local account parsed from /etc/passwd.
type User struct {
	Name  string
	Group string
	GECOS string
	Home  string
	Shell string
	UID   int
	GID   int
}

// Info holds immutable identity metadata and base filesystem for an OS persona.
type Info struct {
	Base            *vfs.Base
	Name            string // canonical short name, e.g. "solaris11", "debian-riscv"
	OSDisplayName   string // e.g. "Oracle Solaris 11.2 SPARC"
	Hostname        string
	IPv4            string
	Arch            string // e.g. "sparc", "riscv64"
	SSHBanner       string // e.g. "SSH-2.0-Sun_SSH_2.2"
	MOTD            string
	UseLegacySunSSH bool
}

// Persona is a deterministic VFS-backed OS environment served by Holodeck.
type Persona interface {
	Info() Info
	Prompt(user, cwd string) string
	InitialEnv(user string) map[string]string
	Commands() map[string]shell.Command
	LookupPersonaUser(name string) (User, bool)
	LookupPersonaUID(uid int) (User, bool)
	CheckELF(data []byte, arg0 string) string
	ExecDelay(ctx context.Context, resolvedPath string)
	LoginDelay(ctx context.Context, interactive bool)
	LLMPromptHeader(user, cwd string) string
}

// ExecRequest carries per-session I/O and hooks for non-POSIX ShellRunner exec calls.
type ExecRequest struct {
	FS      *vfs.FS
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	OnStart func(string)
	OnCmd   func(string, string, int)
	Home    string
	Cmd     string
}

// ShellRunner is optionally implemented by non-POSIX personas (such as Windows
// OpenSSH cmd.exe / PowerShell) that supply their own shell interpreter instead
// of using pkg/shell's POSIX Bourne shell.
type ShellRunner interface {
	RunExec(ctx context.Context, req ExecRequest) int
	RunInteractive(
		ctx context.Context, fsys *vfs.FS, home string,
		rw io.ReadWriter,
		onStart func(string), onCmd func(string, string, int),
	) int
}
