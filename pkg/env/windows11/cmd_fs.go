package windows11

import (
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// expandNoSpaceBuiltin splits common DOS/cmd.exe no-space invocations such as
// "cd\", "cd..", "cd/d", "dir\windows", "dir/b", "md\tmp", "rd\tmp".
func expandNoSpaceBuiltin(args []string) []string {
	if len(args) == 0 {
		return args
	}
	raw := args[0]
	low := strings.ToLower(raw)
	for _, kw := range []string{"chdir", "mkdir", "rmdir", "type", "dir", "cd", "md", "rd"} {
		if len(low) > len(kw) && strings.HasPrefix(low, kw) {
			next := low[len(kw)]
			if next == '\\' || next == '/' || next == '.' {
				out := make([]string, 0, len(args)+1)
				out = append(out, raw[:len(kw)], raw[len(kw):])
				out = append(out, args[1:]...)
				return out
			}
		}
	}
	return args
}

// matchWinWildcard matches a Windows filename against a * / ? wildcard pattern
// case-insensitively.
func matchWinWildcard(pattern, name string) bool {
	if pattern == "" || pattern == "*" || pattern == "*.*" {
		return true
	}
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(name))
	return err == nil && ok
}

// resolveWinGlob expands a Windows path that may contain * or ? in its final
// component into matching VFS paths. If no wildcard is present, it returns the
// single resolved VFS path.
func resolveWinGlob(fsys *vfs.FS, cwd, raw string) []string {
	if !strings.ContainsAny(raw, "*?") {
		return []string{winToVFS(fsys, cwd, raw)}
	}
	norm := strings.ReplaceAll(strings.TrimSpace(strings.Trim(raw, `"`)), `\`, "/")
	dirPart := "."
	pat := norm
	if dp, p, ok := strings.CutLast(norm, "/"); ok {
		dirPart = dp
		if dirPart == "" {
			dirPart = "/"
		} else if len(dirPart) == 2 && dirPart[1] == ':' {
			dirPart += "/"
		}
		pat = p
	}
	dirVFS := winToVFS(fsys, cwd, dirPart)
	entries, err := fsys.ReadDir(dirVFS)
	if err != nil {
		return nil
	}
	var matches []string
	for _, name := range entries {
		if matchWinWildcard(pat, name) {
			matches = append(matches, path.Join(dirVFS, name))
		}
	}
	return matches
}

func formatDOSDate(t time.Time) string {
	h := t.Hour()
	ampm := "a"
	if h >= 12 {
		ampm = "p"
	}
	h %= 12
	if h == 0 {
		h = 12
	}
	return fmt.Sprintf("%02d-%02d-%02d %2d:%02d%s", t.Month(), t.Day(), t.Year()%100, h, t.Minute(), ampm)
}

func (s *cmdSession) renderDirListing(
	dirVFS, pattern string, bare, recursive bool, stdout, stderr io.Writer,
) int {
	entries, err := s.fsys.ReadDir(dirVFS)
	if err != nil {
		wprint(stderr, "File Not Found\r\n")
		return 1
	}

	var matched []string
	for _, name := range entries {
		if matchWinWildcard(pattern, name) {
			matched = append(matched, name)
		}
	}
	if len(matched) == 0 && pattern != "" && !recursive {
		wprint(stderr, "File Not Found\r\n")
		return 1
	}

	if bare {
		for _, name := range matched {
			if recursive {
				wprintf(stdout, "%s\r\n", vfsToWin(path.Join(dirVFS, name)))
			} else {
				wprintf(stdout, "%s\r\n", name)
			}
		}
	} else {
		s.renderDirVerbose(dirVFS, pattern, matched, stdout)
	}

	if recursive {
		for _, name := range entries {
			sub := path.Join(dirVFS, name)
			if ent, stErr := s.fsys.Stat(sub); stErr == nil && ent.Mode.IsDir() {
				s.renderDirListing(sub, pattern, bare, true, stdout, stderr)
			}
		}
	}
	return 0
}

func (s *cmdSession) renderDirVerbose(dirVFS, pattern string, matched []string, stdout io.Writer) {
	isDOS311 := s.env.flavor.FSKind == "dos311"
	wprintf(stdout, " Volume in drive C has no label.\r\n Volume Serial Number is %s\r\n\r\n Directory of %s\r\n\r\n",
		s.env.flavor.VolSerial, vfsToWin(dirVFS))

	var files, dirs int
	var totalBytes int64

	// Subdirectories show "." and ".." entries when no wildcard filter is active.
	if dirVFS != "/C" && pattern == "" {
		if ent, err := s.fsys.Stat(dirVFS); err == nil {
			for _, dot := range []string{".", ".."} {
				dirs++
				if isDOS311 {
					wprintf(stdout, "%-8s %-3s  <DIR>         %s\r\n", dot, "", formatDOSDate(ent.MTime))
				} else {
					wprintf(stdout, "%s    <DIR>          %s\r\n", ent.MTime.Format("01/02/2006  03:04 PM"), dot)
				}
			}
		}
	}

	for _, name := range matched {
		ent, statErr := s.fsys.Stat(path.Join(dirVFS, name))
		if statErr != nil {
			continue
		}
		if ent.Mode.IsDir() {
			dirs++
			if isDOS311 {
				b, e := toDOS83(name)
				wprintf(stdout, "%-8s %-3s  <DIR>         %s\r\n", b, e, formatDOSDate(ent.MTime))
			} else {
				wprintf(stdout, "%s    <DIR>          %s\r\n", ent.MTime.Format("01/02/2006  03:04 PM"), name)
			}
		} else {
			files++
			totalBytes += ent.Size
			if isDOS311 {
				b, e := toDOS83(name)
				wprintf(stdout, "%-8s %-3s %13s %s\r\n", b, e, formatCommas(ent.Size), formatDOSDate(ent.MTime))
			} else {
				wprintf(stdout, "%s    %14s %s\r\n", ent.MTime.Format("01/02/2006  03:04 PM"), formatCommas(ent.Size), name)
			}
		}
	}
	wprintf(stdout, "%16d File(s) %14s bytes\r\n%16d Dir(s)  %s bytes free\r\n",
		files, formatCommas(totalBytes), dirs, formatCommas(s.env.flavor.CFreeBytes))
}
