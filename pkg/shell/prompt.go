package shell

import (
	"path"
	"strings"
)

// expandPrompt decodes the Bash escapes used by an explicitly configured
// runtime. It never evaluates substitutions or executes prompt contents.
func (s *Shell) expandPrompt(src string) string {
	if s.PromptVersion == "" {
		return src
	}
	var out strings.Builder
	for i := 0; i < len(src); i++ {
		if src[i] != '\\' || i+1 == len(src) {
			out.WriteByte(src[i])
			continue
		}
		i++
		switch src[i] {
		case 's':
			name := "bash"
			if len(s.Params) > 0 {
				name = path.Base(strings.TrimPrefix(s.Params[0], "-"))
			}
			out.WriteString(name)
		case 'v':
			parts := strings.Split(s.PromptVersion, ".")
			out.WriteString(strings.Join(parts[:min(2, len(parts))], "."))
		case 'V':
			out.WriteString(s.PromptVersion)
		case '$':
			if s.FS != nil && s.FS.User == "root" {
				out.WriteByte('#')
			} else {
				out.WriteByte('$')
			}
		case 'u':
			if s.FS != nil {
				out.WriteString(s.FS.User)
			}
		case 'h':
			host, _, _ := strings.Cut(s.Vars["HOSTNAME"], ".")
			out.WriteString(host)
		case 'H':
			out.WriteString(s.Vars["HOSTNAME"])
		case 'w':
			dir := s.Dir
			if home := s.Vars["HOME"]; home != "" && (dir == home || strings.HasPrefix(dir, home+"/")) {
				dir = "~" + strings.TrimPrefix(dir, home)
			}
			out.WriteString(dir)
		case 'W':
			out.WriteString(path.Base(s.Dir))
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 'e':
			out.WriteByte(27)
		case 'a':
			out.WriteByte(7)
		case '[', ']': // terminal nonprinting markers are not display bytes
		case '\\':
			out.WriteByte('\\')
		default:
			out.WriteByte('\\')
			out.WriteByte(src[i])
		}
	}
	return out.String()
}
