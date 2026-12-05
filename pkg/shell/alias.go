package shell

import (
	"context"
	"maps"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// aliasCall runs c if the shell keeps aliases and c is the alias or unalias
// builtin or, at a terminal, begins with an alias's name. Like bash, it
// leaves aliases unexpanded in scripts and command strings.
func (s *Shell) aliasCall(ctx context.Context, c *syntax.CallExpr, f fds) bool {
	if s.Aliases == nil || len(c.Args) == 0 {
		return false
	}
	name := c.Args[0].Lit()
	if value, ok := s.Aliases[name]; ok && s.TTY != nil && len(c.Assigns) == 0 &&
		!slices.Contains(s.aliasing, name) && s.depth < maxDepth {
		words := []string{value}
		for _, w := range c.Args[1:] {
			words = append(words, source(w))
		}
		s.aliasing = append(s.aliasing, name)
		s.depth++
		s.eval(ctx, strings.Join(words, " "), f)
		s.depth--
		s.aliasing = s.aliasing[:len(s.aliasing)-1]
		return true
	}
	if name != "alias" && name != "unalias" {
		return false
	}
	args, err := s.fields(ctx, c.Args[1:])
	if err != nil {
		s.errorf(f.err, "%v", err)
		s.Status = 1
		return true
	}
	s.Status = 0
	show := func(n string) { printf(f.out, "alias %s='%s'\n", n, strings.ReplaceAll(s.Aliases[n], "'", `'\''`)) }
	if name == "alias" && (len(args) == 0 || len(args) == 1 && args[0] == "-p") {
		for _, n := range slices.Sorted(maps.Keys(s.Aliases)) {
			show(n)
		}
		return true
	}
	for _, arg := range args {
		key, value, assign := strings.Cut(arg, "=")
		_, known := s.Aliases[key]
		switch {
		case name == "unalias" && arg == "-a":
			clear(s.Aliases)
		case name == "alias" && assign && key != "":
			s.Aliases[key] = value
		case !known:
			s.errorf(f.err, "%s: %s: not found", name, arg)
			s.Status = 1
		case name == "unalias":
			delete(s.Aliases, arg)
		default:
			show(arg)
		}
	}
	return true
}
