package shell

import (
	"context"
	"maps"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// aliasCall runs c if it begins with the name of an alias. Those defined by the line c is on
// do not count yet, as the shell has read all of it by then. Bash leaves
// aliases unexpanded in scripts and command strings.
func (s *Shell) aliasCall(ctx context.Context, c *syntax.CallExpr, f fds) bool {
	if s.Aliases == nil || len(c.Args) == 0 {
		return false
	}
	name := c.Args[0].Lit()
	known := s.live
	if s.Dialect == DialectCsh {
		known = s.Aliases
	}
	if value, ok := known[name]; ok && (s.Dialect != DialectBash || s.shopt("expand_aliases")) && len(c.Assigns) == 0 &&
		!slices.Contains(s.aliasing, name) && s.depth < maxDepth {
		words := []string{value}
		for _, w := range c.Args[1:] {
			// After a blank at the end of an alias, the next word can be one.
			if next, ok := known[w.Lit()]; ok && strings.HasSuffix(value, " ") {
				words, value = append(words, next), next
				continue
			}
			words, value = append(words, source(w)), ""
		}
		s.aliasing = append(s.aliasing, name)
		s.depth++
		base := s.lineBase
		s.lineBase = s.lineno - 1
		s.eval(ctx, strings.Join(words, " "), f)
		s.lineBase = base
		s.depth--
		s.aliasing = s.aliasing[:len(s.aliasing)-1]
		return true
	}
	return false
}

// aliasBuiltin is alias and unalias.
func aliasBuiltin(_ context.Context, p *Proc) int {
	s, name, args := p.Sh, p.Args[0], p.Args[1:]
	if s.ksh93 && name == "alias" && len(args) > 0 && args[0] == "-t" {
		return p.trackAliases(args[1:])
	}
	before := "alias "
	if s.Dialect != DialectBash || s.posixMode() {
		before = ""
	}
	show := func(n string) {
		if s.ksh93 || s.Dialect == DialectAsh {
			p.Printf("%s=%s\n", n, s.traceWord(s.Aliases[n]))
			return
		}
		p.Printf("%s%s='%s'\n", before, n, strings.ReplaceAll(s.Aliases[n], "'", `'\''`))
	}
	if name == "alias" && (len(args) == 0 || len(args) == 1 && args[0] == "-p") {
		for _, n := range slices.Sorted(maps.Keys(s.Aliases)) {
			show(n)
		}
		return 0
	}
	if name == "unalias" && s.Dialect == DialectAsh && len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && args[0] != "-a" {
		return p.usage(args[0][:2], "")
	}
	status := 0
	for _, arg := range args {
		key, value, assign := strings.Cut(arg, "=")
		_, known := s.Aliases[key]
		switch {
		case name == "unalias" && arg == "-a":
			clear(s.Aliases)
		case name == "alias" && assign && key != "":
			s.Aliases[key] = value
		case !known:
			status = 1
			switch {
			case s.Dialect == DialectDash || s.Dialect == DialectBusyBox:
				printf(p.Stderr, "%s: %s not found\n", name, arg)
			case (s.Dialect == DialectKsh || s.Dialect == DialectAsh) && name == "unalias": // which says nothing
			case s.Dialect == DialectKsh:
				printf(p.Stderr, "%s: alias not found\n", arg)
			default:
				p.Warnf("%s: %s: not found", name, arg)
			}
		case name == "unalias":
			delete(s.Aliases, arg)
		default:
			show(arg)
		}
	}
	return status
}

// trackAliases is alias -t, which remembers where programs are and, without
// names, lists them.
func (p *Proc) trackAliases(names []string) int {
	s := p.Sh
	if len(names) > 0 && names[0] == "--" {
		names = names[1:]
	}
	for _, name := range names {
		if strings.HasPrefix(name, "-") && name != "-r" {
			printf(p.Stderr, "alias: %s: bad option(s)\n", name)
			return 1
		}
		if _, err := s.lookPath(name); err == nil {
			s.hashed[name] += 0
		}
	}
	if len(names) > 0 {
		return 0
	}
	for _, name := range slices.Sorted(maps.Keys(s.hashed)) {
		if file, err := s.lookPath(name); err == nil {
			p.Printf("%s=%s\n", name, file)
		}
	}
	return 0
}
