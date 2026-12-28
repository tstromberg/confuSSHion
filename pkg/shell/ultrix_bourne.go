package shell

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// parseUltrixBourne retains the classic Bourne grammar shared by ULTRIX sh
// and sh5. Function definitions belong to sh5, the System V shell.
func parseUltrixBourne(src string, sh5 bool) (*syntax.File, string, error) {
	var file *syntax.File
	for range maxDepth {
		var err error
		file, err = parse(src)
		if err != nil {
			return nil, src, err
		}
		escaped, failure := ultrixBourneSyntax(file, src, sh5)
		if failure != nil {
			return nil, src, failure
		}
		if len(escaped) == 0 {
			return file, src, nil
		}
		src = escapeBourneDollars(src, escaped)
	}
	return nil, src, syntax.ParseError{Text: "bad substitution"}
}

func ultrixBourneSyntax(file *syntax.File, src string, sh5 bool) ([]int, error) {
	var quoted []int
	var failure error
	var visit func(syntax.Node) bool
	visit = func(node syntax.Node) bool {
		if failure != nil || node == nil {
			return false
		}
		pos := node.Pos()
		switch n := node.(type) {
		case *syntax.DblQuoted:
			for _, part := range n.Parts {
				if bourneDollarParen(part, src) {
					quoted = append(quoted, int(part.Pos().Offset()))
				} else {
					syntax.Walk(part, visit)
				}
			}
			// Reparse these words with a literal dollar before considering
			// what their parentheses and any quotes inside them mean.
			return false
		case *syntax.FuncDecl:
			if sh5 && !n.RsrvWord {
				return true
			}
			if n.Name != nil && !n.RsrvWord {
				pos = n.Name.End()
				for off := int(pos.Offset()); off < len(src) && (src[off] == ' ' || src[off] == '\t'); off++ {
					pos = syntax.NewPos(pos.Offset()+1, pos.Line(), pos.Col()+1)
				}
			}
		case *syntax.CmdSubst:
			if n.Backquotes {
				return true
			}
			pos = syntax.NewPos(pos.Offset()+1, pos.Line(), pos.Col()+1)
		case *syntax.ArithmExp:
			pos = syntax.NewPos(pos.Offset()+1, pos.Line(), pos.Col()+1)
		case *syntax.ArithmCmd, *syntax.TestClause, *syntax.ProcSubst:
			// These constructs have no equivalent syntax in these shells.
		default:
			return true
		}
		failure = syntax.ParseError{Pos: pos, Text: "syntax error"}
		return false
	}
	syntax.Walk(file, visit)
	return quoted, failure
}

// In double quotes the classic shell leaves dollars before parentheses
// literal. Single quotes already produce literal text in the shared parser.
func bourneDollarParen(part syntax.WordPart, src string) bool {
	switch part.(type) {
	case *syntax.ArithmExp, *syntax.CmdSubst:
		i := int(part.Pos().Offset())
		return i+2 <= len(src) && src[i:i+2] == "$("
	}
	return false
}

func escapeBourneDollars(src string, offsets []int) string {
	slices.Sort(offsets)
	var changed strings.Builder
	changed.Grow(len(src) + len(offsets))
	start := 0
	for _, off := range slices.Compact(offsets) {
		changed.WriteString(src[start:off])
		changed.WriteByte('\\')
		start = off
	}
	changed.WriteString(src[start:])
	return changed.String()
}
