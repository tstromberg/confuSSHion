package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// functionText returns the definition of the function name as the shell
// prints it, which for bash is put together anew from what it parsed.
func (s *Shell) functionText(name string) string {
	body := s.funcs[name]
	if body == nil {
		return ""
	}
	if s.Dialect != DialectBash {
		return name + "()" + source(body) + "\n"
	}
	p := &bashPrinter{}
	p.function(name, body)
	return p.out.String() + "\n"
}

// A bashPrinter prints commands as bash's print_cmd.c does.
type bashPrinter struct {
	out    strings.Builder
	docs   []*syntax.Redirect // here-documents whose text is still to come
	indent int
}

func (p *bashPrinter) newline() {
	p.out.WriteString("\n" + strings.Repeat(" ", p.indent))
}

// function prints a definition. Unless its body is a group, it is put in one.
func (p *bashPrinter) function(name string, body *syntax.Stmt) {
	p.out.WriteString(name + " () ")
	p.newline()
	p.out.WriteString("{ ")
	p.indent += 4
	p.newline()
	block, grouped := body.Cmd.(*syntax.Block)
	if grouped {
		p.list(block.Stmts)
	} else {
		p.stmt(body)
	}
	p.indent -= 4
	p.newline()
	p.out.WriteString("}")
	if grouped {
		p.redirs(body.Redirs)
	}
}

// list prints commands one to a line, with a semicolon between them.
func (p *bashPrinter) list(stmts []*syntax.Stmt) {
	for i, st := range stmts {
		p.stmt(st)
		if i == len(stmts)-1 {
			break
		}
		if st.Background {
			p.out.WriteByte(' ')
			continue
		}
		if len(p.docs) > 0 {
			p.documents()
			p.newline()
			continue
		}
		p.out.WriteByte(';')
		p.newline()
	}
	p.documents()
}

func (p *bashPrinter) documents() {
	for _, r := range p.docs {
		p.out.WriteByte('\n')
		if r.Hdoc != nil {
			p.out.WriteString(source(r.Hdoc))
		}
		p.out.WriteString(unescape(strings.Trim(source(r.Word), `'"`)) + "\n")
	}
	p.docs = nil
}

// semicolon ends what comes before a keyword.
func (p *bashPrinter) semicolon() {
	if t := p.out.String(); !strings.HasSuffix(t, "&") && !strings.HasSuffix(t, "\n") {
		p.out.WriteByte(';')
	}
}

// body prints what is between two keywords, indented.
func (p *bashPrinter) body(stmts []*syntax.Stmt) {
	p.indent += 4
	p.newline()
	p.list(stmts)
	p.semicolon()
	p.indent -= 4
	p.newline()
}

func (p *bashPrinter) redirs(redirs []*syntax.Redirect) {
	for _, r := range redirs {
		p.out.WriteByte(' ')
		if r.N != nil {
			p.out.WriteString(r.N.Value)
		}
		op := r.Op.String()
		p.out.WriteString(op)
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			p.docs = append(p.docs, r)
		case syntax.DplIn, syntax.DplOut:
			if r.N == nil {
				t := p.out.String()
				p.out.Reset()
				p.out.WriteString(strings.TrimSuffix(t, op))
				if r.Op == syntax.DplOut {
					p.out.WriteString("1" + op)
				} else {
					p.out.WriteString("0" + op)
				}
			}
		default:
			p.out.WriteByte(' ')
		}
		p.out.WriteString(source(r.Word))
	}
}

func (p *bashPrinter) stmt(st *syntax.Stmt) {
	if st.Negated {
		p.out.WriteString("! ")
	}
	if _, pipe := st.Cmd.(*syntax.BinaryCmd); !pipe || len(st.Redirs) == 0 {
		p.cmd(st.Cmd)
	}
	p.redirs(st.Redirs)
	if st.Background {
		p.out.WriteString(" &")
	}
}

func (p *bashPrinter) cmd(cmd syntax.Command) {
	switch node := cmd.(type) {
	case nil:
	case *syntax.BinaryCmd:
		p.stmt(node.X)
		if node.Op == syntax.PipeAll {
			p.out.WriteString(" 2>&1 | ")
		} else {
			p.out.WriteString(" " + node.Op.String() + " ")
		}
		p.stmt(node.Y)
	case *syntax.Block:
		p.out.WriteString("{ ")
		p.indent += 4
		p.newline()
		p.list(node.Stmts)
		p.indent -= 4
		p.newline()
		p.out.WriteByte('}')
	case *syntax.Subshell:
		p.out.WriteString("( ")
		p.list(node.Stmts)
		p.out.WriteString(" )")
	case *syntax.IfClause:
		p.conditional(node)
	case *syntax.WhileClause:
		word := "while "
		if node.Until {
			word = "until "
		}
		p.out.WriteString(word)
		p.list(node.Cond)
		p.semicolon()
		p.out.WriteString(" do")
		p.body(node.Do)
		p.out.WriteString("done")
	case *syntax.ForClause:
		p.loop(node)
	case *syntax.CaseClause:
		p.out.WriteString("case " + source(node.Word) + " in ")
		p.indent += 4
		for _, item := range node.Items {
			p.newline()
			for i, w := range item.Patterns {
				if i > 0 {
					p.out.WriteString(" | ")
				}
				p.out.WriteString(source(w))
			}
			p.out.WriteByte(')')
			p.indent += 4
			if len(item.Stmts) > 0 {
				p.newline()
				p.list(item.Stmts)
			} else {
				p.out.WriteByte('\n')
			}
			p.indent -= 4
			p.newline()
			p.out.WriteString(item.Op.String())
		}
		p.indent -= 4
		p.newline()
		p.out.WriteString("esac")
	case *syntax.FuncDecl:
		p.out.WriteString("function ")
		p.function(node.Name.Value, node.Body)
	case *syntax.ArithmCmd:
		p.out.WriteString("(( " + arithText(node.X) + " ))")
	case *syntax.TimeClause:
		p.out.WriteString("time ")
		if node.PosixFormat {
			p.out.WriteString("-p ")
		}
		if node.Stmt != nil {
			p.stmt(node.Stmt)
		}
	default:
		p.out.WriteString(source(node))
	}
}

func (p *bashPrinter) conditional(c *syntax.IfClause) {
	p.out.WriteString("if ")
	p.list(c.Cond)
	p.semicolon()
	p.out.WriteString(" then")
	p.body(c.Then)
	if c.Else != nil {
		p.out.WriteString("else")
		if len(c.Else.Cond) > 0 { // an elif is an if of its own
			p.indent += 4
			p.newline()
			p.conditional(c.Else)
			p.out.WriteByte(';')
			p.indent -= 4
			p.newline()
		} else {
			p.body(c.Else.Then)
		}
	}
	p.out.WriteString("fi")
}

func (p *bashPrinter) loop(c *syntax.ForClause) {
	word := "for "
	if c.Select {
		word = "select "
	}
	switch it := c.Loop.(type) {
	case *syntax.WordIter:
		p.out.WriteString(word + it.Name.Value + " in ")
		if it.InPos.IsValid() {
			p.out.WriteString(sources(it.Items))
		} else {
			p.out.WriteString(`"$@"`)
		}
		p.out.WriteByte(';')
	case *syntax.CStyleLoop:
		p.out.WriteString("for ((" + arithText(it.Init) + "; " + arithText(it.Cond) + "; " + arithText(it.Post) + "))")
	default:
	}
	p.newline()
	p.out.WriteString("do")
	p.body(c.Do)
	p.out.WriteString("done")
}
