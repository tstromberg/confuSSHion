package pgsql

import (
	"strconv"
	"strings"
)

// copySpec is a parsed COPY statement.
type copySpec struct {
	table    string
	target   string
	query    []token
	tablePos int
	from     bool
	program  bool
	stdio    bool
	csv      bool
}

func parseCopy(toks []token) (copySpec, *pgError) {
	var c copySpec
	k := 1
	if k < len(toks) && toks[k].text == "(" {
		start := k + 1
		if k = matching(toks, k); k >= len(toks) {
			return c, syntaxErr(toks[len(toks)-1])
		}
		c.query = toks[start:k]
		k++
	} else {
		var name string
		name, _, k = qualifiedName(toks, k)
		if name == "" {
			return c, syntaxErr(toks[min(k, len(toks)-1)])
		}
		c.table, c.tablePos = name, toks[1].pos
		if k < len(toks) && toks[k].text == "(" { // column list
			for k < len(toks) && toks[k].text != ")" {
				k++
			}
			k++
		}
	}
	if k >= len(toks) || (toks[k].text != "from" && toks[k].text != "to") {
		return c, syntaxErr(toks[min(k, len(toks)-1)])
	}
	c.from = toks[k].text == "from"
	if c.query != nil && c.from {
		return c, syntaxErr(toks[k])
	}
	k++
	switch {
	case k < len(toks) && toks[k].text == "program" && k+1 < len(toks) && toks[k+1].kind == tokString:
		c.program, c.target = true, toks[k+1].text
	case k < len(toks) && toks[k].kind == tokString:
		c.target = toks[k].text
	case k < len(toks) && (toks[k].text == "stdin" || toks[k].text == "stdout"):
		c.stdio = true
	default:
		return c, syntaxErr(toks[min(k, len(toks)-1)])
	}
	for _, t := range toks[k:] {
		c.csv = c.csv || (t.kind == tokWord && t.text == "csv")
	}
	return c, nil
}

func (s *session) copy(stmt string, toks []token) (*result, *pgError) {
	c, err := parseCopy(toks)
	if err != nil {
		return nil, err
	}
	var t *table
	if c.table != "" {
		if t, err = s.lookupTable(c.table, c.tablePos); err != nil {
			return nil, err
		}
	}
	if (c.program || !c.stdio) && !s.superuser() {
		if c.program {
			return nil, s.programDenied()
		}
		return nil, sqlErr("42501", "must be superuser or have privileges of the pg_read_server_files role to COPY from a file")
	}
	switch {
	case c.from && c.stdio:
		return &result{copyIn: t}, nil
	case c.from:
		var data string
		if c.program {
			out, code := s.b.Run(stmt, c.target)
			if code != 0 {
				return nil, programFailed(c.target, code)
			}
			data = out
		} else {
			raw, err := s.b.ReadFile(c.target)
			if err != nil {
				return nil, fileError(`could not open file "%s" for reading`, c.target, err)
			}
			data = string(raw)
		}
		n, perr := s.load(t, data, c.csv)
		if perr != nil {
			return nil, perr
		}
		return &result{tag: "COPY " + strconv.Itoa(n)}, nil
	}

	// COPY ... TO: the rows of a table or query.
	var rows [][]*string
	if c.query != nil {
		res, err := s.selectStmt(c.query)
		if err != nil {
			return nil, err
		}
		rows = res.rows
	} else {
		s.c.mu.Lock()
		rows = append(rows, t.rows...)
		s.c.mu.Unlock()
	}
	switch {
	case c.stdio:
		return &result{copyOut: true, rows: rows, tag: "COPY " + strconv.Itoa(len(rows))}, nil
	case c.program:
		if _, code := s.b.Run(stmt, c.target); code != 0 {
			return nil, programFailed(c.target, code)
		}
	default:
		if !strings.HasPrefix(c.target, "/") && (len(c.target) <= 2 || c.target[1] != ':') {
			return nil, sqlErr("42602", "relative path not allowed for COPY to file")
		}
		if err := s.b.WriteFile(c.target, []byte(copyText(rows))); err != nil {
			return nil, fileError(`could not open file "%s" for writing`, c.target, err)
		}
	}
	return &result{tag: "COPY " + strconv.Itoa(len(rows))}, nil
}

// load appends COPY text (or CSV) data to t, as COPY FROM parses it.
func (s *session) load(t *table, data string, csv bool) (int, *pgError) {
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if data == "" {
		lines = nil
	}
	var rows [][]*string
	for n, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == `\.` {
			break
		}
		sep := "\t"
		if csv {
			sep = ","
		}
		fields := strings.Split(line, sep)
		if len(fields) > len(t.cols) {
			e := sqlErr("22P04", "extra data after last expected column")
			e.Context = "COPY " + t.name + ", line " + strconv.Itoa(n+1) + `: "` + truncate(line, 80) + `"`
			return 0, e
		}
		row := make([]*string, len(t.cols))
		for k, f := range fields {
			if f == `\N` && !csv {
				continue
			}
			v := f
			if !csv {
				v = unescapeCopy(f)
			}
			row[k] = &v
		}
		if len(fields) < len(t.cols) && len(t.cols) > 1 {
			e := sqlErr("22P04", `missing data for column "`+t.cols[len(fields)].name+`"`)
			e.Context = "COPY " + t.name + ", line " + strconv.Itoa(n+1) + `: "` + truncate(line, 80) + `"`
			return 0, e
		}
		rows = append(rows, row)
	}
	size := 0
	for _, r := range rows {
		size += rowBytes(r)
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if !s.c.reserve(size) {
		return 0, diskFull()
	}
	t.rows = append(t.rows, rows...)
	return len(rows), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// unescapeCopy decodes COPY text-format backslash escapes.
func unescapeCopy(f string) string {
	if !strings.Contains(f, `\`) {
		return f
	}
	return strings.NewReplacer(`\\`, `\`, `\t`, "\t", `\n`, "\n", `\r`, "\r", `\b`, "\b", `\f`, "\f", `\v`, "\v").Replace(f)
}

// copyText renders rows in COPY text format.
func copyText(rows [][]*string) string {
	esc := strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`)
	var b strings.Builder
	for _, row := range rows {
		for k, v := range row {
			if k > 0 {
				b.WriteByte('\t')
			}
			if v == nil {
				b.WriteString(`\N`)
				continue
			}
			b.WriteString(esc.Replace(*v))
		}
		b.WriteByte('\n')
	}
	return b.String()
}
