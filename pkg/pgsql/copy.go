package pgsql

import (
	"strconv"
	"strings"
)

// copySpec is a parsed COPY statement.
type copySpec struct {
	table    string
	target   string
	delim    string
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
	for j := k; j < len(toks); j++ {
		t := toks[j]
		if t.kind != tokWord {
			continue
		}
		switch t.text {
		case "csv":
			c.csv = true
		case "delimiter":
			if j+1 < len(toks) && toks[j+1].kind == tokString {
				c.delim = toks[j+1].text
				j++
			}
		default:
		}
	}
	return c, nil
}

func (s *session) copy(stmt string, toks []token) (*result, *pgError) {
	spec, err := parseCopy(toks)
	if err != nil {
		return nil, err
	}
	var t *table
	if spec.table != "" {
		if t, err = s.lookupTable(spec.table, spec.tablePos); err != nil {
			return nil, err
		}
	}
	switch {
	case spec.program && !s.canExecProgram():
		return nil, s.programDenied()
	case !spec.program && !spec.stdio && spec.from && !s.canReadFiles():
		if s.in.Major < 11 {
			return nil, sqlErr("42501", "must be superuser to COPY to or from a file")
		}
		e := sqlErr("42501", "permission denied to COPY from a file")
		e.Detail = `Only roles with privileges of the "pg_read_server_files" role may COPY from a file.`
		e.Hint = "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."
		return nil, e
	case !spec.program && !spec.stdio && !spec.from && !s.canWriteFiles():
		if s.in.Major < 11 {
			return nil, sqlErr("42501", "must be superuser to COPY to or from a file")
		}
		e := sqlErr("42501", "permission denied to COPY to a file")
		e.Detail = `Only roles with privileges of the "pg_write_server_files" role may COPY to a file.`
		e.Hint = "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."
		return nil, e
	default:
	}
	switch {
	case spec.from && spec.stdio:
		return &result{copyIn: t}, nil
	case spec.from:
		var data string
		if spec.program {
			out, code := s.b.Run(stmt, spec.target)
			if code != 0 {
				return nil, programFailed(spec.target, code)
			}
			data = out
		} else {
			raw, err := s.b.ReadFile(spec.target)
			if err != nil {
				return nil, fileError(`could not open file "%s" for reading`, spec.target, err)
			}
			data = string(raw)
		}
		n, perr := s.load(t, data, spec.csv, spec.delim)
		if perr != nil {
			return nil, perr
		}
		return &result{tag: "COPY " + strconv.Itoa(n)}, nil
	}

	// COPY ... TO: the rows of a table or query.
	var rows [][]*string
	if spec.query != nil {
		res, err := s.selectStmt(spec.query)
		if err != nil {
			return nil, err
		}
		rows = res.rows
	} else {
		s.c.mu.Lock()
		rows = append(rows, t.rows...)
		s.c.mu.Unlock()
	}
	payload := copyData(rows, spec.csv, spec.delim)
	switch {
	case spec.stdio:
		return &result{copyOut: true, rows: rows, tag: "COPY " + strconv.Itoa(len(rows))}, nil
	case spec.program:
		if _, code := s.runProgram(stmt, spec.target, payload); code != 0 {
			return nil, programFailed(spec.target, code)
		}
	default:
		if !strings.HasPrefix(spec.target, "/") && (len(spec.target) <= 2 || spec.target[1] != ':') {
			return nil, sqlErr("42602", "relative path not allowed for COPY to file")
		}
		if err := s.b.WriteFile(spec.target, []byte(payload)); err != nil {
			return nil, fileError(`could not open file "%s" for writing`, spec.target, err)
		}
	}
	return &result{tag: "COPY " + strconv.Itoa(len(rows))}, nil
}

// load appends COPY text (or CSV) data to t, as COPY FROM parses it.
func (s *session) load(t *table, data string, csv bool, delim string) (int, *pgError) {
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if data == "" {
		lines = nil
	}
	sep := "\t"
	if csv {
		sep = ","
	}
	if delim != "" {
		sep = delim
	}
	var rows [][]*string
	for n, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == `\.` {
			break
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

// copyData renders rows in COPY text or CSV format with an optional delimiter.
func copyData(rows [][]*string, csv bool, delim string) string {
	if csv {
		sep := ","
		if delim != "" {
			sep = delim
		}
		var b strings.Builder
		for _, row := range rows {
			for k, v := range row {
				if k > 0 {
					b.WriteString(sep)
				}
				if v == nil {
					continue
				}
				val := *v
				if strings.ContainsAny(val, sep+"\"\n\r") {
					b.WriteByte('"')
					b.WriteString(strings.ReplaceAll(val, `"`, `""`))
					b.WriteByte('"')
				} else {
					b.WriteString(val)
				}
			}
			b.WriteByte('\n')
		}
		return b.String()
	}
	if delim == "" || delim == "\t" {
		return copyText(rows)
	}
	esc := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, delim, `\`+delim)
	var b strings.Builder
	for _, row := range rows {
		for k, v := range row {
			if k > 0 {
				b.WriteString(delim)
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
