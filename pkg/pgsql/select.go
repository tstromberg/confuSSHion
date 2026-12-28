package pgsql

import (
	"cmp"
	"slices"
	"strconv"
	"time"
)

// maxSleep bounds pg_sleep, which time-based injection probes call.
const maxSleep = 10 * time.Second

type selectClauses struct {
	list    []token
	from    []token
	where   []token
	orderBy []token
	limit   []token
	offset  []token
}

// selectStmt runs SELECT (or VALUES) against a client table, a system
// catalog, or no table at all.
func (s *session) selectStmt(toks []token) (*result, *pgError) {
	if toks[0].text == "values" {
		var row []*string
		var cols []column
		for n, part := range splitTop(toks[2:], ",") {
			v, err := s.eval(part, nil, nil)
			if err != nil {
				return nil, err
			}
			row = append(row, v.v)
			cols = append(cols, column{name: "column" + strconv.Itoa(n+1), oid: v.oid})
		}
		return &result{tag: "SELECT 1", cols: cols, rows: [][]*string{row}}, nil
	}
	cl := parseSelect(toks)
	if len(cl.list) == 0 {
		return &result{tag: "SELECT 1", rows: [][]*string{{}}}, nil
	}
	var src *table
	if cl.from != nil {
		var err *pgError
		if src, err = s.source(cl.from); err != nil {
			return nil, err
		}
	}
	rows := [][]*string{nil}
	if src != nil {
		s.c.mu.Lock()
		rows = slices.Clone(src.rows)
		s.c.mu.Unlock()
	}
	if len(cl.where) > 0 {
		var filtered [][]*string
		for _, row := range rows {
			ok, err := s.evalBool(cl.where, src, row)
			if err != nil {
				return nil, err
			}
			if ok {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	items := splitTop(cl.list, ",")
	// Aggregates over a table collapse it to one row.
	if src != nil && len(items) == 1 {
		aggExpr, aggAlias := splitAlias(items[0])
		if len(aggExpr) >= 3 && aggExpr[0].text == "count" && aggExpr[1].text == "(" && matching(aggExpr, 1) == len(aggExpr)-1 {
			return &result{
				tag:  "SELECT 1",
				cols: []column{{name: cmp.Or(aggAlias, "count"), oid: oidInt8}},
				rows: [][]*string{{new(strconv.Itoa(len(rows)))}},
			}, nil
		}
	}
	if len(rows) == 0 {
		return &result{tag: "SELECT 0", cols: emptyColumns(items, src)}, nil
	}
	res := &result{}
	for r, row := range rows {
		var out []*string
		for _, item := range items {
			expr, alias := splitAlias(item)
			if isStarExpr(expr) {
				if src == nil {
					e := sqlErr("42601", "SELECT * with no tables specified is not valid")
					e.Position = expr[0].pos
					return nil, e
				}
				if r == 0 {
					res.cols = append(res.cols, src.cols...)
				}
				out = append(out, row...)
				continue
			}
			v, err := s.eval(expr, src, row)
			if err != nil {
				return nil, err
			}
			if r == 0 {
				res.cols = append(res.cols, column{name: cmp.Or(alias, v.name), oid: v.oid})
			}
			out = append(out, v.v)
		}
		res.rows = append(res.rows, out)
	}
	if len(cl.orderBy) > 0 {
		if err := s.sortResult(res, src, rows, cl.orderBy); err != nil {
			return nil, err
		}
	}
	applyLimitOffset(res, cl.limit, cl.offset)
	res.tag = "SELECT " + strconv.Itoa(len(res.rows))
	return res, nil
}

func applyLimitOffset(res *result, limit, offset []token) {
	if len(offset) > 0 {
		if n, err := parseLimitCount(offset); err == nil && n > 0 {
			if n >= len(res.rows) {
				res.rows = nil
			} else {
				res.rows = res.rows[n:]
			}
		}
	}
	if len(limit) == 0 {
		return
	}
	if len(limit) == 1 && limit[0].kind == tokWord && limit[0].text == "all" {
		return
	}
	if n, err := parseLimitCount(limit); err == nil && n >= 0 && n < len(res.rows) {
		res.rows = res.rows[:n]
	}
}

func isStarExpr(expr []token) bool {
	if len(expr) == 1 && expr[0].text == "*" {
		return true
	}
	return len(expr) == 3 && expr[1].text == "." && expr[2].text == "*"
}

func parseLimitCount(toks []token) (int, error) {
	if len(toks) == 0 {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(toks[0].text)
}

// parseSelect splits a SELECT statement into its top-level clauses.
func parseSelect(toks []token) selectClauses {
	var cl selectClauses
	type section struct {
		name  string
		start int
	}
	var sections []section
	depth := 0
	for k := 1; k < len(toks); k++ {
		t := toks[k]
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			depth--
		case depth > 0 || t.kind != tokWord:
		case t.text == "from" || t.text == "where" || t.text == "limit" || t.text == "offset" || t.text == "having":
			sections = append(sections, section{name: t.text, start: k})
		case (t.text == "order" || t.text == "group") && k+1 < len(toks) && toks[k+1].kind == tokWord && toks[k+1].text == "by":
			sections = append(sections, section{name: t.text, start: k})
			k++
		default:
		}
	}
	listEnd := len(toks)
	if len(sections) > 0 {
		listEnd = sections[0].start
	}
	cl.list = toks[1:listEnd]
	if len(cl.list) > 0 && cl.list[0].kind == tokWord && cl.list[0].text == "distinct" {
		cl.list = cl.list[1:]
		if len(cl.list) > 1 && cl.list[0].kind == tokWord && cl.list[0].text == "on" && cl.list[1].text == "(" {
			if closeIdx := matching(cl.list, 1); closeIdx < len(cl.list) {
				cl.list = cl.list[closeIdx+1:]
			}
		}
	}
	for i, sec := range sections {
		bodyStart := sec.start + 1
		if sec.name == "order" || sec.name == "group" {
			bodyStart = sec.start + 2
		}
		end := len(toks)
		if i+1 < len(sections) {
			end = sections[i+1].start
		}
		if bodyStart > end {
			continue
		}
		body := toks[bodyStart:end]
		switch sec.name {
		case "from":
			cl.from = body
		case "where":
			cl.where = body
		case "order":
			cl.orderBy = body
		case "limit":
			cl.limit = body
		case "offset":
			cl.offset = body
		default:
		}
	}
	return cl
}

type sortKey struct {
	expr       []token
	colIdx     int // >= 0 for 1-based ordinal or matched output column
	desc       bool
	nullsFirst bool
	hasNullDir bool
}

func parseSortKeys(orderBy []token, cols []column) ([]sortKey, *pgError) {
	var keys []sortKey
	for _, item := range splitTop(orderBy, ",") {
		if len(item) == 0 {
			continue
		}
		sk := sortKey{colIdx: -1}
		end := len(item)
		if end >= 2 && item[end-2].kind == tokWord && item[end-2].text == "nulls" && item[end-1].kind == tokWord {
			switch item[end-1].text {
			case "first":
				sk.nullsFirst, sk.hasNullDir = true, true
				end -= 2
			case "last":
				sk.nullsFirst, sk.hasNullDir = false, true
				end -= 2
			default:
			}
		}
		if end >= 1 && item[end-1].kind == tokWord {
			switch item[end-1].text {
			case "desc":
				sk.desc = true
				end--
			case "asc":
				end--
			default:
			}
		}
		if !sk.hasNullDir {
			sk.nullsFirst = sk.desc // PostgreSQL default: ASC -> NULLS LAST, DESC -> NULLS FIRST
		}
		expr := item[:end]
		if len(expr) == 0 {
			continue
		}
		if len(expr) == 1 && expr[0].kind == tokNumber {
			ord, err := strconv.Atoi(expr[0].text)
			if err != nil || ord < 1 || ord > len(cols) {
				return nil, sqlErr("42P10", "ORDER BY position "+expr[0].text+" is not in select list")
			}
			sk.colIdx = ord - 1
		} else {
			sk.expr = expr
			if len(expr) == 1 && (expr[0].kind == tokWord || expr[0].kind == tokIdent) {
				for ci, col := range cols {
					if col.name == expr[0].text {
						sk.colIdx = ci
						break
					}
				}
			}
		}
		keys = append(keys, sk)
	}
	return keys, nil
}

// sortResult orders res.rows according to ORDER BY items.
func (s *session) sortResult(res *result, src *table, srcRows [][]*string, orderBy []token) *pgError {
	keys, err := parseSortKeys(orderBy, res.cols)
	if err != nil {
		return err
	}
	if len(keys) == 0 || len(res.rows) < 2 {
		return nil
	}
	type indexedRow struct {
		out  []*string
		vals []*string
		oids []uint32
	}
	indexed := make([]indexedRow, len(res.rows))
	for i, outRow := range res.rows {
		ir := indexedRow{
			out:  outRow,
			vals: make([]*string, len(keys)),
			oids: make([]uint32, len(keys)),
		}
		for ki, k := range keys {
			if k.colIdx >= 0 && k.colIdx < len(outRow) {
				ir.vals[ki] = outRow[k.colIdx]
				ir.oids[ki] = res.cols[k.colIdx].oid
				continue
			}
			var srcRow []*string
			if i < len(srcRows) {
				srcRow = srcRows[i]
			}
			v, evalErr := s.eval(k.expr, src, srcRow)
			if evalErr != nil {
				return evalErr
			}
			ir.vals[ki] = v.v
			ir.oids[ki] = v.oid
		}
		indexed[i] = ir
	}
	slices.SortStableFunc(indexed, func(a, b indexedRow) int {
		for ki, k := range keys {
			if c := compareOrderKey(a.vals[ki], a.oids[ki], b.vals[ki], b.oids[ki], k); c != 0 {
				return c
			}
		}
		return 0
	})
	for i, ir := range indexed {
		res.rows[i] = ir.out
	}
	return nil
}

func compareOrderKey(av *string, aOID uint32, bv *string, bOID uint32, k sortKey) int {
	if av == nil && bv == nil {
		return 0
	}
	if av == nil {
		if k.nullsFirst {
			return -1
		}
		return 1
	}
	if bv == nil {
		if k.nullsFirst {
			return 1
		}
		return -1
	}
	c := compareValues(*av, aOID, *bv, bOID)
	if k.desc {
		return -c
	}
	return c
}

// source returns the catalog, client table, or joined relation a FROM clause names.
func (s *session) source(from []token) (*table, *pgError) {
	if len(from) == 0 {
		return nil, sqlErr("42601", "syntax error at end of input")
	}
	base, next, err := s.loadSourceTable(from, 0)
	if err != nil {
		return nil, err
	}
	cur := base
	for next < len(from) {
		joinType := "inner"
		if from[next].kind == tokWord {
			switch from[next].text {
			case "left", "right", "full", "inner", "cross":
				joinType = from[next].text
				next++
				if next < len(from) && from[next].kind == tokWord && from[next].text == "outer" {
					next++
				}
			default:
			}
		}
		if next >= len(from) || from[next].kind != tokWord || from[next].text != "join" {
			break
		}
		next++
		right, afterRight, rErr := s.loadSourceTable(from, next)
		if rErr != nil {
			return nil, rErr
		}
		next = afterRight
		var onCond []token
		if next < len(from) && from[next].kind == tokWord && from[next].text == "on" {
			onCond, next = scanJoinOn(from, next+1)
		}
		joined, jErr := s.joinTables(cur, right, joinType, onCond)
		if jErr != nil {
			return nil, jErr
		}
		cur = joined
	}
	return cur, nil
}

func scanJoinOn(from []token, start int) (cond []token, next int) {
	depth := 0
	next = start
	for next < len(from) {
		tok := from[next]
		switch {
		case tok.text == "(":
			depth++
		case tok.text == ")" && depth > 0:
			depth--
		case depth == 0 && tok.kind == tokWord &&
			slices.Contains([]string{"join", "left", "right", "full", "inner", "cross"}, tok.text):
			return from[start:next], next
		default:
		}
		next++
	}
	return from[start:next], next
}

func (s *session) loadSourceTable(from []token, k int) (*table, int, *pgError) {
	name, catalog, next := qualifiedName(from, k)
	if name == "" {
		return nil, k, syntaxErr(from[min(k, len(from)-1)])
	}
	alias := name
	if next < len(from) && from[next].kind == tokWord && from[next].text == "as" && next+1 < len(from) {
		alias = from[next+1].text
		next += 2
	} else if next < len(from) && (from[next].kind == tokWord || from[next].kind == tokIdent) &&
		!slices.Contains([]string{"join", "left", "right", "full", "inner", "cross", "outer", "on", "using"}, from[next].text) {
		alias = from[next].text
		next++
	}
	src := s.catalog(name)
	var rows [][]*string
	if src != nil {
		rows = slices.Clone(src.rows)
	} else if !catalog {
		s.c.mu.Lock()
		if ct := s.c.dbTables(s.database)[name]; ct != nil {
			src = ct
			rows = slices.Clone(ct.rows)
		}
		s.c.mu.Unlock()
	}
	if src == nil {
		return nil, k, relationMissing(name, from[min(k, len(from)-1)].pos)
	}
	cols := make([]column, len(src.cols))
	for i, c := range src.cols {
		c.table = alias
		cols[i] = c
	}
	return &table{name: alias, cols: cols, rows: rows}, next, nil
}

func (s *session) joinTables(left, right *table, joinType string, onCond []token) (*table, *pgError) {
	out := &table{
		name: left.name,
		cols: append(slices.Clone(left.cols), right.cols...),
	}
	nilRight := make([]*string, len(right.cols))
	for _, lr := range left.rows {
		matched := false
		for _, rr := range right.rows {
			combined := make([]*string, 0, len(lr)+len(rr))
			combined = append(combined, lr...)
			combined = append(combined, rr...)
			ok := true
			if len(onCond) > 0 {
				var err *pgError
				if ok, err = s.evalBool(onCond, out, combined); err != nil {
					return nil, err
				}
			}
			if ok {
				matched = true
				out.rows = append(out.rows, combined)
			}
		}
		if !matched && (joinType == "left" || joinType == "full") {
			combined := make([]*string, 0, len(lr)+len(nilRight))
			combined = append(combined, lr...)
			combined = append(combined, nilRight...)
			out.rows = append(out.rows, combined)
		}
	}
	return out, nil
}

// emptyColumns describes the columns a SELECT from an empty table returns.
func emptyColumns(items [][]token, src *table) []column {
	var cols []column
	for _, item := range items {
		expr, alias := splitAlias(item)
		if isStarExpr(expr) && src != nil {
			cols = append(cols, src.cols...)
			continue
		}
		name := cmp.Or(alias, colName(expr))
		oid := uint32(oidText)
		if src != nil {
			oid = columnOID(src, name)
		}
		cols = append(cols, column{name: name, oid: oid})
	}
	return cols
}

// splitAlias separates "expr AS alias" or "expr alias".
func splitAlias(item []token) (expr []token, alias string) {
	n := len(item)
	if n >= 3 && item[n-2].kind == tokWord && item[n-2].text == "as" {
		return item[:n-2], item[n-1].text
	}
	if n >= 2 && (item[n-1].kind == tokWord || item[n-1].kind == tokIdent) && item[n-2].kind != tokPunct &&
		item[n-1].text != "end" && !isKeywordValue(item[n-1].text) && !isPrefixKeyword(item[n-2]) {
		return item[:n-1], item[n-1].text
	}
	return item, ""
}

func isPrefixKeyword(t token) bool {
	if t.kind != tokWord {
		return false
	}
	switch t.text {
	case "and", "or", "not", "is", "in", "like", "ilike", "between", "case", "when", "then", "else":
		return true
	default:
		return false
	}
}

func isKeywordValue(w string) bool {
	switch w {
	case "null", "true", "false", "current_user", "session_user", "user", "current_role", "current_catalog", "current_schema",
		"current_date", "current_timestamp", "localtimestamp":
		return true
	default:
		return false
	}
}

// colName is the column name PostgreSQL gives an unaliased expression.
func colName(expr []token) string {
	if len(expr) == 0 {
		return "?column?"
	}
	t := expr[0]
	if len(expr) >= 3 && expr[1].text == "." {
		t = expr[2]
	}
	if t.kind == tokWord || t.kind == tokIdent {
		return t.text
	}
	return "?column?"
}

func columnOID(t *table, name string) uint32 {
	for _, c := range t.cols {
		if c.name == name {
			return c.oid
		}
	}
	return oidText
}
