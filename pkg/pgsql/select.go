package pgsql

import (
	"bytes"
	"cmp"
	"crypto/md5" //nolint:gosec // SQL md5() is MD5
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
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

// value is an evaluated expression: its value (nil for NULL), type, and
// the column name PostgreSQL gives it.
type value struct {
	v    *string
	name string
	oid  uint32
}

func textValue(v string) value { return value{v: &v, name: "?column?", oid: oidText} }

// eval evaluates an expression for one row of src (both may be nil).
func (s *session) eval(expr []token, src *table, row []*string) (value, *pgError) {
	// Casts at paren depth 0 change nothing here but the type a client sees.
	var cast string
	depth := 0
	for k := 0; k < len(expr); k++ {
		switch expr[k].text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		default:
		}
		if depth > 0 || expr[k].text != "::" || k+1 == len(expr) {
			continue
		}
		end := k + 2
		cast = expr[k+1].text
		// Schema-qualified type name, e.g. ::pg_catalog.regclass.
		if end+1 < len(expr) && expr[end].text == "." && (expr[end+1].kind == tokWord || expr[end+1].kind == tokIdent) {
			cast = expr[end+1].text
			end += 2
		}
		// Multi-word SQL type names like "character varying", "double precision", "timestamp with time zone".
		typeWords := []string{"varying", "precision", "with", "without", "time", "zone"}
		for end < len(expr) && expr[end].kind == tokWord && slices.Contains(typeWords, expr[end].text) {
			end++
		}
		if end < len(expr) && expr[end].text == "(" {
			for end < len(expr) && expr[end].text != ")" {
				end++
			}
			end++
		}
		// Array suffix [].
		for end+1 < len(expr) && expr[end].text == "[" && expr[end+1].text == "]" {
			end += 2
		}
		expr = append(expr[:k:k], expr[min(end, len(expr)):]...)
		k--
	}
	v, err := s.evalExpr(expr, src, row)
	if err == nil && cast != "" {
		v.oid = typeOID(cast)
	}
	return v, err
}

func (s *session) evalExpr(expr []token, src *table, row []*string) (value, *pgError) {
	if len(expr) == 0 {
		return value{}, sqlErr("42601", "syntax error at end of input")
	}
	if expr[0].text == "(" && matching(expr, 0) == len(expr)-1 {
		return s.eval(expr[1:len(expr)-1], src, row)
	}
	if expr[0].kind == tokWord && expr[0].text == "case" && matchingCase(expr, 0) == len(expr)-1 {
		return s.evalCase(expr[1:len(expr)-1], src, row)
	}
	if hasTopBoolOp(expr) {
		ok, err := s.evalBool(expr, src, row)
		if err != nil {
			return value{}, err
		}
		return value{v: new(boolText(ok)), name: "?column?", oid: oidBool}, nil
	}
	if parts := splitTop(expr, "||"); len(parts) > 1 {
		return s.evalConcat(parts, src, row)
	}
	if v, handled, err := s.evalArith(expr, src, row); handled {
		return v, err
	}
	t := expr[0]
	if len(expr) == 1 {
		return s.evalSingle(t, src, row)
	}
	if (t.text == "-" || t.text == "+") && t.kind == tokPunct {
		return s.evalUnarySign(t.text, expr[1:], src, row)
	}
	if t.kind == tokWord && t.text == "cast" && len(expr) >= 5 && expr[1].text == "(" && matching(expr, 1) == len(expr)-1 {
		if v, handled, err := s.evalCast(expr[2:len(expr)-1], src, row); handled {
			return v, err
		}
	}
	if len(expr) == 3 && expr[1].text == "." && src != nil { // table.column
		return s.qualifiedWord(expr[0].text, expr[2], src, row)
	}
	return s.evalCallExpr(expr, src, row)
}

func matchingCase(expr []token, start int) int {
	depth := 0
	for k := start; k < len(expr); k++ {
		if expr[k].kind != tokWord {
			continue
		}
		switch expr[k].text {
		case "case":
			depth++
		case "end":
			depth--
			if depth == 0 {
				return k
			}
		default:
		}
	}
	return len(expr)
}

func (s *session) evalCase(inner []token, src *table, row []*string) (value, *pgError) {
	// Split inner into optional base expr, WHEN/THEN pairs, and optional ELSE.
	type branch struct {
		when []token
		then []token
	}
	var baseExpr, elseExpr []token
	var branches []branch
	depth, caseDepth := 0, 0
	state := "base" // base, when, then, else
	segStart := 0
	var curWhen []token
	flush := func(end int) {
		seg := inner[segStart:end]
		switch state {
		case "base":
			baseExpr = seg
		case "when":
			curWhen = seg
		case "then":
			branches = append(branches, branch{when: curWhen, then: seg})
		case "else":
			elseExpr = seg
		default:
		}
	}
	for k, tok := range inner {
		switch {
		case tok.text == "(":
			depth++
		case tok.text == ")":
			if depth > 0 {
				depth--
			}
		case tok.kind == tokWord && tok.text == "case":
			caseDepth++
		case tok.kind == tokWord && tok.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth == 0 && caseDepth == 0 && tok.kind == tokWord && (tok.text == "when" || tok.text == "then" || tok.text == "else"):
			flush(k)
			state = tok.text
			segStart = k + 1
		default:
		}
	}
	flush(len(inner))

	var baseVal value
	hasBase := len(baseExpr) > 0
	if hasBase {
		var err *pgError
		if baseVal, err = s.eval(baseExpr, src, row); err != nil {
			return value{}, err
		}
	}
	for _, br := range branches {
		var matched bool
		if hasBase {
			wv, err := s.eval(br.when, src, row)
			if err != nil {
				return value{}, err
			}
			matched = baseVal.v != nil && wv.v != nil && compareValues(*baseVal.v, baseVal.oid, *wv.v, wv.oid) == 0
		} else {
			var err *pgError
			if matched, err = s.evalBool(br.when, src, row); err != nil {
				return value{}, err
			}
		}
		if matched {
			v, err := s.eval(br.then, src, row)
			if err != nil {
				return value{}, err
			}
			v.name = "case"
			return v, nil
		}
	}
	if len(elseExpr) > 0 {
		v, err := s.eval(elseExpr, src, row)
		if err != nil {
			return value{}, err
		}
		v.name = "case"
		return v, nil
	}
	return value{name: "case", oid: oidText}, nil
}

func (s *session) evalArith(expr []token, src *table, row []*string) (value, bool, *pgError) {
	// Scan right-to-left for lowest precedence (+, -), then (*, /), skipping
	// unary signs and tokens inside parens or CASE...END.
	for _, ops := range [][]string{{"+", "-"}, {"*", "/"}} {
		idx := findArithOp(expr, ops)
		if idx < 0 {
			continue
		}
		lv, err := s.eval(expr[:idx], src, row)
		if err != nil {
			return value{}, true, err
		}
		rv, err := s.eval(expr[idx+1:], src, row)
		if err != nil {
			return value{}, true, err
		}
		val, err := applyArith(expr[idx].text, lv, rv)
		return val, true, err
	}
	return value{}, false, nil
}

func findArithOp(expr []token, ops []string) int {
	depth, caseDepth := 0, 0
	for k := len(expr) - 1; k >= 1; k-- {
		tok := expr[k]
		switch {
		case tok.text == ")":
			depth++
		case tok.text == "(":
			if depth > 0 {
				depth--
			}
		case tok.kind == tokWord && tok.text == "end":
			caseDepth++
		case tok.kind == tokWord && tok.text == "case":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0 || tok.kind != tokPunct:
		case !slices.Contains(ops, tok.text):
		case expr[k-1].kind == tokPunct && expr[k-1].text != ")":
			// unary sign after an operator
		default:
			return k
		}
	}
	return -1
}

func applyArith(op string, lv, rv value) (value, *pgError) {
	if lv.v == nil || rv.v == nil {
		return value{name: "?column?", oid: oidInt4}, nil
	}
	li, lIntErr := strconv.ParseInt(*lv.v, 10, 64)
	ri, rIntErr := strconv.ParseInt(*rv.v, 10, 64)
	if lIntErr == nil && rIntErr == nil {
		if op == "/" && ri == 0 {
			return value{}, sqlErr("22012", "division by zero")
		}
		var out int64
		switch op {
		case "+":
			out = li + ri
		case "-":
			out = li - ri
		case "*":
			out = li * ri
		case "/":
			out = li / ri
		default:
		}
		oid := uint32(oidInt4)
		if lv.oid == oidInt8 || rv.oid == oidInt8 {
			oid = oidInt8
		}
		return value{v: new(strconv.FormatInt(out, 10)), name: "?column?", oid: oid}, nil
	}
	lf, lErr := strconv.ParseFloat(*lv.v, 64)
	rf, rErr := strconv.ParseFloat(*rv.v, 64)
	if lErr != nil || rErr != nil {
		return value{}, sqlErr("22P02", "invalid input syntax for type numeric")
	}
	if op == "/" && rf == 0 {
		return value{}, sqlErr("22012", "division by zero")
	}
	var out float64
	switch op {
	case "+":
		out = lf + rf
	case "-":
		out = lf - rf
	case "*":
		out = lf * rf
	case "/":
		out = lf / rf
	default:
	}
	return value{v: new(strconv.FormatFloat(out, 'f', -1, 64)), name: "?column?", oid: 1700}, nil
}

func (s *session) evalConcat(parts [][]token, src *table, row []*string) (value, *pgError) {
	var b strings.Builder
	for _, p := range parts {
		v, err := s.eval(p, src, row)
		if err != nil {
			return value{}, err
		}
		if v.v == nil {
			return value{name: "?column?", oid: oidText}, nil
		}
		b.WriteString(*v.v)
	}
	return textValue(b.String()), nil
}

func (s *session) evalSingle(t token, src *table, row []*string) (value, *pgError) {
	switch t.kind {
	case tokString:
		return textValue(t.text), nil
	case tokNumber:
		v := textValue(t.text)
		v.oid = oidInt4
		if strings.Contains(t.text, ".") {
			v.oid = 1700
		}
		return v, nil
	case tokWord, tokIdent:
		return s.word(t, src, row)
	default:
		return value{}, syntaxErr(t)
	}
}

func (s *session) evalUnarySign(op string, rest []token, src *table, row []*string) (value, *pgError) {
	v, err := s.eval(rest, src, row)
	if err != nil {
		return value{}, err
	}
	if v.v != nil && op == "-" {
		if after, ok := strings.CutPrefix(*v.v, "-"); ok {
			v.v = new(after)
		} else {
			v.v = new("-" + *v.v)
		}
	}
	return v, nil
}

func (s *session) evalCast(inner []token, src *table, row []*string) (value, bool, *pgError) {
	depth := 0
	for k, tok := range slices.Backward(inner) {
		switch tok.text {
		case ")":
			depth++
		case "(":
			depth--
		default:
		}
		if depth == 0 && tok.kind == tokWord && tok.text == "as" && k+1 < len(inner) {
			v, err := s.eval(inner[:k], src, row)
			if err != nil {
				return value{}, true, err
			}
			v.oid = typeOID(inner[k+1].text)
			return v, true, nil
		}
	}
	return value{}, false, nil
}

func (s *session) evalCallExpr(expr []token, src *table, row []*string) (value, *pgError) {
	name, _, k := qualifiedName(expr, 0)
	if name == "" || k == len(expr) || expr[k].text != "(" {
		return value{}, syntaxErr(expr[1])
	}
	var args []*string
	var argOIDs []uint32
	if inner := expr[k+1:]; len(inner) > 0 && inner[0].text != ")" {
		for _, a := range splitTop(inner, ",") {
			if len(a) == 1 && a[0].text == "*" {
				continue
			}
			v, err := s.eval(a, src, row)
			if err != nil {
				return value{}, err
			}
			args = append(args, v.v)
			argOIDs = append(argOIDs, v.oid)
		}
	}
	v, oid, err := s.call(name, args, argOIDs, expr[0].pos)
	return value{v: v, name: name, oid: oid}, err
}

// hasTopBoolOp reports whether expr contains a top-level boolean or comparison operator.
func hasTopBoolOp(expr []token) bool {
	if len(expr) > 1 && expr[0].kind == tokWord && expr[0].text == "not" {
		return true
	}
	depth, caseDepth := 0, 0
	for _, t := range expr {
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			if depth > 0 {
				depth--
			}
		case t.kind == tokWord && t.text == "case":
			caseDepth++
		case t.kind == tokWord && t.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0:
		case t.kind == tokPunct && slices.Contains([]string{"=", "<>", "!=", "<", "<=", ">", ">=", "~", "!~", "~*", "!~*"}, t.text):
			return true
		case t.kind == tokWord && slices.Contains([]string{"and", "or", "is", "in", "like", "ilike"}, t.text):
			return true
		default:
		}
	}
	return false
}

// evalBool evaluates a SQL boolean expression (WHERE clause or predicate).
func (s *session) evalBool(expr []token, src *table, row []*string) (bool, *pgError) {
	for len(expr) >= 2 && expr[0].text == "(" && matching(expr, 0) == len(expr)-1 {
		expr = expr[1 : len(expr)-1]
	}
	if len(expr) == 0 {
		return false, sqlErr("42601", "syntax error at end of input")
	}
	if parts := splitTopWord(expr, "or"); len(parts) > 1 {
		return s.evalBoolList(parts, false, src, row)
	}
	if parts := splitTopWord(expr, "and"); len(parts) > 1 {
		return s.evalBoolList(parts, true, src, row)
	}
	if expr[0].kind == tokWord && expr[0].text == "not" && len(expr) > 1 {
		ok, err := s.evalBool(expr[1:], src, row)
		return !ok, err
	}
	if ok, handled, err := s.evalIsPredicate(expr, src, row); handled {
		return ok, err
	}
	if ok, handled, err := s.evalBinaryPred(expr, src, row); handled {
		return ok, err
	}
	v, err := s.eval(expr, src, row)
	if err != nil {
		return false, err
	}
	return isTruthy(v.v), nil
}

func (s *session) evalBoolList(parts [][]token, requireAll bool, src *table, row []*string) (bool, *pgError) {
	for _, p := range parts {
		ok, err := s.evalBool(p, src, row)
		if err != nil {
			return false, err
		}
		if requireAll && !ok {
			return false, nil
		}
		if !requireAll && ok {
			return true, nil
		}
	}
	return requireAll, nil
}

func (s *session) evalIsPredicate(expr []token, src *table, row []*string) (ok, handled bool, err *pgError) {
	n := len(expr)
	if n < 3 {
		return false, false, nil
	}
	neg, kwIdx := false, n-2
	if n >= 4 && expr[n-2].kind == tokWord && expr[n-2].text == "not" && expr[n-3].kind == tokWord && expr[n-3].text == "is" {
		neg, kwIdx = true, n-3
	}
	if expr[kwIdx].kind != tokWord || expr[kwIdx].text != "is" || expr[n-1].kind != tokWord {
		return false, false, nil
	}
	v, evalErr := s.eval(expr[:kwIdx], src, row)
	if evalErr != nil {
		return false, true, evalErr
	}
	var match bool
	switch expr[n-1].text {
	case "null":
		match = v.v == nil
	case "true":
		match = isTruthy(v.v)
	case "false":
		match = v.v != nil && !isTruthy(v.v)
	default:
		return false, true, syntaxErr(expr[n-1])
	}
	if neg {
		return !match, true, nil
	}
	return match, true, nil
}

func (s *session) evalBinaryPred(expr []token, src *table, row []*string) (ok, handled bool, err *pgError) {
	depth, caseDepth := 0, 0
	for k, tok := range expr {
		switch {
		case tok.text == "(":
			depth++
			continue
		case tok.text == ")":
			if depth > 0 {
				depth--
			}
			continue
		case tok.kind == tokWord && tok.text == "case":
			caseDepth++
			continue
		case tok.kind == tokWord && tok.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
			continue
		case depth > 0 || caseDepth > 0:
			continue
		default:
		}
		if tok.kind == tokWord && tok.text == "not" && k+1 < len(expr) && expr[k+1].kind == tokWord {
			switch expr[k+1].text {
			case "in":
				res, predErr := s.evalIn(expr[:k], expr[k+2:], true, src, row)
				return res, true, predErr
			case "like":
				res, predErr := s.evalLike(expr[:k], expr[k+2:], false, true, src, row)
				return res, true, predErr
			case "ilike":
				res, predErr := s.evalLike(expr[:k], expr[k+2:], true, true, src, row)
				return res, true, predErr
			default:
			}
		}
		if tok.kind == tokWord {
			switch tok.text {
			case "in":
				res, predErr := s.evalIn(expr[:k], expr[k+1:], false, src, row)
				return res, true, predErr
			case "like":
				res, predErr := s.evalLike(expr[:k], expr[k+1:], false, false, src, row)
				return res, true, predErr
			case "ilike":
				res, predErr := s.evalLike(expr[:k], expr[k+1:], true, false, src, row)
				return res, true, predErr
			default:
			}
		}
		if tok.kind == tokPunct {
			switch tok.text {
			case "=", "<>", "!=", "<", "<=", ">", ">=":
				res, predErr := s.evalCompare(tok.text, expr[:k], expr[k+1:], src, row)
				return res, true, predErr
			case "~", "!~", "~*", "!~*":
				res, predErr := s.evalRegex(tok.text, expr[:k], expr[k+1:], src, row)
				return res, true, predErr
			default:
			}
		}
	}
	return false, false, nil
}

func (s *session) evalCompare(op string, lhsExpr, rhsExpr []token, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	c := compareValues(*lhs.v, lhs.oid, *rhs.v, rhs.oid)
	switch op {
	case "=":
		return c == 0, nil
	case "<>", "!=":
		return c != 0, nil
	case "<":
		return c < 0, nil
	case "<=":
		return c <= 0, nil
	case ">":
		return c > 0, nil
	case ">=":
		return c >= 0, nil
	default:
		return false, nil
	}
}

func (s *session) evalRegex(op string, lhsExpr, rhsExpr []token, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	pat := *rhs.v
	if op == "~*" || op == "!~*" {
		pat = "(?i)" + pat
	}
	re, reErr := regexp.Compile(pat)
	if reErr != nil {
		return false, sqlErr("2201B", "invalid regular expression: "+reErr.Error())
	}
	matched := re.MatchString(*lhs.v)
	if op == "!~" || op == "!~*" {
		return !matched, nil
	}
	return matched, nil
}

func (s *session) evalIn(lhsExpr, rhsExpr []token, negate bool, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if len(rhsExpr) == 0 {
		return false, sqlErr("42601", "syntax error at end of input")
	}
	if len(rhsExpr) < 2 || rhsExpr[0].text != "(" {
		return false, syntaxErr(rhsExpr[0])
	}
	if lhs.v == nil {
		return false, nil
	}
	matched, sawNull := false, false
	for _, item := range splitTop(rhsExpr[1:], ",") {
		if len(item) == 0 {
			continue
		}
		v, err := s.eval(item, src, row)
		if err != nil {
			return false, err
		}
		if v.v == nil {
			sawNull = true
			continue
		}
		if compareValues(*lhs.v, lhs.oid, *v.v, v.oid) == 0 {
			matched = true
		}
	}
	if negate {
		return !matched && !sawNull, nil
	}
	return matched, nil
}

func (s *session) evalLike(lhsExpr, rhsExpr []token, foldCase, negate bool, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	matched := matchLike(*lhs.v, *rhs.v, foldCase)
	if negate {
		return !matched, nil
	}
	return matched, nil
}

func matchLike(s, pat string, foldCase bool) bool {
	var b strings.Builder
	b.WriteString("(?s")
	if foldCase {
		b.WriteByte('i')
	}
	b.WriteString(")^")
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			if i+1 < len(pat) {
				i++
				b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
			}
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

func splitTopWord(toks []token, kw string) [][]token {
	var out [][]token
	depth, caseDepth, start := 0, 0, 0
	between := false
	for k, t := range toks {
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			if depth > 0 {
				depth--
			}
		case t.kind == tokWord && t.text == "case":
			caseDepth++
		case t.kind == tokWord && t.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0 || t.kind != tokWord:
		case kw == "and" && t.text == "between":
			between = true
		case kw == "and" && between && t.text == "and":
			between = false
		case t.text == kw:
			out = append(out, toks[start:k])
			start = k + 1
		default:
		}
	}
	return append(out, toks[start:])
}

func isTruthy(v *string) bool {
	if v == nil {
		return false
	}
	switch strings.ToLower(*v) {
	case "t", "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

func isNumericOID(oid uint32) bool {
	return oid == oidInt4 || oid == oidInt8 || oid == oidOID || oid == oidFloat8 || oid == 1700
}

func compareValues(a string, aOID uint32, b string, bOID uint32) int {
	if isNumericOID(aOID) || isNumericOID(bOID) {
		af, aErr := strconv.ParseFloat(a, 64)
		bf, bErr := strconv.ParseFloat(b, 64)
		if aErr == nil && bErr == nil {
			return cmp.Compare(af, bf)
		}
	}
	if aOID == oidBool || bOID == oidBool {
		ab, bb := isTruthy(&a), isTruthy(&b)
		if ab == bb {
			return 0
		}
		if !ab {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// qualifiedWord resolves alias.column against src, preferring columns tagged
// with alias when a JOIN combined multiple tables.
func (s *session) qualifiedWord(alias string, t token, src *table, row []*string) (value, *pgError) {
	if src != nil {
		for c, col := range src.cols {
			if col.table == alias && col.name == t.text {
				v := value{name: col.name, oid: col.oid}
				if c < len(row) {
					v.v = row[c]
				}
				return v, nil
			}
		}
	}
	return s.word(t, src, row)
}

// word evaluates a lone keyword or column reference.
func (s *session) word(t token, src *table, row []*string) (value, *pgError) {
	if t.kind == tokWord {
		named := func(v string, oid uint32) (value, *pgError) { return value{v: &v, name: t.text, oid: oid}, nil }
		switch t.text {
		case "null":
			return value{name: "?column?", oid: oidText}, nil
		case "true", "false":
			return value{v: new(t.text[:1]), name: "bool", oid: oidBool}, nil
		case "current_user", "session_user", "user", "current_role":
			return named(s.user, oidName)
		case "current_catalog":
			return named(s.database, oidName)
		case "current_schema":
			return named("public", oidName)
		case "current_timestamp", "localtimestamp":
			return named(pgTime(time.Now()), oidTstz)
		case "current_date":
			return named(time.Now().UTC().Format("2006-01-02"), 1082)
		default:
		}
	}
	if src != nil {
		for c, col := range src.cols {
			if col.name == t.text {
				v := value{name: col.name, oid: col.oid}
				if c < len(row) {
					v.v = row[c]
				}
				return v, nil
			}
		}
	}
	return value{}, &pgError{
		Severity: "ERROR", Code: "42703", Message: `column "` + t.text + `" does not exist`, Position: t.pos,
		File: "parse_relation.c", Line: 3722, Routine: "errorMissingColumn",
	}
}

// call evaluates a function call.
func (s *session) call(name string, args []*string, argOIDs []uint32, pos int) (v *string, oid uint32, err *pgError) {
	if slices.Contains(fileFuncs, name) {
		return s.fileCall(name, args)
	}
	if val, ok, perr := s.callMetadata(name, args, argOIDs); ok {
		return val.v, val.oid, perr
	}
	if val, ok, perr := s.callScalar(name, args, argOIDs); ok {
		return val.v, val.oid, perr
	}
	s.c.mu.Lock()
	sym, ok := s.c.functions[name]
	s.c.mu.Unlock()
	if ok {
		return s.callUser(name, sym, argString(args, 0))
	}
	types := make([]string, len(argOIDs))
	for k, o := range argOIDs {
		types[k] = typeName(o)
	}
	e := &pgError{
		Severity: "ERROR", Code: "42883", Message: "function " + name + "(" + strings.Join(types, ", ") + ") does not exist", Position: pos,
		Hint: "No function matches the given name and argument types. You might need to add explicit type casts.",
		File: "parse_func.c", Line: 629, Routine: "ParseFuncOrColumn",
	}
	return nil, oidText, e
}

func argString(args []*string, n int) string {
	if n < len(args) && args[n] != nil {
		return *args[n]
	}
	return ""
}

func (s *session) callMetadata(name string, args []*string, argOIDs []uint32) (val value, handled bool, err *pgError) {
	switch name {
	case "version":
		return value{v: new(s.in.Version), oid: oidText}, true, nil
	case "current_database":
		return value{v: new(s.database), oid: oidName}, true, nil
	case "current_schema":
		return value{v: new("public"), oid: oidName}, true, nil
	case "current_user", "session_user", "user":
		return value{v: new(s.user), oid: oidName}, true, nil
	case "pg_backend_pid":
		return value{v: new(strconv.Itoa(s.pid)), oid: oidInt4}, true, nil
	case "inet_server_addr", "inet_client_addr":
		addr := s.localAddr
		if name == "inet_client_addr" {
			addr = s.remoteAddr
		}
		host, _ := splitAddr(addr)
		return value{v: new(host), oid: 869}, true, nil
	case "inet_server_port":
		return value{v: new(strconv.Itoa(Port)), oid: oidInt4}, true, nil
	case "inet_client_port":
		_, port := splitAddr(s.remoteAddr)
		return value{v: new(port), oid: oidInt4}, true, nil
	case "now", "transaction_timestamp", "statement_timestamp", "clock_timestamp":
		return value{v: new(pgTime(time.Now())), oid: oidTstz}, true, nil
	case "pg_postmaster_start_time":
		return value{v: new(pgTime(s.in.Started)), oid: oidTstz}, true, nil
	case "pg_typeof":
		var oid uint32 = oidText
		if len(argOIDs) > 0 && argOIDs[0] != 0 {
			oid = argOIDs[0]
		}
		return value{v: new(sqlTypeName(oid)), oid: 2206}, true, nil // regtype
	case "pg_is_in_recovery":
		return value{v: new("f"), oid: oidBool}, true, nil
	case "pg_has_role":
		user, role := s.user, argString(args, 0)
		if len(args) >= 3 {
			user, role = argString(args, 0), argString(args, 1)
		}
		s.c.mu.Lock()
		ok := s.roleHasRoleLocked(user, role)
		s.c.mu.Unlock()
		return value{v: new(boolText(ok)), oid: oidBool}, true, nil
	case "has_database_privilege", "has_table_privilege", "has_schema_privilege", "has_function_privilege",
		"pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf",
		"pg_table_is_visible", "pg_schema_is_visible", "pg_function_is_visible", "pg_type_is_visible":
		return value{v: new("t"), oid: oidBool}, true, nil
	case "current_schemas":
		var first *string
		if len(args) > 0 {
			first = args[0]
		}
		if isTruthy(first) {
			return value{v: new("{pg_catalog,public}"), oid: oidText}, true, nil
		}
		return value{v: new("{public}"), oid: oidText}, true, nil
	case "pg_database_size":
		if len(args) == 1 && args[0] == nil {
			return value{oid: oidInt8}, true, nil
		}
		v, oid, perr := s.databaseSize(argString(args, 0), len(argOIDs) > 0 && isNumericOID(argOIDs[0]))
		return value{v: v, oid: oid}, true, perr
	case "pg_relation_size", "pg_total_relation_size", "pg_table_size", "pg_indexes_size":
		return value{v: new("16384"), oid: oidInt8}, true, nil
	case "pg_size_pretty":
		n, _ := strconv.ParseInt(argString(args, 0), 10, 64) //nolint:errcheck // non-numeric formats as 0 bytes
		return value{v: new(formatSizePretty(n)), oid: oidText}, true, nil
	case "pg_encoding_to_char":
		return value{v: new("UTF8"), oid: oidName}, true, nil
	case "pg_get_userbyid":
		return value{v: new(s.roleNameByOID(parseOID(argString(args, 0)))), oid: oidName}, true, nil
	case "shobj_description", "obj_description":
		return value{oid: oidText}, true, nil
	case "current_setting":
		if v, ok := s.settings()[strings.ToLower(argString(args, 0))]; ok {
			return value{v: new(v), oid: oidText}, true, nil
		}
		return value{oid: oidText}, true, sqlErr("42704", `unrecognized configuration parameter "`+argString(args, 0)+`"`)
	default:
		return value{}, false, nil
	}
}

func (s *session) callScalar(name string, args []*string, argOIDs []uint32) (val value, handled bool, err *pgError) {
	switch name {
	case "format":
		if len(args) == 0 || !s.in.versionAtLeast(9, 1) {
			return value{}, false, nil
		}
		// Describe substitutes NULL for unbound parameters. The result
		// type is text even when those values could not be formatted.
		if s.describing || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		v, err := sqlFormat(*args[0], args[1:])
		return value{v: v, oid: oidText}, true, err
	case "quote_ident":
		return value{v: new(`"` + strings.ReplaceAll(argString(args, 0), `"`, `""`) + `"`), oid: oidText}, true, nil
	case "quote_literal":
		if len(args) == 0 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		return value{v: new("'" + strings.ReplaceAll(argString(args, 0), "'", "''") + "'"), oid: oidText}, true, nil
	case "coalesce":
		for k, a := range args {
			if a != nil {
				oid := uint32(oidText)
				if k < len(argOIDs) {
					oid = argOIDs[k]
				}
				return value{v: new(*a), oid: oid}, true, nil
			}
		}
		return value{oid: oidText}, true, nil
	case "nullif":
		if len(args) < 2 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		if args[1] != nil && *args[0] == *args[1] {
			return value{oid: oidText}, true, nil
		}
		oid := uint32(oidText)
		if len(argOIDs) > 0 {
			oid = argOIDs[0]
		}
		return value{v: new(*args[0]), oid: oid}, true, nil
	case "array_to_string":
		if len(args) == 0 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		return value{v: new(*args[0]), oid: oidText}, true, nil
	case "md5":
		sum := md5.Sum([]byte(argString(args, 0))) //nolint:gosec // SQL md5()
		return value{v: new(hex.EncodeToString(sum[:])), oid: oidText}, true, nil
	case "upper", "lower", "length", "chr", "concat", "substr", "substring", "replace", "trim":
		return value{v: strFunc(name, args), oid: oidText}, true, nil
	case "decode":
		b, decErr := decode(argString(args, 0), argString(args, 1))
		return value{v: new(string(b)), oid: oidBytea}, true, decErr
	case "encode":
		return value{v: new(encode([]byte(argString(args, 0)), argString(args, 1))), oid: oidText}, true, nil
	case "convert_from":
		return value{v: new(argString(args, 0)), oid: oidText}, true, nil
	case "convert_to":
		return value{v: new(argString(args, 0)), oid: oidBytea}, true, nil
	case "pg_sleep":
		d, _ := strconv.ParseFloat(argString(args, 0), 64) //nolint:errcheck // a bad argument sleeps no time
		select {
		case <-time.After(min(time.Duration(d*float64(time.Second)), maxSleep)):
		case <-s.ctx.Done():
		}
		return value{v: new(""), oid: oidVoid}, true, nil
	default:
		return value{}, false, nil
	}
}

// fileFuncs read and write server files, as superusers may.
var fileFuncs = []string{
	"pg_read_file", "pg_read_binary_file", "pg_ls_dir",
	"lo_import", "lo_create", "lo_creat", "lo_from_bytea", "lo_put", "lo_get", "lo_export", "lo_unlink",
}

// fileCall evaluates one of fileFuncs.
func (s *session) fileCall(name string, args []*string) (v *string, oid uint32, err *pgError) {
	arg := func(n int) string {
		if n < len(args) && args[n] != nil {
			return *args[n]
		}
		return ""
	}
	switch name {
	case "pg_read_file", "pg_read_binary_file":
		if !s.canReadFiles() {
			return nil, oidText, denied(name)
		}
		p := s.absPath(arg(0))
		data, err := s.b.ReadFile(p)
		if err != nil {
			return nil, oidText, fileError(`could not open file "%s" for reading`, p, err)
		}
		if len(args) >= 3 {
			off, _ := strconv.Atoi(arg(1)) //nolint:errcheck // a bad offset reads from the start
			n, _ := strconv.Atoi(arg(2))   //nolint:errcheck // a bad length reads nothing
			off = min(max(off, 0), len(data))
			data = data[off:min(off+max(n, 0), len(data))]
		}
		if name == "pg_read_binary_file" {
			return new(string(data)), oidBytea, nil
		}
		return new(string(data)), oidText, nil
	case "pg_ls_dir":
		if !s.canReadFiles() {
			return nil, oidText, denied(name)
		}
		out, code := s.b.Run("SELECT pg_ls_dir('"+arg(0)+"')", "ls -1a "+shellQuote(s.absPath(arg(0))))
		if code != 0 {
			return nil, oidText, sqlErr("58P01", `could not open directory "`+arg(0)+`": No such file or directory`)
		}
		first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return new(first), oidText, nil
	case "lo_import":
		if !s.canReadFiles() {
			return nil, oidOID, denied(name)
		}
		data, err := s.b.ReadFile(arg(0))
		if err != nil {
			return nil, oidOID, fileError(`could not open server file "%s"`, arg(0), err)
		}
		oid, perr := s.putObject(0, 0, data, true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_create", "lo_creat":
		want, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // 0 picks an OID
		oid, perr := s.putObject(uint32(want), 0, nil, true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_from_bytea":
		want, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // 0 picks an OID
		oid, perr := s.putObject(uint32(want), 0, []byte(arg(1)), true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_put":
		id, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // a bad OID matches no object
		off, _ := strconv.Atoi(arg(1))             //nolint:errcheck // a bad offset writes at 0
		if s.object(uint32(id)) == nil {
			return nil, oidVoid, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		_, perr := s.putObject(uint32(id), off, []byte(arg(2)), false)
		return new(""), oidVoid, perr
	case "lo_get":
		id, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // a bad OID matches no object
		data := s.object(uint32(id))
		if data == nil {
			return nil, oidBytea, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		return new(string(*data)), oidBytea, nil
	case "lo_export":
		if !s.canWriteFiles() {
			return nil, oidInt4, denied(name)
		}
		data := s.object(parseOID(arg(0)))
		if data == nil {
			return nil, oidInt4, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		if err := s.b.WriteFile(arg(1), *data); err != nil {
			return nil, oidInt4, fileError(`could not create server file "%s"`, arg(1), err)
		}
		return new("1"), oidInt4, nil
	case "lo_unlink":
		s.c.mu.Lock()
		delete(s.c.objects, parseOID(arg(0)))
		s.c.recount()
		s.c.mu.Unlock()
		return new("1"), oidInt4, nil
	default:
		return nil, oidText, nil
	}
}

// callUser runs a function the client created: a sys_eval-style C function
// from a library it dropped, or SQL that runs a program.
func (s *session) callUser(name, sym, arg string) (v *string, oid uint32, err *pgError) {
	stmt := "SELECT " + name + "('" + strings.ReplaceAll(arg, "'", "''") + "')"
	if cmd, ok := strings.CutPrefix(sym, "program:"); ok {
		if _, code := s.b.Run(stmt, cmd); code != 0 {
			return nil, oidVoid, programFailed(cmd, code)
		}
		return new(""), oidVoid, nil
	}
	out, code := s.b.Run(stmt, arg)
	switch {
	case strings.Contains(sym, "eval"):
		return new(strings.TrimRight(out, "\n")), oidText, nil
	default: // sys_exec, system: the exit status
		return new(strconv.Itoa(code)), oidInt4, nil
	}
}

func typeName(oid uint32) string {
	switch oid {
	case oidInt4:
		return "integer"
	case oidInt8:
		return "bigint"
	case oidBool:
		return "boolean"
	case oidBytea:
		return "bytea"
	case oidOID:
		return "oid"
	case oidFloat8:
		return "double precision"
	case 1700:
		return "numeric"
	default:
		return "unknown"
	}
}

func parseOID(s string) uint32 {
	n, _ := strconv.ParseUint(s, 10, 32) //nolint:errcheck // a bad OID matches no object
	return uint32(n)
}

// object returns a copy of large object id, or nil.
func (s *session) object(id uint32) *[]byte {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	data, ok := s.c.objects[id]
	if !ok {
		return nil
	}
	return new(bytes.Clone(data))
}

// putObject writes data at off in large object id (allocating an OID if id
// is 0), creating it if create is set, and returns its OID.
func (s *session) putObject(id uint32, off int, data []byte, create bool) (uint32, *pgError) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if id == 0 {
		id = s.c.nextOID
		s.c.nextOID++
	}
	cur, ok := s.c.objects[id]
	if !ok && !create {
		return id, nil
	}
	if off < 0 {
		off = len(cur)
	}
	grow := max(off+len(data)-len(cur), 0)
	if !ok {
		grow += objectOverhead
	}
	if len(s.c.objects) >= 256 || !s.c.reserve(grow) {
		return id, diskFull()
	}
	if need := off + len(data); need > len(cur) {
		cur = append(cur, make([]byte, need-len(cur))...)
	}
	copy(cur[off:], data)
	s.c.objects[id] = cur
	return id, nil
}

func decode(s, format string) ([]byte, *pgError) {
	switch strings.ToLower(format) {
	case "hex":
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, sqlErr("22023", "invalid hexadecimal data: odd number of digits")
		}
		return b, nil
	case "base64":
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			return nil, sqlErr("22023", "invalid symbol found while decoding base64 sequence")
		}
		return b, nil
	case "escape":
		return []byte(s), nil
	default:
		return nil, sqlErr("22023", `unrecognized encoding: "`+format+`"`)
	}
}

func encode(b []byte, format string) string {
	switch strings.ToLower(format) {
	case "hex":
		return hex.EncodeToString(b)
	case "base64":
		return base64.StdEncoding.EncodeToString(b)
	default:
		return string(b)
	}
}

// strFunc evaluates the string functions scanners use.
func strFunc(name string, args []*string) *string {
	a := make([]string, len(args))
	for k, v := range args {
		if v != nil {
			a[k] = *v
		}
	}
	at := func(n int) string {
		if n < len(a) {
			return a[n]
		}
		return ""
	}
	switch name {
	case "upper":
		return new(strings.ToUpper(at(0)))
	case "lower":
		return new(strings.ToLower(at(0)))
	case "length":
		return new(strconv.Itoa(len([]rune(at(0)))))
	case "chr":
		n, _ := strconv.ParseInt(at(0), 10, 32) //nolint:errcheck // a bad code point yields NUL
		return new(string(rune(n)))
	case "concat":
		return new(strings.Join(a, ""))
	case "replace":
		return new(strings.ReplaceAll(at(0), at(1), at(2)))
	case "trim":
		return new(strings.TrimSpace(at(0)))
	default: // substr, substring
		r := []rune(at(0))
		from, _ := strconv.Atoi(at(1)) //nolint:errcheck // a bad start reads from 1
		from = min(max(from, 1), len(r)+1)
		end := len(r) + 1
		if n, err := strconv.Atoi(at(2)); err == nil {
			end = min(from+max(n, 0), end)
		}
		return new(string(r[from-1 : end-1]))
	}
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// databaseSize implements pg_database_size(name | oid).
func (s *session) databaseSize(target string, byOID bool) (v *string, oid uint32, err *pgError) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	var matched *pgDB
	for _, db := range s.c.databases {
		if byOID {
			if strconv.FormatUint(uint64(db.oid), 10) == target {
				matched = db
				break
			}
		} else if db.name == target {
			matched = db
			break
		}
	}
	if matched == nil {
		if byOID {
			if s.in.Major >= 18 {
				return nil, oidInt8, sqlErr("42704", "database with OID "+target+" does not exist")
			}
			return nil, oidInt8, nil
		}
		return nil, oidInt8, sqlErr("3D000", `database "`+target+`" does not exist`)
	}
	var sz int64
	switch {
	case matched.isTemplate:
		sz = 7_782_915
	case matched.name == "postgres":
		sz = 8_241_667
	case matched.name == s.in.Database:
		sz = 18_456_576
	default:
		sz = 7_913_987
	}
	sz += int64(tableDataBytes(s.c.tables[matched.name]))
	return new(strconv.FormatInt(sz, 10)), oidInt8, nil
}

func formatSizePretty(n int64) string {
	switch {
	case n < 10*1024:
		return fmt.Sprintf("%d bytes", n)
	case n < 10*1024*1024:
		return fmt.Sprintf("%d kB", (n+512)/1024)
	case n < 10*1024*1024*1024:
		return fmt.Sprintf("%d MB", (n+512*1024)/(1024*1024))
	default:
		return fmt.Sprintf("%d GB", (n+512*1024*1024)/(1024*1024*1024))
	}
}

func (s *session) roleNameByOID(oid uint32) string {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	for _, r := range s.c.roles {
		if r.oid == oid {
			return r.name
		}
	}
	return "postgres"
}

// catalog returns the rows of a system catalog the server answers for.
func (s *session) catalog(name string) *table {
	switch name {
	case "pg_user", "pg_roles", "pg_authid", "pg_shadow":
		return s.catalogRoles(name)
	case "pg_database":
		t := &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "datname", oid: oidName},
				{name: "datdba", oid: oidOID},
				{name: "encoding", oid: oidInt4},
				{name: "datlocprovider", oid: oidText},
				{name: "datistemplate", oid: oidBool},
				{name: "datallowconn", oid: oidBool},
				{name: "datconnlimit", oid: oidInt4},
				{name: "datcollate", oid: oidText},
				{name: "datctype", oid: oidText},
				{name: "daticulocale", oid: oidText},
				{name: "daticurules", oid: oidText},
				{name: "dattablespace", oid: oidOID},
				{name: "datacl", oid: oidText},
			},
		}
		s.c.mu.Lock()
		for _, db := range s.c.databases {
			t.rows = append(t.rows, []*string{
				new(strconv.FormatUint(uint64(db.oid), 10)), new(db.name), new("10"), new("6"),
				new("c"), new(boolText(db.isTemplate)), new(boolText(db.allowConn)), new("-1"),
				new("en_US.UTF-8"), new("en_US.UTF-8"), nil, nil, new("1663"), nil,
			})
		}
		s.c.mu.Unlock()
		return t
	case "pg_tablespace":
		return &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "spcname", oid: oidName},
				{name: "spcowner", oid: oidOID},
				{name: "spcacl", oid: oidText},
				{name: "spcoptions", oid: oidText},
			},
			rows: [][]*string{
				{new("1663"), new("pg_default"), new("10"), nil, nil},
				{new("1664"), new("pg_global"), new("10"), nil, nil},
			},
		}
	case "pg_class", "columns", "pg_tables", "tables", "pg_stat_user_tables":
		return s.catalogRelations(name)
	case "pg_auth_members":
		t := &table{
			name: name,
			cols: []column{
				{name: "roleid", oid: oidOID},
				{name: "member", oid: oidOID},
				{name: "grantor", oid: oidOID},
				{name: "admin_option", oid: oidBool},
			},
		}
		s.c.mu.Lock()
		for _, m := range s.c.members {
			t.rows = append(t.rows, []*string{
				new(strconv.FormatUint(uint64(m.roleOID), 10)),
				new(strconv.FormatUint(uint64(m.memberOID), 10)),
				new(strconv.FormatUint(uint64(m.grantorOID), 10)),
				new(boolText(m.adminOption)),
			})
		}
		s.c.mu.Unlock()
		return t
	case "pg_namespace":
		return &table{
			name: name,
			cols: []column{{name: "oid", oid: oidOID}, {name: "nspname", oid: oidName}, {name: "nspowner", oid: oidOID}},
			rows: [][]*string{
				{new("2200"), new("public"), new("10")},
				{new("11"), new("pg_catalog"), new("10")},
				{new("13447"), new("information_schema"), new("10")},
			},
		}
	case "schemata":
		return &table{
			name: name,
			cols: []column{{name: "catalog_name", oid: oidName}, {name: "schema_name", oid: oidName}, {name: "schema_owner", oid: oidName}},
			rows: [][]*string{
				{new(s.database), new("public"), new("postgres")},
				{new(s.database), new("pg_catalog"), new("postgres")},
				{new(s.database), new("information_schema"), new("postgres")},
			},
		}
	case "pg_stat_activity":
		host, port := splitAddr(s.remoteAddr)
		now := pgTime(time.Now())
		datid := "5"
		s.c.mu.Lock()
		for _, db := range s.c.databases {
			if db.name == s.database {
				datid = strconv.FormatUint(uint64(db.oid), 10)
				break
			}
		}
		usesysid := "10"
		if r, ok := s.c.roles[s.user]; ok {
			usesysid = strconv.FormatUint(uint64(r.oid), 10)
		}
		s.c.mu.Unlock()
		startStr := pgTime(s.in.Started)
		actRows := [][]*string{{
			new(datid), new(s.database), new(strconv.Itoa(s.pid)), new(usesysid), new(s.user),
			new(s.app), new(host), new(port),
			new(now), new(now), new(now),
			new("active"), new(s.curStmt), new("client backend"),
		}}
		for n, w := range s.in.workers() {
			actRows = append(actRows, []*string{
				nil, nil, new(strconv.Itoa(s.in.PID + 2 + n)), nil, nil,
				new(""), nil, nil,
				new(startStr), nil, nil,
				nil, new(""), new(w),
			})
		}
		return &table{
			name: name,
			cols: []column{
				{name: "datid", oid: oidOID},
				{name: "datname", oid: oidName},
				{name: "pid", oid: oidInt4},
				{name: "usesysid", oid: oidOID},
				{name: "usename", oid: oidName},
				{name: "application_name", oid: oidText},
				{name: "client_addr", oid: 869},
				{name: "client_port", oid: oidInt4},
				{name: "backend_start", oid: oidTstz},
				{name: "query_start", oid: oidTstz},
				{name: "state_change", oid: oidTstz},
				{name: "state", oid: oidText},
				{name: "query", oid: oidText},
				{name: "backend_type", oid: oidText},
			},
			rows: actRows,
		}
	case "pg_settings":
		t := &table{
			name: name,
			cols: []column{
				{name: "name", oid: oidText},
				{name: "setting", oid: oidText},
				{name: "unit", oid: oidText},
				{name: "category", oid: oidText},
				{name: "short_desc", oid: oidText},
				{name: "context", oid: oidText},
				{name: "vartype", oid: oidText},
				{name: "source", oid: oidText},
			},
		}
		settings := s.settings()
		keys := make([]string, 0, len(settings))
		for k := range settings {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if s.in.Major == 16 {
				entry, ok := pg16Settings[k]
				if !ok {
					continue
				}
				setting := entry.raw
				if settings[k] != entry.formatted {
					setting = settings[k]
				}
				var unit *string
				if entry.unit != "" {
					unit = new(entry.unit)
				}
				t.rows = append(t.rows, []*string{
					new(entry.name), new(setting), unit, new(entry.category),
					new(entry.description), new(entry.context), new(entry.kind), new(entry.source),
				})
				continue
			}
			meta, ok := settingsMetadata[k]
			if !ok {
				continue // Some SHOW-only parameters are absent from pg_settings.
			}
			setting := settings[k]
			var unit *string
			switch k {
			case "shared_buffers":
				setting = "16384" // 128 MB in 8 kB blocks.
			case "work_mem":
				setting = "4096" // 4 MB in kB.
			}
			if meta.unit != "" {
				unit = new(meta.unit)
			}
			kind := meta.kind
			if k == "password_encryption" && s.in.Major < 10 {
				kind = "bool"
			}
			t.rows = append(t.rows, []*string{
				new(k), new(setting), unit, new(meta.category), new(meta.description), new(meta.context), new(kind), new("default"),
			})
		}
		return t
	default:
		return nil
	}
}

func (s *session) catalogRoles(name string) *table {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	roles := make([]*pgRole, 0, len(s.c.roles))
	for _, r := range s.c.roles {
		roles = append(roles, r)
	}
	slices.SortFunc(roles, func(a, b *pgRole) int { return cmp.Compare(a.oid, b.oid) })
	hasRepl := s.in.versionAtLeast(9, 1)
	hasBypassRLS := s.in.versionAtLeast(9, 5)
	hasCatUpdate := !hasBypassRLS
	if name == "pg_roles" || name == "pg_authid" {
		cols := []column{
			{name: "rolname", oid: oidName},
			{name: "rolsuper", oid: oidBool},
			{name: "rolinherit", oid: oidBool},
			{name: "rolcreaterole", oid: oidBool},
			{name: "rolcreatedb", oid: oidBool},
		}
		if hasCatUpdate {
			cols = append(cols, column{name: "rolcatupdate", oid: oidBool})
		}
		cols = append(cols, column{name: "rolcanlogin", oid: oidBool})
		if hasRepl {
			cols = append(cols, column{name: "rolreplication", oid: oidBool})
		}
		cols = append(cols,
			column{name: "rolconnlimit", oid: oidInt4},
			column{name: "rolpassword", oid: oidText},
			column{name: "rolvaliduntil", oid: oidTstz},
		)
		if hasBypassRLS {
			cols = append(cols, column{name: "rolbypassrls", oid: oidBool})
		}
		cols = append(cols,
			column{name: "rolconfig", oid: oidTextArr},
			column{name: "oid", oid: oidOID},
		)
		var rows [][]*string
		for _, r := range roles {
			var passwd *string
			if name == "pg_roles" {
				// PostgreSQL's pg_roles view unconditionally masks rolpassword as '********'.
				passwd = new("********")
			} else if r.hasPassword || r.password != "" {
				passwd = new(r.passwordHash())
			}
			row := []*string{
				new(r.name), new(boolText(r.super)), new(boolText(r.inherit)),
				new(boolText(r.createRole)), new(boolText(r.createDB)),
			}
			if hasCatUpdate {
				row = append(row, new(boolText(r.super)))
			}
			row = append(row, new(boolText(r.canLogin)))
			if hasRepl {
				row = append(row, new(boolText(r.replication)))
			}
			row = append(row, new(strconv.Itoa(r.connLimit)), passwd, r.validUntil)
			if hasBypassRLS {
				row = append(row, new(boolText(r.bypassRLS)))
			}
			row = append(row, nil, new(strconv.FormatUint(uint64(r.oid), 10)))
			rows = append(rows, row)
		}
		return &table{name: name, cols: cols, rows: rows}
	}
	cols := []column{
		{name: "usename", oid: oidName},
		{name: "usesysid", oid: oidOID},
		{name: "usecreatedb", oid: oidBool},
		{name: "usesuper", oid: oidBool},
	}
	if hasCatUpdate {
		cols = append(cols, column{name: "usecatupd", oid: oidBool})
	}
	if hasRepl {
		cols = append(cols, column{name: "userepl", oid: oidBool})
	}
	if hasBypassRLS {
		cols = append(cols, column{name: "usebypassrls", oid: oidBool})
	}
	cols = append(cols,
		column{name: "passwd", oid: oidText},
		column{name: "valuntil", oid: oidTstz},
		column{name: "useconfig", oid: oidTextArr},
	)
	var rows [][]*string
	for _, r := range roles {
		if !r.canLogin {
			continue
		}
		var passwd *string
		if name == "pg_user" {
			passwd = new("********")
		} else if r.hasPassword || r.password != "" {
			passwd = new(r.passwordHash())
		}
		row := []*string{
			new(r.name), new(strconv.FormatUint(uint64(r.oid), 10)),
			new(boolText(r.createDB)), new(boolText(r.super)),
		}
		if hasCatUpdate {
			row = append(row, new(boolText(r.super)))
		}
		if hasRepl {
			row = append(row, new(boolText(r.replication)))
		}
		if hasBypassRLS {
			row = append(row, new(boolText(r.bypassRLS)))
		}
		row = append(row, passwd, r.validUntil, nil)
		rows = append(rows, row)
	}
	return &table{name: name, cols: cols, rows: rows}
}

func (s *session) catalogRelations(name string) *table {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	tbls := s.c.dbTables(s.database)
	names := make([]string, 0, len(tbls))
	for tn := range tbls {
		names = append(names, tn)
	}
	slices.Sort(names)
	switch name {
	case "pg_stat_user_tables":
		return s.catalogUserTableStats(tbls, names)
	case "pg_class":
		t := &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "relname", oid: oidName},
				{name: "relnamespace", oid: oidOID},
				{name: "reltype", oid: oidOID},
				{name: "relowner", oid: oidOID},
				{name: "relkind", oid: oidText},
				{name: "reltuples", oid: oidInt4},
				{name: "relpages", oid: oidInt4},
				{name: "relpersistence", oid: oidText},
				{name: "reltablespace", oid: oidOID},
			},
		}
		for idx, tn := range names {
			tbl := tbls[tn]
			oid := strconv.Itoa(firstUserTableOID + idx)
			t.rows = append(t.rows, []*string{
				new(oid), new(tn), new("2200"), new(strconv.Itoa(firstUserTableOID + 1 + idx)), new("10"),
				new("r"), new(strconv.Itoa(len(tbl.rows))), new("1"), new("p"), new("0"),
			})
		}
		return t
	case "columns":
		t := &table{
			name: name,
			cols: []column{
				{name: "table_catalog", oid: oidName},
				{name: "table_schema", oid: oidName},
				{name: "table_name", oid: oidName},
				{name: "column_name", oid: oidName},
				{name: "ordinal_position", oid: oidInt4},
				{name: "is_nullable", oid: oidText},
				{name: "data_type", oid: oidText},
			},
		}
		for _, tn := range names {
			tbl := tbls[tn]
			for ci, col := range tbl.cols {
				t.rows = append(t.rows, []*string{
					new(s.database), new("public"), new(tn), new(col.name),
					new(strconv.Itoa(ci + 1)), new("YES"), new(sqlTypeName(col.oid)),
				})
			}
		}
		return t
	case "tables":
		t := &table{
			name: name,
			cols: []column{
				{name: "table_catalog", oid: oidName},
				{name: "table_schema", oid: oidName},
				{name: "table_name", oid: oidName},
				{name: "table_type", oid: oidText},
			},
		}
		for _, tn := range names {
			t.rows = append(t.rows, []*string{new(s.database), new("public"), new(tn), new("BASE TABLE")})
		}
		return t
	default: // pg_tables
		t := &table{
			name: name,
			cols: []column{
				{name: "schemaname", oid: oidName},
				{name: "tablename", oid: oidName},
				{name: "tableowner", oid: oidName},
				{name: "tablespace", oid: oidName},
				{name: "hasindexes", oid: oidBool},
				{name: "hasrules", oid: oidBool},
				{name: "hastriggers", oid: oidBool},
			},
		}
		if s.in.versionAtLeast(9, 5) {
			t.cols = append(t.cols, column{name: "rowsecurity", oid: oidBool})
		}
		for _, tn := range names {
			row := []*string{new("public"), new(tn), new("postgres"), nil, new("f"), new("f"), new("f")}
			if len(t.cols) == 8 {
				row = append(row, new("f"))
			}
			t.rows = append(t.rows, row)
		}
		return t
	}
}

func sqlTypeName(oid uint32) string {
	switch oid {
	case oidInt4:
		return "integer"
	case oidInt8:
		return "bigint"
	case oidFloat8:
		return "double precision"
	case oidBool:
		return "boolean"
	case oidBytea:
		return "bytea"
	case oidOID:
		return "oid"
	case oidVarchar:
		return "character varying"
	case oidTextArr:
		return "text[]"
	case oidTstz:
		return "timestamp with time zone"
	case oidName:
		return "name"
	default:
		return "text"
	}
}

func boolText(b bool) string {
	if b {
		return "t"
	}
	return "f"
}

// databases lists the server's databases.
func (i *Instance) databases() []string {
	dbs := []string{"postgres", "template1", "template0"}
	if i.Database != "" {
		dbs = append(dbs, i.Database)
	}
	return dbs
}
