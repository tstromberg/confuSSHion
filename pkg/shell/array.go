package shell

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// maxArrayElems is how many elements an array may have here.
const maxArrayElems = 1 << 16

// An array is one of bash's and ksh's: its elements are found by number, kept
// in decimal, or by name if it is associative.
type array struct {
	elems map[string]string
	assoc bool
	tree  bool // an associative one of ksh, which keeps its keys in order
}

func newArray(assoc bool, vals ...string) *array {
	a := &array{elems: make(map[string]string, len(vals)), assoc: assoc}
	for i, v := range vals {
		a.elems[strconv.Itoa(i)] = v
	}
	return a
}

func (a *array) clone() *array { return &array{maps.Clone(a.elems), a.assoc, a.tree} }

// keys returns the keys in the order the shell goes through them: that of their
// numbers, of a tree, or of their places in bash's hash table.
func (a *array) keys() []string {
	keys := slices.Collect(maps.Keys(a.elems))
	place := func(key string) int {
		if !a.assoc {
			n, _ := strconv.Atoi(key) //nolint:errcheck // always a number
			return n
		}
		if a.tree {
			return 0
		}
		h := uint32(2166136261)
		for i := range len(key) {
			h = h*16777619 ^ uint32(key[i])
		}
		return int(h & 1023)
	}
	slices.SortFunc(keys, func(x, y string) int {
		if d := place(x) - place(y); d != 0 {
			return d
		}
		return strings.Compare(x, y)
	})
	return keys
}

func (a *array) values() []string {
	keys := a.keys()
	for i, k := range keys {
		keys[i] = a.elems[k]
	}
	return keys
}

// next returns the number after the highest in use.
func (a *array) next() int {
	keys := a.keys()
	if len(keys) == 0 || a.assoc {
		return 0
	}
	n, _ := strconv.Atoi(keys[len(keys)-1]) //nolint:errcheck // always a number
	return n + 1
}

// key evaluates the subscript index of a, the array name.
func (s *Shell) key(ctx context.Context, name string, a *array, index syntax.ArithmExpr) (string, error) {
	if a.assoc {
		if w, ok := index.(*syntax.Word); ok {
			return s.literal(ctx, w)
		}
		return arithText(index), nil
	}
	n, err := s.arith(ctx, index)
	if err != nil {
		return "", &fatalError{err, false}
	}
	if n < 0 {
		n += int64(a.next())
	}
	if n < 0 {
		if s.Dialect == DialectKsh {
			return "", &fatalError{fmt.Errorf("%s: subscript out of range", name), false}
		}
		return "", fmt.Errorf("%s[%s]: bad array subscript", name, arithText(index))
	}
	return strconv.FormatInt(n, 10), nil
}

// put sets an element. The first of an array is also what its name alone
// stands for.
func (s *Shell) put(name string, a *array, key, val string) {
	if len(a.elems) >= maxArrayElems {
		return
	}
	a.elems[key] = val
	if key == "0" {
		s.Vars[name] = val
	}
}

// assignElem performs name[index]=val.
func (s *Shell) assignElem(ctx context.Context, name string, index syntax.ArithmExpr, val string, appendVal bool) error {
	a := s.arrays[name]
	if a == nil {
		a = newArray(false)
		if old, set := s.Vars[name]; set {
			a.elems["0"] = old
		}
		s.arrays[name] = a
	}
	key, err := s.key(ctx, name, a, index)
	if err != nil {
		return err
	}
	if val, err = s.attributed(ctx, name, a.elems[key], val, appendVal); err != nil {
		return err
	}
	s.put(name, a, key, val)
	return nil
}

// assignArray performs name=( ).
func (s *Shell) assignArray(ctx context.Context, name string, arr *syntax.ArrayExpr, appendElems bool) error {
	old := s.arrays[name]
	a := newArray(old != nil && old.assoc)
	a.tree = a.assoc && s.ksh93
	if appendElems {
		if old != nil {
			a = old.clone()
		} else if val, set := s.Vars[name]; set {
			a.elems["0"] = val
		}
	}
	next := a.next()
	for _, elem := range arr.Elems {
		if elem.Index == nil {
			if elem.Value == nil {
				continue
			}
			fields, err := s.fields(ctx, []*syntax.Word{elem.Value})
			if err != nil {
				return err
			}
			for _, val := range fields {
				if val, err = s.attributed(ctx, name, "", val, false); err != nil {
					return err
				}
				s.put(name, a, strconv.Itoa(next), val)
				next++
			}
			continue
		}
		key, err := s.key(ctx, name, a, elem.Index)
		if err != nil {
			return err
		}
		val := ""
		if elem.Value != nil {
			if val, err = s.literal(ctx, elem.Value); err != nil {
				return err
			}
		}
		if val, err = s.attributed(ctx, name, "", val, false); err != nil {
			return err
		}
		s.put(name, a, key, val)
		if n, err := strconv.Atoi(key); err == nil {
			next = n + 1
		}
	}
	s.arrays[name] = a
	if _, set := a.elems["0"]; !set {
		delete(s.Vars, name)
	}
	return nil
}

// attributed returns what the variable name holds once it is assigned val, or
// has it added to old: declare -i, -l and -u all have a say in that.
func (s *Shell) attributed(ctx context.Context, name, old, val string, appendVal bool) (string, error) {
	flags := s.attrs[name]
	if strings.Contains(flags, "i") {
		n, err := s.evaluate(ctx, val)
		if err != nil {
			return "", &fatalError{err, false}
		}
		if appendVal {
			was, _ := strconv.ParseInt(old, 10, 64) //nolint:errcheck // 0 then
			n += was
		}
		if _, base := shape(flags); base > 1 && base <= 36 && base != 10 {
			return fmt.Sprintf("%d#%s", base, strconv.FormatInt(n, base)), nil
		}
		return strconv.FormatInt(n, 10), nil
	}
	if appendVal {
		val = old + val
	}
	switch {
	case strings.Contains(flags, "l"):
		return strings.ToLower(val), nil
	case strings.Contains(flags, "u"):
		return strings.ToUpper(val), nil
	default:
	}
	if kind, width := shape(flags); kind != 0 {
		if width == 0 { // which the first value sets
			width = len(val)
			s.attrs[name] += strconv.Itoa(width)
		}
		return shaped(val, kind, width), nil
	}
	return val, nil
}

// shape returns the letter of the attribute of ksh's that makes values as wide
// as a number, if flags has one, and the number. An integer's is its base.
func shape(flags string) (kind byte, width int) {
	i := strings.IndexAny(flags, "LRZ#")
	if i < 0 {
		return 0, 0
	}
	width, _ = strconv.Atoi(flags[i+1:]) //nolint:errcheck // 0 if there is none
	return flags[i], min(width, maxVarBytes)
}

// shaped returns val as wide as typeset -L, -R or -Z has it.
func shaped(val string, kind byte, width int) string {
	if kind == 'L' {
		val = strings.TrimLeft(val, " ")
		return fmt.Sprintf("%-*s", width, val[:min(len(val), width)])
	}
	if kind == 'R' {
		val = strings.TrimRight(val, " ")
	}
	val = val[max(0, len(val)-width):]
	if kind == 'Z' && val != "" && isDigit(val[0]) {
		return strings.Repeat("0", width-len(val)) + val
	}
	return fmt.Sprintf("%*s", width, val)
}

// subscripted returns the array's name and the subscript in arg, such as
// a[1], as unset and read take it.
func subscripted(arg string) (name, index string, ok bool) {
	name, index, ok = strings.Cut(arg, "[")
	index, closed := strings.CutSuffix(index, "]")
	return name, index, ok && closed && syntax.ValidName(name)
}

// unsetElem removes the element index of the array name.
func (s *Shell) unsetElem(ctx context.Context, name, index string) {
	a := s.arrays[name]
	if a == nil {
		return
	}
	key := index
	if !a.assoc {
		n, err := s.evaluate(ctx, index)
		if err != nil {
			return
		}
		if n < 0 {
			n += int64(a.next())
		}
		key = strconv.FormatInt(n, 10)
	}
	delete(a.elems, key)
	if key == "0" {
		delete(s.Vars, name)
	}
}

// arrayParam expands ${name[index]} and its kin.
func (e *expander) arrayParam(ctx context.Context, name string, pe *syntax.ParamExp, quoted bool) error {
	a := e.sh.array(name)
	if a == nil {
		a = newArray(false)
		if v, ok := e.sh.Vars[name]; ok {
			a.elems["0"] = v
		}
	}
	if w, ok := pe.Index.(*syntax.Word); ok {
		if lit := w.Lit(); lit == "@" || lit == "*" {
			if pe.Excl {
				return e.list(ctx, a.keys(), lit, &syntax.ParamExp{Param: pe.Param}, quoted)
			}
			vals := a.values()
			if pe.Slice != nil && !a.assoc {
				from, err := e.sh.arith(ctx, pe.Slice.Offset)
				if err != nil {
					return err
				}
				if from < 0 {
					from += int64(a.next())
				}
				vals = vals[:0]
				for _, k := range a.keys() {
					if n, err := strconv.ParseInt(k, 10, 64); err == nil && n >= from {
						vals = append(vals, a.elems[k])
					}
				}
				rest := *pe
				rest.Slice = &syntax.Slice{Length: pe.Slice.Length}
				pe = &rest
			}
			return e.list(ctx, vals, lit, pe, quoted)
		}
	}
	key, err := e.sh.key(ctx, name, a, pe.Index)
	if err != nil {
		return err
	}
	val, set := a.elems[key]
	if pe.Length {
		e.expanded(strconv.Itoa(utf8.RuneCountInString(val)), quoted)
		return nil
	}
	if !set && pe.Exp == nil {
		if err := e.sh.unbound(name + "[" + arithText(pe.Index) + "]"); err != nil {
			return err
		}
	}
	return e.operated(ctx, name, val, set, pe, quoted)
}

// list expands vals, the elements of an array or the positional parameters,
// to one field each or, for "${name[*]}", to one altogether. What else pe
// asks for applies to each.
func (e *expander) list(ctx context.Context, vals []string, lit string, pe *syntax.ParamExp, quoted bool) error {
	if pe.Length {
		e.expanded(strconv.Itoa(len(vals)), quoted)
		return nil
	}
	if pe.Slice != nil {
		var err error
		if vals, err = e.sliced(ctx, vals, pe.Slice); err != nil {
			return err
		}
	}
	if pe.Exp != nil {
		switch pe.Exp.Op {
		case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AlternateUnset, syntax.AlternateUnsetOrNull,
			syntax.AssignUnset, syntax.AssignUnsetOrNull, syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
			// These look at the list as a whole.
			all := strings.Join(vals, " ")
			used := len(vals) > 0 && (all != "" || pe.Exp.Op == syntax.DefaultUnset)
			switch pe.Exp.Op {
			case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
			default:
				used = false
			}
			if !used {
				return e.paramOp(ctx, pe.Param.Value, all, len(vals) > 0, pe.Exp, quoted)
			}
		default:
		}
	}
	if pe.Exp != nil || pe.Repl != nil {
		out := make([]string, len(vals))
		for i, v := range vals {
			one := &expander{sh: e.sh, cur: &field{}}
			if err := one.operated(ctx, pe.Param.Value, v, true, &syntax.ParamExp{Param: pe.Param, Exp: pe.Exp, Repl: pe.Repl}, true); err != nil {
				return err
			}
			out[i] = one.cur.text.String()
		}
		vals = out
	}
	if e.split && (lit == "@" || !quoted) {
		for i, v := range vals {
			if i > 0 {
				e.end()
			}
			if quoted {
				e.add(v, true)
			} else {
				e.expanded(v, false)
			}
		}
		return nil
	}
	sep := " "
	if ifs, set := e.sh.Vars["IFS"]; set && lit == "*" {
		sep = ifs[:min(1, len(ifs))]
	}
	e.expanded(strings.Join(vals, sep), quoted)
	return nil
}

// sliced returns the part of vals that sl asks for.
func (e *expander) sliced(ctx context.Context, vals []string, sl *syntax.Slice) ([]string, error) {
	var off int64
	if sl.Offset != nil {
		var err error
		if off, err = e.sh.arith(ctx, sl.Offset); err != nil {
			return nil, err
		}
	}
	if off < 0 {
		off += int64(len(vals))
	}
	if off < 0 || off > int64(len(vals)) {
		return nil, nil
	}
	vals = vals[off:]
	if sl.Length == nil {
		return vals, nil
	}
	n, err := e.sh.arith(ctx, sl.Length)
	if err != nil {
		return nil, err
	}
	if n < 0 && e.sh.Dialect == DialectKsh {
		return nil, nil
	}
	if n < 0 {
		return nil, &fatalError{fmt.Errorf("%s: substring expression < 0", arithText(sl.Length)), false}
	}
	return vals[:min(n, int64(len(vals)))], nil
}
