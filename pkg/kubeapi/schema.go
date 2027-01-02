package kubeapi

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// object is a decoded API object. Numbers are json.Number.
type object = map[string]any

// field is one field of an API type, in encoding order.
type field struct {
	name   string
	kind   string   // a scalar such as string, or the name of a typ
	keys   []string // what identifies the items of a list that merges
	merge  string   // the strategic merge patch key
	list   bool
	dict   bool
	zero   bool // encoded even when unset
	ptr    bool // kept when set to an empty value
	atomic bool // one owner for the whole value
	set    bool // a list of distinct scalars
	patch  bool // lists are merged by strategic merge patches
}

// typ is an API type. A nil typ holds anything, as custom resources do.
type typ struct {
	byName map[string]*field
	// byNumber has the fields by their protobuf number, such as 3, or 2.3 if
	// protobuf has a message where JSON is inline; that message itself is nil.
	byNumber map[string]*field
	name     string
	fields   []*field
	atomic   bool
}

// schema is the API types by name, and the type of each group/version/kind.
type schema struct {
	types map[string]*typ
	kinds map[string]*typ
}

// parseSchema reads the output of hacks/kubeschema.
func parseSchema(text []byte) (*schema, error) {
	s := &schema{types: map[string]*typ{}, kinds: map[string]*typ{}}
	kinds := map[string]string{}
	var cur *typ
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		words := strings.Fields(sc.Text())
		if len(words) < 2 {
			return nil, fmt.Errorf("schema line %q", sc.Text())
		}
		switch words[0] {
		case "K":
			kinds[words[1]] = words[2]
			continue
		case "T":
			cur = &typ{name: words[1], byName: map[string]*field{}, byNumber: map[string]*field{}, atomic: slices.Contains(words[2:], "atomic")}
			s.types[cur.name] = cur
			continue
		default:
		}
		f := &field{name: words[0], kind: words[1]}
		if k, ok := strings.CutPrefix(f.kind, "[]"); ok {
			f.kind, f.list = k, true
		} else if k, ok := strings.CutPrefix(f.kind, "{}"); ok {
			f.kind, f.dict = k, true
		}
		for _, w := range words[2:] {
			name, val, _ := strings.Cut(w, "=")
			switch name {
			case "zero":
				f.zero = true
			case "ptr":
				f.ptr = true
			case "atomic":
				f.atomic = true
			case "set":
				f.set = true
			case "keys":
				f.keys = strings.Split(val, ",")
			case "pb":
				cur.byNumber[val] = f
				for i := strings.LastIndexByte(val, '.'); i > 0; i = strings.LastIndexByte(val[:i], '.') {
					cur.byNumber[val[:i]] = nil
				}
			case "merge":
				f.merge, f.patch = val, true
			default:
				return nil, fmt.Errorf("schema flag %q", w)
			}
		}
		cur.fields = append(cur.fields, f)
		cur.byName[f.name] = f
	}
	for gvk, name := range kinds {
		t := s.types[name]
		if t == nil {
			return nil, fmt.Errorf("schema kind %s has unknown type %s", gvk, name)
		}
		s.kinds[gvk] = t
	}
	return s, sc.Err()
}

// short is the type's Go name without its package.
func (t *typ) short() string { return t.name[strings.LastIndexByte(t.name, '.')+1:] }

// decoder converts a request's JSON to an object of a type, as decoding
// into the type's Go struct and encoding it again would.
type decoder struct {
	s       *schema
	unknown []string // paths of fields the type does not have
}

// typeError is what encoding/json reports for a value of the wrong type.
type typeError struct{ got, owner, path, want string }

func (e *typeError) Error() string {
	return fmt.Sprintf("json: cannot unmarshal %s into Go struct field %s.%s of type %s", e.got, e.owner, e.path, e.want)
}

// object returns in with only the fields t has, leaving out those that are
// empty and that the API server omits when they are.
func (d *decoder) object(in object, t *typ, path, goPath string) (object, error) {
	out := make(object, len(in))
	for _, k := range slices.Sorted(maps.Keys(in)) {
		v := in[k]
		f := t.byName[k]
		if f == nil {
			d.unknown = append(d.unknown, join(path, k))
			continue
		}
		if v == nil {
			continue
		}
		val, err := d.value(v, f, t, join(path, k), join(goPath, k))
		if err != nil {
			return nil, err
		}
		if !f.ptr && empty(val) {
			if _, isObject := val.(object); !isObject || !f.zero {
				continue
			}
		}
		out[k] = val
	}
	return out, nil
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// empty reports whether v is what omitempty leaves out.
func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case bool:
		return !v
	case json.Number:
		return v == "0"
	case []any:
		return len(v) == 0
	case object:
		return len(v) == 0
	default:
		return false
	}
}

func (d *decoder) value(v any, f *field, owner *typ, path, goPath string) (any, error) {
	switch {
	case f.list:
		in, ok := v.([]any)
		if !ok {
			return nil, &typeError{jsonKind(v), owner.short(), goPath, "[]" + d.goName(f.kind)}
		}
		out := make([]any, 0, len(in))
		for i, item := range in {
			x, err := d.single(item, f, owner, path+"["+strconv.Itoa(i)+"]", goPath)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, nil
	case f.dict:
		in, ok := v.(object)
		if !ok {
			return nil, &typeError{jsonKind(v), owner.short(), goPath, "map[string]" + d.goName(f.kind)}
		}
		out := make(object, len(in))
		for k, item := range in {
			x, err := d.single(item, f, owner, path+"."+k, goPath)
			if err != nil {
				return nil, err
			}
			out[k] = x
		}
		return out, nil
	default:
		return d.single(v, f, owner, path, goPath)
	}
}

func (d *decoder) goName(kind string) string {
	if t := d.s.types[kind]; t != nil {
		pkg, name, _ := strings.Cut(kind, ".")
		return pkg[strings.LastIndexByte(pkg, '/')+1:] + "." + name
	}
	return kind
}

func jsonKind(v any) string {
	switch v := v.(type) {
	case string:
		return "string"
	case bool:
		return "bool"
	case json.Number:
		if strings.ContainsAny(string(v), ".eE") {
			return "number " + string(v)
		}
		return "number"
	case []any:
		return "array"
	default:
		return "object"
	}
}

func (d *decoder) single(v any, f *field, owner *typ, path, goPath string) (any, error) {
	if t := d.s.types[f.kind]; t != nil {
		in, ok := v.(object)
		if !ok {
			if v == nil {
				return object{}, nil
			}
			return nil, &typeError{jsonKind(v), owner.short(), goPath, d.goName(f.kind)}
		}
		return d.object(in, t, path, goPath)
	}
	wrong := &typeError{jsonKind(v), owner.short(), goPath, f.kind}
	switch f.kind {
	case "any":
		return v, nil
	case "string":
		if s, ok := v.(string); ok {
			return s, nil
		}
		if v == nil {
			return "", nil
		}
	case "[]string": // the values of a map
		if v == nil {
			return []any{}, nil
		}
		if list, ok := v.([]any); ok && !slices.ContainsFunc(list, func(x any) bool { _, isText := x.(string); return !isText }) {
			return list, nil
		}
	case "bool":
		if b, ok := v.(bool); ok {
			return b, nil
		}
	case "bytes":
		s, ok := v.(string)
		if !ok {
			wrong.want = "[]uint8"
			break
		}
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.EncodeToString(raw), nil
	case "time", "microtime":
		s, ok := v.(string)
		if !ok {
			wrong.want = "string"
			break
		}
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil, err
		}
		if f.kind == "microtime" {
			return at.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), nil
		}
		return at.UTC().Format(time.RFC3339), nil
	case "quantity":
		switch v := v.(type) {
		case string:
			if !quantity.MatchString(v) {
				return nil, errors.New("quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'")
			}
			return v, nil
		case json.Number:
			return string(v), nil
		default:
		}
	case "intstr":
		switch v := v.(type) {
		case string, json.Number:
			return v, nil
		default:
		}
	default: // the integer and floating point types
		if n, ok := v.(json.Number); ok {
			if f.kind == "number" {
				return n, nil
			}
			if i, err := n.Int64(); err == nil && (f.kind != "int32" || int64(int32(i)) == i) { //nolint:gosec // the conversion is the range check
				return json.Number(strconv.FormatInt(i, 10)), nil
			}
			wrong.got = "number " + string(n)
		}
	}
	return nil, wrong
}

// encoder writes objects as the API server does.
type encoder struct {
	s   *schema
	buf bytes.Buffer
}

// object writes o with t's fields in order. Without a type, fields are in
// alphabetical order, as custom resources' are.
func (e *encoder) object(o object, t *typ) {
	e.buf.WriteByte('{')
	first := true
	key := func(k string) {
		if !first {
			e.buf.WriteByte(',')
		}
		first = false
		e.scalar(k)
		e.buf.WriteByte(':')
	}
	if t == nil {
		for _, k := range slices.Sorted(maps.Keys(o)) {
			key(k)
			e.any(o[k])
		}
		e.buf.WriteByte('}')
		return
	}
	// kind and apiVersion come first and metadata next, whatever the type.
	for _, f := range t.fields {
		v, ok := o[f.name]
		if !ok && !f.zero {
			continue
		}
		key(f.name)
		e.field(v, ok, f)
	}
	e.buf.WriteByte('}')
}

func (e *encoder) field(v any, ok bool, f *field) {
	t := e.s.types[f.kind]
	if !ok || v == nil {
		switch {
		case f.list, f.dict, f.ptr, f.kind == "time", f.kind == "microtime", f.kind == "any", f.kind == "bytes":
			e.buf.WriteString("null")
		case t != nil:
			e.object(nil, t)
		case f.kind == "string":
			e.buf.WriteString(`""`)
		case f.kind == "bool":
			e.buf.WriteString("false")
		case f.kind == "quantity":
			e.buf.WriteString(`"0"`)
		default:
			e.buf.WriteByte('0')
		}
		return
	}
	switch v := v.(type) {
	case []any:
		if !f.list {
			break
		}
		e.buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				e.buf.WriteByte(',')
			}
			if o, ok := item.(object); ok && t != nil {
				e.object(o, t)
			} else {
				e.any(item)
			}
		}
		e.buf.WriteByte(']')
		return
	case object:
		if t == nil {
			break
		}
		if !f.dict {
			e.object(v, t)
			return
		}
		e.buf.WriteByte('{')
		for i, k := range slices.Sorted(maps.Keys(v)) {
			if i > 0 {
				e.buf.WriteByte(',')
			}
			e.scalar(k)
			e.buf.WriteByte(':')
			o, _ := v[k].(object) //nolint:errcheck // the decoder saw to it
			e.object(o, t)
		}
		e.buf.WriteByte('}')
		return
	default:
	}
	e.any(v)
}

func (e *encoder) any(v any) {
	switch v := v.(type) {
	case object:
		e.object(v, nil)
	case []any:
		e.buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				e.buf.WriteByte(',')
			}
			e.any(item)
		}
		e.buf.WriteByte(']')
	default:
		e.scalar(v)
	}
}

func (e *encoder) scalar(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte("null") // only strings, numbers and booleans get here
	}
	e.buf.Write(raw)
}

// decodeJSON parses raw, which must hold a single value.
func decodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("invalid character after top-level value")
	}
	return v, nil
}

// clone returns a deep copy of v.
func clone[T any](v T) T {
	c, _ := cloneAny(v).(T) //nolint:errcheck // cloneAny keeps the type
	return c
}

func cloneAny(v any) any {
	switch v := v.(type) {
	case object:
		out := make(object, len(v))
		for k, x := range v {
			out[k] = cloneAny(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = cloneAny(x)
		}
		return out
	default:
		return v
	}
}

// at returns the value at path in o, or nil.
func at(o any, path ...string) any {
	for _, p := range path {
		m, ok := o.(object)
		if !ok {
			return nil
		}
		o = m[p]
	}
	return o
}

func str(o any, path ...string) string {
	s, _ := at(o, path...).(string) //nolint:errcheck // absent is empty
	return s
}

func sub(o any, path ...string) object {
	m, _ := at(o, path...).(object) //nolint:errcheck // absent is empty
	return m
}

func items(o any, path ...string) []any {
	l, _ := at(o, path...).([]any) //nolint:errcheck // absent is empty
	return l
}

func truth(o any, path ...string) bool {
	b, _ := at(o, path...).(bool) //nolint:errcheck // absent is false
	return b
}

// integer returns the number at path, or def when there is none.
func integer(o any, def int64, path ...string) int64 {
	if n, ok := at(o, path...).(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i
		}
	}
	return def
}

func number(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ensure returns the object at path in o, creating it if needed.
func ensure(o object, path ...string) object {
	for _, p := range path {
		m, ok := o[p].(object)
		if !ok {
			m = object{}
			o[p] = m
		}
		o = m
	}
	return o
}

// setDefault sets o[k] to v if it is unset.
func setDefault(o object, k string, v any) {
	if _, ok := o[k]; !ok {
		o[k] = v
	}
}
