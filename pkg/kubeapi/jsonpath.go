package kubeapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// jsonPath is a template in kubectl's JSONPath dialect.
type jsonPath struct{ nodes []pathNode }

// pathNode is literal text, a list of steps to the values it prints, or a
// range over those.
type pathNode struct {
	text  string
	steps []pathStep
	body  []pathNode
	loop  bool
}

// pathStep goes from a value to ones within it.
type pathStep struct {
	name   string // a field, or "*" for all of them
	deep   bool   // whether to look at any depth
	filter *pathFilter
	index  []int // start, end and step; end is absent for a single item
	ranged bool
}

// pathFilter keeps the items of a list for which a comparison holds.
type pathFilter struct {
	left  []pathStep
	op    string // empty if left need only exist
	right string
}

var errPath = errors.New("unclosed action")

func parsePath(text string) (*jsonPath, error) {
	nodes, rest, err := parseNodes(text, 0)
	if err != nil {
		return nil, fmt.Errorf("error parsing jsonpath %s, %w", text, err)
	}
	if rest != "" {
		return nil, fmt.Errorf("error parsing jsonpath %s, not in range, nothing to end", text)
	}
	return &jsonPath{nodes}, nil
}

// parseNodes reads up to the end of the range it is in, if any.
func parseNodes(text string, depth int) (nodes []pathNode, rest string, err error) {
	for text != "" {
		lit, after, ok := strings.Cut(text, "{")
		if lit != "" {
			nodes = append(nodes, pathNode{text: lit})
		}
		if !ok {
			break
		}
		action, tail, err := cutAction(after)
		if err != nil {
			return nil, "", err
		}
		action, text = strings.TrimSpace(action), tail
		switch {
		case action == "end":
			if depth == 0 {
				return nodes, "{end}", nil
			}
			return nodes, text, nil
		case strings.HasPrefix(action, "range"):
			if depth > 8 {
				return nil, "", errors.New("too many nested ranges")
			}
			steps, err := parseSteps(strings.TrimSpace(strings.TrimPrefix(action, "range")))
			if err != nil {
				return nil, "", err
			}
			body, rest, err := parseNodes(text, depth+1)
			if err != nil {
				return nil, "", err
			}
			nodes, text = append(nodes, pathNode{steps: steps, body: body, loop: true}), rest
		case strings.HasPrefix(action, `"`), strings.HasPrefix(action, "'"):
			said, err := strconv.Unquote(`"` + strings.Trim(action, `"'`) + `"`)
			if err != nil {
				return nil, "", errors.New("unterminated quoted string")
			}
			nodes = append(nodes, pathNode{text: said})
		default:
			for one := range strings.FieldsSeq(strings.ReplaceAll(action, ", ", ",")) {
				if strings.Contains(action, "?(") {
					one = action
				}
				steps, err := parseSteps(one)
				if err != nil {
					return nil, "", err
				}
				if len(nodes) > 0 && one != strings.Fields(action)[0] && one != action {
					nodes = append(nodes, pathNode{text: " "})
				}
				nodes = append(nodes, pathNode{steps: steps})
				if one == action {
					break
				}
			}
		}
	}
	return nodes, "", nil
}

// cutAction returns what precedes the brace that closes an action.
func cutAction(text string) (action, rest string, err error) {
	quote := byte(0)
	for i := range len(text) {
		switch ch := text[i]; {
		case quote != 0:
			if ch == quote && text[i-1] != '\\' {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '}':
			return text[:i], text[i+1:], nil
		default:
		}
	}
	return "", "", errPath
}

func parseSteps(text string) ([]pathStep, error) {
	var steps []pathStep
	text = strings.TrimPrefix(strings.TrimPrefix(text, "$"), "@")
	for text != "" {
		switch text[0] {
		case '.':
			deep := strings.HasPrefix(text, "..")
			text = strings.TrimLeft(text, ".")
			var name strings.Builder
			i := 0
			for ; i < len(text) && text[i] != '.' && text[i] != '['; i++ {
				if text[i] == '\\' && i+1 < len(text) {
					i++ // a dot within a name is escaped
				}
				name.WriteByte(text[i])
			}
			if text = text[i:]; name.Len() > 0 {
				steps = append(steps, pathStep{name: name.String(), deep: deep})
			}
		case '[':
			end := strings.IndexByte(text, ']')
			if strings.HasPrefix(text, "[?(") {
				end = strings.Index(text, ")]") + 1
			}
			if end <= 0 {
				return nil, errors.New("unterminated array")
			}
			step, err := parseIndex(text[1:end])
			if err != nil {
				return nil, err
			}
			steps, text = append(steps, step), text[end+1:]
		default:
			return nil, fmt.Errorf("unrecognized character in action: %q", text[0])
		}
	}
	return steps, nil
}

func parseIndex(in string) (pathStep, error) {
	if cond, ok := strings.CutPrefix(in, "?("); ok {
		f := &pathFilter{}
		left := strings.TrimSuffix(cond, ")")
		for _, op := range []string{"==", "!=", "<=", ">=", "<", ">"} {
			if l, r, ok := strings.Cut(left, op); ok {
				left, f.op, f.right = l, op, strings.Trim(strings.TrimSpace(r), `"'`)
				break
			}
		}
		var err error
		f.left, err = parseSteps(strings.TrimSpace(left))
		return pathStep{filter: f}, err
	}
	if in == "*" {
		return pathStep{name: "*"}, nil
	}
	if name := strings.Trim(in, `"'`); name != in {
		return pathStep{name: name}, nil
	}
	s := pathStep{ranged: strings.Contains(in, ":")}
	for i, part := range strings.Split(in, ":") {
		n, err := strconv.Atoi(part)
		switch {
		case part == "" && s.ranged:
			n = []int{0, 1 << 30, 1}[min(i, 2)]
		case err != nil:
			return s, fmt.Errorf("invalid array index %s", in)
		default:
		}
		s.index = append(s.index, n)
	}
	return s, nil
}

// walk returns the values steps lead to from v.
func walk(v any, steps []pathStep) []any {
	at := []any{v}
	for _, s := range steps {
		var next []any
		for _, x := range at {
			next = append(next, s.from(x, 0)...)
		}
		at = next
	}
	return at
}

func (s *pathStep) from(v any, depth int) []any {
	var out []any
	switch x := v.(type) {
	case object:
		if s.name == "*" {
			for _, k := range slices.Sorted(maps.Keys(x)) {
				out = append(out, x[k])
			}
		} else if y, ok := x[s.name]; ok && s.name != "" {
			out = append(out, y)
		}
		if s.deep && depth < 64 {
			for _, k := range slices.Sorted(maps.Keys(x)) {
				out = append(out, s.from(x[k], depth+1)...)
			}
		}
	case []any:
		switch {
		case s.name == "*":
			return x
		case s.filter != nil:
			for _, y := range x {
				if s.filter.keeps(y) {
					out = append(out, y)
				}
			}
		case s.index != nil:
			start, by := s.index[0], 1
			if start < 0 {
				start = max(start+len(x), 0)
			}
			end := start + 1
			if s.ranged {
				end = s.index[1]
			}
			if end < 0 {
				end += len(x)
			}
			if len(s.index) > 2 {
				by = max(s.index[2], 1)
			}
			for i := start; i < min(end, len(x)); i += by {
				out = append(out, x[i])
			}
		case s.deep && depth < 64:
			for _, y := range x {
				out = append(out, s.from(y, depth+1)...)
			}
		default:
		}
	default:
	}
	return out
}

func (f *pathFilter) keeps(v any) bool {
	found := walk(v, f.left)
	if f.op == "" || len(found) == 0 {
		return f.op == "" && len(found) > 0
	}
	got := scalarText(found[0])
	x, err1 := strconv.ParseFloat(got, 64)
	y, err2 := strconv.ParseFloat(f.right, 64)
	order := strings.Compare(got, f.right)
	if err1 == nil && err2 == nil {
		order = 0
		if x < y {
			order = -1
		} else if x > y {
			order = 1
		}
	}
	switch f.op {
	case "==":
		return order == 0
	case "!=":
		return order != 0
	case "<":
		return order < 0
	case ">":
		return order > 0
	case "<=":
		return order <= 0
	default:
		return order >= 0
	}
}

// scalarText prints strings as they are and anything else as JSON.
func scalarText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case object, []any:
		raw, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(raw)
	default:
		return fmt.Sprint(v)
	}
}

// text returns what the template prints for v.
func (p *jsonPath) text(v any) string {
	var b strings.Builder
	render(&b, p.nodes, v)
	return b.String()
}

func render(b *strings.Builder, nodes []pathNode, v any) {
	for _, n := range nodes {
		switch {
		case b.Len() > 4<<20:
			return // nested ranges multiply
		case n.loop:
			for _, x := range walk(v, n.steps) {
				render(b, n.body, x)
			}
		case n.steps != nil:
			for i, x := range walk(v, n.steps) {
				if i > 0 {
					b.WriteByte(' ')
				}
				b.WriteString(scalarText(x))
			}
		default:
			b.WriteString(n.text)
		}
	}
}

// values returns each of the values the template's only action finds in v.
func (p *jsonPath) values(v any) []string {
	var out []string
	for _, n := range p.nodes {
		for _, x := range walk(v, n.steps) {
			out = append(out, scalarText(x))
		}
	}
	return out
}
