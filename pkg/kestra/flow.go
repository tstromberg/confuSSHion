package kestra

import (
	"encoding/json"
	"strings"
)

type flowDef struct {
	Namespace   string
	ID          string
	Cmd         string
	HasTriggers bool
}

// parseFlow extracts flow metadata and shell script/commands from either
// YAML or JSON flow definitions using pure Go stdlib parsing.
func parseFlow(body []byte) flowDef {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return flowDef{}
	}
	if strings.HasPrefix(trimmed, "{") {
		if pf, ok := parseFlowJSON(body); ok {
			return pf
		}
	}
	return parseFlowYAML(trimmed)
}

func parseFlowJSON(body []byte) (flowDef, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return flowDef{}, false
	}
	var out flowDef
	if v, ok := doc["id"].(string); ok {
		out.ID = strings.TrimSpace(v)
	}
	if v, ok := doc["namespace"].(string); ok {
		out.Namespace = strings.TrimSpace(v)
	}
	if _, ok := doc["triggers"]; ok {
		out.HasTriggers = true
	}
	var cmds []string
	collectJSONCommands(doc, &cmds)
	out.Cmd = strings.TrimSpace(strings.Join(cmds, "\n"))
	return out, true
}

func collectJSONCommands(v any, cmds *[]string) {
	switch cur := v.(type) {
	case map[string]any:
		if s, ok := cur["script"].(string); ok && strings.TrimSpace(s) != "" {
			*cmds = append(*cmds, strings.TrimSpace(s))
		}
		if list, ok := cur["commands"].([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					*cmds = append(*cmds, strings.TrimSpace(s))
				}
			}
		}
		for _, child := range cur {
			collectJSONCommands(child, cmds)
		}
	case []any:
		for _, child := range cur {
			collectJSONCommands(child, cmds)
		}
	default:
	}
}

func parseFlowYAML(src string) flowDef {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out flowDef
	var cmds []string

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(line)

		if indent == 0 {
			switch {
			case strings.HasPrefix(trimmed, "id:"):
				out.ID = unquoteYAMLValue(strings.TrimPrefix(trimmed, "id:"))
			case strings.HasPrefix(trimmed, "namespace:"):
				out.Namespace = unquoteYAMLValue(strings.TrimPrefix(trimmed, "namespace:"))
			case strings.HasPrefix(trimmed, "triggers:"):
				out.HasTriggers = true
			default:
			}
			continue
		}

		noList := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		switch {
		case strings.HasPrefix(noList, "script:"):
			val := strings.TrimSpace(strings.TrimPrefix(noList, "script:"))
			if val == "|" || val == "|-" || val == "|+" || val == ">" || val == ">-" || val == ">+" {
				block, nextIdx := readYAMLBlock(lines, i+1, indent)
				if block != "" {
					cmds = append(cmds, block)
				}
				i = nextIdx - 1
			} else if cleaned := unquoteYAMLValue(val); cleaned != "" {
				cmds = append(cmds, cleaned)
			}

		case strings.HasPrefix(noList, "commands:"):
			inline := strings.TrimSpace(strings.TrimPrefix(noList, "commands:"))
			if strings.HasPrefix(inline, "[") && strings.HasSuffix(inline, "]") {
				inner := strings.TrimSuffix(strings.TrimPrefix(inline, "["), "]")
				for item := range strings.SplitSeq(inner, ",") {
					if cleaned := unquoteYAMLValue(item); cleaned != "" {
						cmds = append(cmds, cleaned)
					}
				}
				continue
			}
			listItems, nextIdx := readYAMLList(lines, i+1, indent)
			cmds = append(cmds, listItems...)
			i = nextIdx - 1
		default:
		}
	}

	out.Cmd = strings.TrimSpace(strings.Join(cmds, "\n"))
	return out
}

// readYAMLBlock reads the block scalar starting at lines[start], returning
// its text and the index of the first line after it.
func readYAMLBlock(lines []string, start, parentIndent int) (block string, next int) {
	var collected []string
	blockIndent := -1
	i := start
	for ; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			if blockIndent >= 0 {
				collected = append(collected, "")
			}
			continue
		}
		ind := leadingSpaces(line)
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		strip := min(blockIndent, len(line))
		collected = append(collected, line[strip:])
	}
	return strings.TrimSpace(strings.Join(collected, "\n")), i
}

// readYAMLList reads the "- item" list starting at lines[start], returning
// its items and the index of the first line after it.
func readYAMLList(lines []string, start, parentIndent int) (items []string, next int) {
	i := start
	for ; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if leadingSpaces(line) <= parentIndent {
			break
		}
		if !strings.HasPrefix(trimmed, "- ") {
			break
		}
		if val := unquoteYAMLValue(strings.TrimPrefix(trimmed, "- ")); val != "" {
			items = append(items, val)
		}
	}
	return items, i
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && (s[n] == ' ' || s[n] == '\t') {
		n++
	}
	return n
}

func unquoteYAMLValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
