package pgsql

import "strings"

// RedactRolePasswords masks password literals in role-management SQL recorded
// for audit. It also accepts transcript batches containing outcome comments.
func RedactRolePasswords(sql string) string {
	if !strings.Contains(strings.ToLower(sql), "password") {
		return sql
	}
	tokens := lex(sql)
	var out strings.Builder
	start, copied := 0, 0
	for i, t := range tokens {
		if t.kind == tokPunct && t.text == ";" {
			start = i + 1
			continue
		}
		if i < start+3 || i+1 >= len(tokens) || t.kind != tokWord || t.text != "password" {
			continue
		}
		verb, object := tokens[start], tokens[start+1]
		if verb.kind != tokWord || (verb.text != "create" && verb.text != "alter") || object.kind != tokWord {
			continue
		}
		switch object.text {
		case "role", "user", "group":
		default:
			continue
		}

		j := i + 1
		begin := tokens[j].pos - 1
		// The lexer recognizes E strings directly. N and U& prefixes are
		// separate tokens, so include them when they introduce a literal.
		switch {
		case strings.HasPrefix(sql[begin:], "N'") || strings.HasPrefix(sql[begin:], "n'"):
			j++
		case strings.HasPrefix(sql[begin:], "U&'") || strings.HasPrefix(sql[begin:], "u&'"):
			j += 2
		}
		if j >= len(tokens) || tokens[j].kind != tokString || begin < copied {
			continue
		}
		end := auditLiteralEnd(sql, tokens[j].pos-1)
		for j++; j < len(tokens) && tokens[j].kind == tokString; j++ {
			next := tokens[j].pos - 1
			if next < end || sql[next] != '\'' || !strings.ContainsAny(sql[end:next], "\r\n") {
				break
			}
			end = skipQuoted(sql, next, '\'')
		}
		out.WriteString(sql[copied:begin])
		out.WriteString("'[redacted]'")
		copied = end
	}
	if copied == 0 {
		return sql
	}
	out.WriteString(sql[copied:])
	return out.String()
}

func auditLiteralEnd(sql string, i int) int {
	switch sql[i] {
	case '\'':
		return skipQuoted(sql, i, '\'')
	case '$':
		return skipDollar(sql, i)
	default:
		return skipEscaped(sql, i+1)
	}
}

// AuditStatementCount counts PostgreSQL statements in a recorded SQL batch.
// The lexer ignores outcome comments and semicolons inside quoted values.
func AuditStatementCount(transcript string) int {
	var count int
	pending := false
	for _, t := range lex(transcript) {
		if t.kind == tokPunct && t.text == ";" {
			if pending {
				count++
			}
			pending = false
		} else {
			pending = true
		}
	}
	if pending {
		count++
	}
	return count
}
