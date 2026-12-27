package pgsql

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// sqlFormat implements PostgreSQL's text format conversions and argument
// selection. Limit the result to the server's message size.
func sqlFormat(format string, args []*string) (*string, *pgError) {
	var out strings.Builder
	arg := 0
	for i := 0; i < len(format); {
		literal, rest, hasSpec := strings.Cut(format[i:], "%")
		out.WriteString(literal)
		if !hasSpec {
			break
		}
		i = len(format) - len(rest)
		if i < len(format) && format[i] == '%' {
			out.WriteByte('%')
			i++
			continue
		}

		number, next, err := formatNumber(format, i)
		if err != nil {
			return nil, err
		}
		position := 0
		if next > i && next < len(format) && format[next] == '$' {
			if number == 0 {
				return nil, sqlErr("22023", "format specifies argument 0, but arguments are numbered from 1")
			}
			position = number
			i = next + 1
		}
		left := false
		for i < len(format) && format[i] == '-' {
			left = true
			i++
		}

		width := 0
		if i < len(format) && format[i] == '*' {
			i++
			n, end, err := formatNumber(format, i)
			if err != nil {
				return nil, err
			}
			if end > i {
				if end == len(format) || format[end] != '$' {
					return nil, sqlErr("22023", "width argument position must be ended by \"$\"")
				}
				if n == 0 {
					return nil, sqlErr("22023", "format specifies argument 0, but arguments are numbered from 1")
				}
				arg = n - 1
				i = end + 1
			}
			if arg >= len(args) {
				return nil, sqlErr("22023", "too few arguments for format()")
			}
			if args[arg] != nil {
				w, err := strconv.ParseInt(strings.TrimSpace(*args[arg]), 10, 32)
				if err != nil {
					return nil, sqlErr("22P02", "invalid input syntax for type integer: "+strconv.Quote(*args[arg]))
				}
				if w < 0 {
					w, left = -w, true
				}
				width = int(w)
			}
			arg++
		} else {
			width, i, err = formatNumber(format, i)
			if err != nil {
				return nil, err
			}
		}

		if i == len(format) {
			return nil, sqlErr("22023", "unterminated format() type specifier")
		}
		spec, _ := utf8.DecodeRuneInString(format[i:])
		if spec != 's' && spec != 'I' && spec != 'L' {
			return nil, sqlErr("22023", "unrecognized format() type specifier "+strconv.Quote(string(spec)))
		}
		i++
		if position > 0 {
			arg = position - 1
		}
		if arg >= len(args) {
			return nil, sqlErr("22023", "too few arguments for format()")
		}
		value, err := formatValue(spec, args[arg])
		if err != nil {
			return nil, err
		}
		arg++
		padding := max(0, width-utf8.RuneCountInString(value))
		if out.Len()+len(value)+padding > maxMessage {
			return nil, sqlErr("54000", "formatted string is too large")
		}
		if !left {
			out.WriteString(strings.Repeat(" ", padding))
		}
		out.WriteString(value)
		if left {
			out.WriteString(strings.Repeat(" ", padding))
		}
	}
	if out.Len() > maxMessage {
		return nil, sqlErr("54000", "formatted string is too large")
	}
	return new(out.String()), nil
}

func formatNumber(s string, start int) (int, int, *pgError) {
	end := start
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == start {
		return 0, end, nil
	}
	n, err := strconv.ParseInt(s[start:end], 10, 32)
	if err != nil {
		return 0, end, sqlErr("22023", "number is out of range")
	}
	return int(n), end, nil
}

func formatValue(spec rune, v *string) (string, *pgError) {
	if v == nil {
		switch spec {
		case 'I':
			return "", sqlErr("22004", "null values cannot be formatted as an SQL identifier")
		case 'L':
			return "NULL", nil
		default:
			return "", nil
		}
	}
	switch spec {
	case 'I':
		if simpleIdentifier(*v) && !strings.Contains(quotedKeywords, " "+*v+" ") {
			return *v, nil
		}
		return `"` + strings.ReplaceAll(*v, `"`, `""`) + `"`, nil
	case 'L':
		literal := strings.ReplaceAll(*v, "'", "''")
		if strings.ContainsRune(literal, '\\') {
			return "E'" + strings.ReplaceAll(literal, `\`, `\\`) + "'", nil
		}
		return "'" + literal + "'", nil
	default:
		return *v, nil
	}
}

func simpleIdentifier(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && c != '_' && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

// PostgreSQL quotes keywords outside its unreserved category. This list
// uses the PostgreSQL 18 categories.
const quotedKeywords = " all analyse analyze and any array as asc asymmetric authorization between bigint binary bit boolean both " +
	"case cast char character check coalesce collate collation column concurrently constraint create cross " +
	"current_catalog current_date current_role current_schema current_time current_timestamp current_user dec " +
	"decimal default deferrable desc distinct do else end except exists extract false fetch float for foreign " +
	"freeze from full grant greatest group grouping having ilike in initially inner inout int integer " +
	"intersect interval into is isnull join json json_array json_arrayagg json_exists json_object " +
	"json_objectagg json_query json_scalar json_serialize json_table json_value lateral leading least left " +
	"like limit localtime localtimestamp merge_action national natural nchar none normalize not notnull null " +
	"nullif numeric offset on only or order out outer overlaps overlay placing position precision primary real " +
	"references returning right row select session_user setof similar smallint some substring symmetric " +
	"system_user table tablesample then time timestamp to trailing treat trim true union unique user using " +
	"values varchar variadic verbose when where window with xmlattributes xmlconcat xmlelement xmlexists " +
	"xmlforest xmlnamespaces xmlparse xmlpi xmlroot xmlserialize xmltable "
