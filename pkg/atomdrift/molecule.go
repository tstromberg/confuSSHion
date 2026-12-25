package atomdrift

import (
	"cmp"
	"slices"
	"strings"
)

// moleculeGroup is one top-level element of a malecule and the elements it can
// hold, by symbol.
type moleculeGroup struct {
	members map[string]string
	symbol  string
	name    string
}

// moleculeGroups lists the top-level elements in the order a shape has them.
// Symbols and meanings are cleave's.
var moleculeGroups = []moleculeGroup{
	{symbol: "O", name: "objectives", members: map[string]string{
		"Al": "anti-analysis", "As": "anti-static", "C": "command and control", "Ca": "credential access",
		"Co": "collection", "Dy": "discovery", "Er": "evasion", "Eu": "exfiltration", "I": "impact",
		"La": "lateral movement", "P": "persistence", "Pr": "privilege escalation", "S": "supply chain", "Xe": "execution",
	}},
	{symbol: "H", name: "behaviors", members: map[string]string{
		"Br": "browser extension", "Cm": "communications", "Cr": "crypto", "Db": "data", "Ds": "dynamic libraries",
		"F": "filesystem", "Hf": "hardware", "Mg": "memory", "Mt": "metaprogramming", "N": "network",
		"Os": "operating system", "Po": "processes", "Rg": "revision control", "Ti": "time", "U": "user interface",
	}},
	{symbol: "Md", name: "metadata", members: map[string]string{
		"Ar": "architecture", "Bi": "binary", "Bk": "build", "He": "hardening", "In": "imports", "Ir": "image",
		"Ne": "archive", "Pa": "package", "Pd": "document", "Pm": "permissions", "Pt": "language",
		"Re": "registry", "Si": "signature", "Ts": "installer", "V": "vendor",
	}},
	{symbol: "K", name: "resembles", members: map[string]string{
		"Am": "a known app", "Cs": "cheats", "Ga": "a game", "Li": "a library", "Lu": "dual-use software",
		"Mc": "known malware", "Nd": "unwanted software", "Te": "a known tool",
	}},
	{symbol: "Th", name: "third-party signatures"},
}

// MoleculePart is one top-level element of a malecule, in words.
type MoleculePart struct {
	Name    string
	Members []string
}

// element is a parsed top-level element and the symbols in its parentheses.
type element struct {
	symbol  string
	members []string
}

// MoleculeShape returns formula without its counts and in a fixed order, so
// that files whose traits differ only in how often they fire share a shape:
// O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa) is O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa).
// It is empty for anything that is not a formula. Hopper groups files by the
// same shape (its mol.Shape).
func MoleculeShape(formula string) string {
	var b strings.Builder
	for _, e := range parseMolecule(formula) {
		b.WriteString(e.symbol)
		if len(e.members) > 0 {
			b.WriteString("(" + strings.Join(e.members, "") + ")")
		}
	}
	return b.String()
}

// DescribeMolecule spells out what the elements of formula stand for. An
// element it does not know keeps its symbol.
func DescribeMolecule(formula string) []MoleculePart {
	elements := parseMolecule(formula)
	parts := make([]MoleculePart, 0, len(elements))
	for _, e := range elements {
		part := MoleculePart{Name: e.symbol}
		var known map[string]string
		if i := moleculeRank(e.symbol); i < len(moleculeGroups) {
			part.Name, known = moleculeGroups[i].name, moleculeGroups[i].members
		}
		for _, m := range e.members {
			part.Members = append(part.Members, cmp.Or(known[m], m))
		}
		parts = append(parts, part)
	}
	return parts
}

// parseMolecule reads formula into elements in shape order, each symbol once
// with its members sorted and listed once. It is nil when formula is not one.
func parseMolecule(formula string) []element {
	var out []element
	rest := strings.Join(strings.Fields(formula), "")
	for rest != "" {
		var e element
		if e.symbol, rest = cutElement(rest); e.symbol == "" {
			return nil
		}
		if strings.HasPrefix(rest, "(") {
			rest = rest[1:]
			for !strings.HasPrefix(rest, ")") {
				var m string
				if m, rest = cutElement(rest); m == "" {
					return nil // also an unclosed parenthesis
				}
				e.members = append(e.members, m)
			}
			rest = trimCount(rest[1:])
		}
		if i := slices.IndexFunc(out, func(o element) bool { return o.symbol == e.symbol }); i >= 0 {
			out[i].members = append(out[i].members, e.members...)
		} else {
			out = append(out, e)
		}
	}
	for i := range out {
		slices.Sort(out[i].members)
		out[i].members = slices.Compact(out[i].members)
	}
	slices.SortFunc(out, func(a, b element) int {
		return cmp.Or(cmp.Compare(moleculeRank(a.symbol), moleculeRank(b.symbol)), cmp.Compare(a.symbol, b.symbol))
	})
	return out
}

// moleculeRank is symbol's index in moleculeGroups, or past the end.
func moleculeRank(symbol string) int {
	if i := slices.IndexFunc(moleculeGroups, func(g moleculeGroup) bool { return g.symbol == symbol }); i >= 0 {
		return i
	}
	return len(moleculeGroups)
}

// cutElement splits the symbol s starts with, a capital and any lowercase
// letters, from what follows it and its count. symbol is empty when there is
// none.
func cutElement(s string) (symbol, rest string) {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return "", s
	}
	n := 1
	for n < len(s) && s[n] >= 'a' && s[n] <= 'z' {
		n++
	}
	return s[:n], trimCount(s[n:])
}

// trimCount drops the count, in ASCII or subscript digits, that s starts with.
func trimCount(s string) string {
	return strings.TrimLeft(s, "0123456789₀₁₂₃₄₅₆₇₈₉")
}
