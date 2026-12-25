package atomdrift

import (
	"reflect"
	"testing"
)

func TestMoleculeShape(t *testing.T) {
	for formula, want := range map[string]string{
		"O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa)": "O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)",
		"O4(AlEu2CaDy)H5(CmCrDb5Os4Po)Md(Pa)": "O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)",
		"K(Mc)O₃(XeAsC)H₃(Mt₂Db₂Po)Md₄(Pt₂)":  "O(AsCXe)H(DbMtPo)Md(Pt)K(Mc)",
		"H₂(DbPo)₃Th₂":                        "H(DbPo)Th",
		"H(Db)O(Xe)H(PoDb)":                   "O(Xe)H(DbPo)",
		"Zz(Qq)Th₁₂Md Aa":                     "MdThAaZz(Qq)",
		"O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)":      "O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)",
		"":                                    "",
		"O(Xe":                                "",
		"O(":                                  "",
		"O)":                                  "",
		"₂O":                                  "",
		"not a formula":                       "",
		"O(<b>)":                              "",
	} {
		if got := MoleculeShape(formula); got != want {
			t.Errorf("MoleculeShape(%q) = %q, want %q", formula, got, want)
		}
	}
}

func TestDescribeMolecule(t *testing.T) {
	want := []MoleculePart{
		{Name: "objectives", Members: []string{"command and control", "execution"}},
		{Name: "behaviors", Members: []string{"network", "Qq"}},
		{Name: "third-party signatures"},
		{Name: "Zz"},
	}
	if got := DescribeMolecule("Zz₂O₃(XeC₂)Th₃H(QqN)"); !reflect.DeepEqual(got, want) {
		t.Errorf("DescribeMolecule = %+v, want %+v", got, want)
	}
	if got := DescribeMolecule("nonsense"); len(got) != 0 {
		t.Errorf("DescribeMolecule(nonsense) = %+v, want none", got)
	}
}
