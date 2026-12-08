package atomdrift

import (
	"net/http"
	"strings"
	"testing"
)

func TestParseFullReportRanksTraitsAndExtractsLLM(t *testing.T) {
	raw := []byte(`{
		"llm": {
			"conf": 0.9997,
			"error": "",
			"grade": "hostile",
			"interpretation": "Packed loader with encryption",
			"model": "Qwen/Qwen3.8-27B",
			"outcome": "hostile"
		},
		"ml": {
			"analyzed_at": "2026-12-07T20:57:43Z",
			"prob": 0.9995,
			"version": "v20.20"
		},
		"raw": {
			"files": [
				{
					"depth": 0,
					"mol": "O(As)H6",
					"risk": 133,
					"traits": [
						{"id": "metadata/binary/layout/size::micro-elf", "crit": 3, "conf": 1.0, "desc": "Micro ELF binary"},
						{"id": "micro-behaviors/os/syscall/raw::nolibc-direct-syscall-binary", "crit": 3, "conf": 0.9, "desc": "Small syscall binary"},
						{"id": "objectives/anti-static/pack/custom::pack-v3", "crit": 5, "conf": 0.99, "desc": "Pack-v3 Rust loader", "atk": "T1027.002", "mbc": "B0032"},
						{"id": "objectives/anti-static/pack/custom::pack-v3-format", "crit": 4, "conf": 0.98, "desc": "Pack-v3 format"}
					]
				}
			]
		}
	}`)

	sum, err := ParseFullReport(raw)
	if err != nil {
		t.Fatalf("ParseFullReport: %v", err)
	}
	if sum == nil {
		t.Fatal("expected non-nil summary")
	}
	if sum.LLMReason != "Packed loader with encryption" || sum.LLMGrade != "hostile" || sum.LLMModel != "Qwen/Qwen3.8-27B" {
		t.Errorf("unexpected LLM fields: %+v", sum)
	}
	if !sum.HasML || sum.MLVersion != "v20.20" || sum.Molecule != "O(As)H6" || sum.Risk != 133 {
		t.Errorf("unexpected ML/meta fields: %+v", sum)
	}
	if sum.TotalTraits != 4 || len(sum.TopTraits) != 4 {
		t.Fatalf("unexpected trait count: total=%d len=%d", sum.TotalTraits, len(sum.TopTraits))
	}
	wantOrder := []string{
		"objectives/anti-static/pack/custom::pack-v3",
		"objectives/anti-static/pack/custom::pack-v3-format",
		"micro-behaviors/os/syscall/raw::nolibc-direct-syscall-binary",
		"metadata/binary/layout/size::micro-elf",
	}
	for i, wantID := range wantOrder {
		if sum.TopTraits[i].ID != wantID {
			t.Errorf("TopTraits[%d].ID = %q, want %q", i, sum.TopTraits[i].ID, wantID)
		}
	}
	if sum.TopTraits[0].ATK != "T1027.002" || sum.TopTraits[0].MBC != "B0032" {
		t.Errorf("missing ATT&CK/MBC metadata: %+v", sum.TopTraits[0])
	}
}

func TestReportClientFetchAnd404(t *testing.T) {
	sha := strings.Repeat("a", 64)
	cli := &ReportClient{
		BaseURL: "https://sha256.is",
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("User-Agent") != "confuSSHion" {
				t.Errorf("User-Agent = %q, want confuSSHion", r.Header.Get("User-Agent"))
			}
			if r.URL.Path == "/"+sha+".json" {
				return makeResp(http.StatusOK, `{"ml":{"prob":0.19,"version":"v18.18"},"raw":{"files":[{"depth":0,"mol":"H2","risk":9,"traits":[{"id":"micro-behaviors/process/fd/stdio::stdout-write-syscall","crit":3,"conf":0.95,"desc":"Writes stdout"}]}]}}`, nil), nil
			}
			return makeResp(http.StatusNotFound, "not found", nil), nil
		})},
	}

	got, err := cli.FetchReport(t.Context(), sha)
	if err != nil {
		t.Fatalf("FetchReport: %v", err)
	}
	if got == nil || got.Risk != 9 || len(got.TopTraits) != 1 || got.TopTraits[0].Desc != "Writes stdout" {
		t.Fatalf("unexpected fetched report: %+v", got)
	}

	missing, err := cli.FetchReport(t.Context(), strings.Repeat("b", 64))
	if err != nil || missing != nil {
		t.Fatalf("404 FetchReport = (%+v, %v), want (nil, nil)", missing, err)
	}
}
