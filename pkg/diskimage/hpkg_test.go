package diskimage

import (
	"bytes"
	"os"
	"testing"
)

func TestConvertRealHaikuHPKG(t *testing.T) {
	hpkgPath := os.Getenv("CONFUSSHION_TEST_HPKG")
	if hpkgPath == "" {
		t.Skip("set CONFUSSHION_TEST_HPKG to test HPKG conversion on a real Haiku package")
	}
	f, err := os.Open(hpkgPath)
	if err != nil {
		t.Fatalf("open %s: %v", hpkgPath, err)
	}
	defer f.Close() //nolint:errcheck // test file
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	var tarBuf bytes.Buffer
	if err := ConvertHPKGToTAR(f, info.Size(), "boot/system", &tarBuf); err != nil {
		t.Fatalf("ConvertHPKGToTAR(): %v", err)
	}

	r := bytes.NewReader(tarBuf.Bytes())
	count := 0
	var sawSysinfo, sawLibroot bool
	if err := Walk(r, "/", func(name string, df *File) error {
		count++
		if name == "boot/system/bin/sysinfo" && df.Size > 0 {
			sawSysinfo = true
		}
		if name == "boot/system/lib/libroot.so" && df.Size > 0 {
			sawLibroot = true
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk converted TAR: %v", err)
	}
	if count < 500 || !sawSysinfo || !sawLibroot {
		t.Fatalf("converted HPKG entries=%d sawSysinfo=%v sawLibroot=%v", count, sawSysinfo, sawLibroot)
	}
	t.Logf("Converted real Haiku HPKG: %d entries, %d MiB TAR", count, tarBuf.Len()/(1<<20))
}
