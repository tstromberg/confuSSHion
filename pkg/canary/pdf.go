package canary

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const pdfCanaryFilename = "Q4-Executive-Compensation.pdf"

var pdfCanaryMTime = time.Date(2026, 11, 20, 11, 15, 0, 0, time.UTC)

func addPDFCanary(dst map[string]*vfs.Node, info env.Info) {
	targets := webBugTargets[info.Name]
	if len(targets) == 0 {
		return
	}
	data := loadAsset(pdfCanaryFilename)
	if len(data) == 0 {
		return
	}
	for _, t := range targets {
		p := t.dir + "/" + pdfCanaryFilename
		dst[p] = &vfs.Node{
			Mode:  0o644,
			Owner: t.owner,
			Group: t.group,
			MTime: pdfCanaryMTime,
			Data:  data,
			Size:  int64(len(data)),
		}
	}
}
