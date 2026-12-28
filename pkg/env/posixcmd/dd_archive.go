package posixcmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"io"
	"io/fs"
	"math"
	mathrand "math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

func cmdDD(ctx context.Context, p *shell.Proc) int {
	return runDD(ctx, p, false)
}

// CmdGNUDD handles GNU coreutils dd(1), including the bytes/duration/throughput
// summary line, GNU size suffixes (kB/KiB/MB/MiB/GB/GiB), conv/oflag/iflag
// operands, and realistic NVMe write timing for multi-megabyte transfers.
func CmdGNUDD(ctx context.Context, p *shell.Proc) int {
	return runDD(ctx, p, true)
}

type ddOpts struct {
	inFile      string
	outFile     string
	statusMode  string
	ibs         int
	obs         int
	count       int
	skip        int
	seek        int
	convNotrunc bool
	convUcase   bool
	convLcase   bool
	syncWrite   bool
	countBytes  bool
	appendOut   bool
}

func parseDDArgs(p *shell.Proc) (ddOpts, bool) {
	opts := ddOpts{ibs: 512, obs: 512, count: -1}
	for _, arg := range p.Args[1:] {
		key, val, ok := strings.Cut(arg, "=")
		if !ok {
			if strings.HasPrefix(arg, "--") {
				continue
			}
			p.Errorf("dd: unrecognized operand '%s'", arg)
			return opts, false
		}
		switch key {
		case "if":
			opts.inFile = val
		case "of":
			opts.outFile = val
		case "bs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.ibs, opts.obs = n, n
		case "ibs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.ibs = n
		case "obs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.obs = n
		case "count":
			switch {
			case val == "0":
				opts.count = 0
			case parseDDSize(val) > 0:
				opts.count = parseDDSize(val)
			default:
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
		case "skip":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				opts.skip = n
			}
		case "seek":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				opts.seek = n
			}
		case "status":
			opts.statusMode = val
		case "conv":
			applyDDConv(&opts, val)
		case "oflag":
			applyDDOflag(&opts, val)
		case "iflag":
			for flag := range strings.SplitSeq(val, ",") {
				if flag == "count_bytes" {
					opts.countBytes = true
				}
			}
		default:
		}
	}
	return opts, true
}

func applyDDConv(opts *ddOpts, val string) {
	for flag := range strings.SplitSeq(val, ",") {
		switch flag {
		case "notrunc":
			opts.convNotrunc = true
		case "ucase":
			opts.convUcase = true
		case "lcase":
			opts.convLcase = true
		case "fsync", "fdatasync":
			opts.syncWrite = true
		default:
		}
	}
}

func applyDDOflag(opts *ddOpts, val string) {
	for flag := range strings.SplitSeq(val, ",") {
		switch flag {
		case "direct", "dsync", "sync":
			opts.syncWrite = true
		case "append":
			opts.appendOut = true
		default:
		}
	}
}

func readDDInput(p *shell.Proc, opts *ddOpts) (data []byte, sliced bool, err error) {
	switch opts.inFile {
	case "":
		// Stream from stdin without over-reading past skip+count so grouped
		// pipelines like `{ dd count=N; dd count=M; }` (e.g. Makeself) preserve
		// unread bytes for subsequent dd invocations.
		if opts.skip > 0 {
			skipBytes := clampMul(opts.skip, opts.ibs, vfs.MaxBytes)
			if _, skipErr := io.CopyN(io.Discard, p.Stdin, int64(skipBytes)); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				return nil, true, skipErr
			}
		}
		if opts.count == 0 {
			return nil, true, nil
		}
		limit := int64(vfs.MaxBytes)
		if opts.count > 0 {
			if opts.countBytes {
				limit = int64(min(opts.count, vfs.MaxBytes))
			} else {
				limit = int64(clampMul(opts.count, opts.ibs, vfs.MaxBytes))
			}
		}
		raw, readErr := io.ReadAll(io.LimitReader(p.Stdin, limit))
		return raw, true, readErr
	case "/dev/zero", "/dev/urandom", "/dev/random":
		var n int
		switch {
		case opts.count == 0:
			n = 0
		case opts.countBytes && opts.count > 0:
			n = min(opts.count, vfs.MaxBytes)
		default:
			n = clampMul(opts.ibs, max(opts.count, 1), vfs.MaxBytes)
		}
		buf := make([]byte, n)
		if opts.inFile != "/dev/zero" && n > 0 {
			_, _ = crand.Read(buf)
		}
		return buf, true, nil
	case "/dev/null":
		return nil, true, nil
	default:
		raw, readErr := p.Sh.FS.ReadFile(p.Abs(opts.inFile))
		return raw, false, readErr
	}
}

func writeDDOutput(p *shell.Proc, opts *ddOpts, data []byte) error {
	switch opts.outFile {
	case "":
		writeBytes(p.Stdout, data)
		return nil
	case "/dev/null":
		return nil
	default:
		outAbs := p.Abs(opts.outFile)
		outBytes := slices.Clone(data)
		if !opts.appendOut && (opts.seek > 0 || opts.convNotrunc) {
			existing, _ := p.Sh.FS.ReadFile(outAbs) //nolint:errcheck // non-existent target starts empty
			seekOff := clampMul(opts.seek, opts.obs, vfs.MaxBytes)
			needLen := min(seekOff+len(outBytes), vfs.MaxBytes)
			if opts.convNotrunc && len(existing) > needLen {
				needLen = len(existing)
			}
			merged := make([]byte, needLen)
			copy(merged, existing)
			if seekOff < len(merged) {
				copy(merged[seekOff:], outBytes)
			}
			outBytes = merged
		}
		return p.Sh.FS.WriteFile(outAbs, outBytes, 0o644, opts.appendOut)
	}
}

func runDD(ctx context.Context, p *shell.Proc, gnu bool) int {
	start := time.Now()
	opts, ok := parseDDArgs(p)
	if !ok {
		return 1
	}

	data, alreadySliced, err := readDDInput(p, &opts)
	if err != nil {
		if gnu {
			p.Errorf("dd: failed to open '%s': %s", opts.inFile, vfsErrMsg(err))
		} else {
			p.Errorf("dd: %s: %s", opts.inFile, vfsErrMsg(err))
		}
		return 1
	}

	if !alreadySliced {
		startOff := clampMul(opts.skip, opts.ibs, len(data))
		data = data[startOff:]
		if opts.count >= 0 {
			limit := clampMul(opts.count, opts.ibs, len(data))
			if opts.countBytes {
				limit = min(opts.count, len(data))
			}
			data = data[:limit]
		}
	}
	if opts.convUcase {
		data = bytes.ToUpper(data)
	} else if opts.convLcase {
		data = bytes.ToLower(data)
	}

	if err := writeDDOutput(p, &opts, data); err != nil {
		if gnu {
			p.Errorf("dd: failed to open '%s': %s", opts.outFile, vfsErrMsg(err))
		} else {
			p.Errorf("dd: %s: %s", opts.outFile, vfsErrMsg(err))
		}
		return 1
	}

	// Simulate plausible NVMe write latency for multi-megabyte transfers so
	// `dd` throughput and wrapping `time` measurements stay realistic and consistent.
	if gnu && len(data) >= mib && opts.outFile != "" && opts.outFile != "/dev/null" {
		mibs := float64(len(data)) / float64(mib)
		perMiB := 0.7 // ~1.4 GB/s buffered page-cache write
		if opts.syncWrite {
			perMiB = 1.8 // ~550 MB/s synced/direct NVMe write
		}
		targetMs := min(mibs*perMiB+float64(mathrand.IntN(3)), 150.0) //nolint:gosec // non-crypto latency jitter
		if rem := time.Duration(targetMs*float64(time.Millisecond)) - time.Since(start); rem > 0 {
			timer := time.NewTimer(rem)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}

	if opts.statusMode != "none" {
		fullIn, partIn := len(data)/opts.ibs, 0
		if len(data)%opts.ibs != 0 {
			partIn = 1
		}
		fullOut, partOut := len(data)/opts.obs, 0
		if len(data)%opts.obs != 0 {
			partOut = 1
		}
		p.Errorf("%d+%d records in\n%d+%d records out", fullIn, partIn, fullOut, partOut)
		if gnu && opts.statusMode != "noxfer" {
			elapsed := max(time.Since(start), 120*time.Microsecond)
			p.Errorf("%s", formatGNUDDSummary(int64(len(data)), elapsed))
		}
	}
	return 0
}

func formatGNUDDSummary(n int64, elapsed time.Duration) string {
	secs := elapsed.Seconds()
	rate := formatGNURate(float64(n) / secs)
	switch {
	case n == 1:
		return fmt.Sprintf("1 byte copied, %.6f s, %s", secs, rate)
	case n < 1000:
		return fmt.Sprintf("%d bytes copied, %.6f s, %s", n, secs, rate)
	case n < 1024:
		return fmt.Sprintf("%d bytes (%s) copied, %.6f s, %s", n, formatGNUSI(float64(n)), secs, rate)
	default:
		return fmt.Sprintf("%d bytes (%s, %s) copied, %.6f s, %s",
			n, formatGNUSI(float64(n)), formatGNUIEC(float64(n)), secs, rate)
	}
}

func formatGNUSI(n float64) string {
	switch {
	case n >= 1e9:
		return formatGNUScaled(n/1e9, "GB")
	case n >= 1e6:
		return formatGNUScaled(n/1e6, "MB")
	default:
		return formatGNUScaled(n/1e3, "kB")
	}
}

func formatGNUIEC(n float64) string {
	switch {
	case n >= 1<<30:
		return formatGNUScaled(n/(1<<30), "GiB")
	case n >= 1<<20:
		return formatGNUScaled(n/(1<<20), "MiB")
	default:
		return formatGNUScaled(n/1024, "KiB")
	}
}

func formatGNURate(bytesPerSec float64) string {
	switch {
	case bytesPerSec >= 1e9:
		return formatGNUScaled(bytesPerSec/1e9, "GB/s")
	case bytesPerSec >= 1e6:
		return formatGNUScaled(bytesPerSec/1e6, "MB/s")
	case bytesPerSec >= 1e3:
		return formatGNUScaled(bytesPerSec/1e3, "kB/s")
	default:
		return fmt.Sprintf("%.1f B/s", bytesPerSec)
	}
}

func formatGNUScaled(val float64, unit string) string {
	if val >= 9.95 {
		return fmt.Sprintf("%.0f %s", math.Round(val), unit)
	}
	return fmt.Sprintf("%.1f %s", val, unit)
}

// clampMul computes a*b clamped to [0, maxVal] without signed integer overflow.
func clampMul(a, b, maxVal int) int {
	if a <= 0 || b <= 0 || maxVal <= 0 {
		return 0
	}
	if a > maxVal/b {
		return maxVal
	}
	return a * b
}

func parseDDSize(s string) int {
	mult := 1
	switch {
	case strings.HasSuffix(s, "KiB"):
		mult, s = 1024, strings.TrimSuffix(s, "KiB")
	case strings.HasSuffix(s, "MiB"):
		mult, s = mib, strings.TrimSuffix(s, "MiB")
	case strings.HasSuffix(s, "GiB"):
		mult, s = gib, strings.TrimSuffix(s, "GiB")
	case strings.HasSuffix(s, "kB"):
		mult, s = 1000, strings.TrimSuffix(s, "kB")
	case strings.HasSuffix(s, "MB"):
		mult, s = 1_000_000, strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "GB"):
		mult, s = 1_000_000_000, strings.TrimSuffix(s, "GB")
	case len(s) > 1:
		switch s[len(s)-1] {
		case 'c':
			mult, s = 1, s[:len(s)-1]
		case 'w':
			mult, s = 2, s[:len(s)-1]
		case 'b':
			mult, s = 512, s[:len(s)-1]
		case 'k', 'K':
			mult, s = 1024, s[:len(s)-1]
		case 'm', 'M':
			mult, s = mib, s[:len(s)-1]
		case 'g', 'G':
			mult, s = gib, s[:len(s)-1]
		default:
		}
	default:
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0
	}
	return clampMul(n, mult, vfs.MaxBytes)
}

func cmdTar(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: tar {c|t|x}[vfz] [archive] [file ...]")
		return 1
	}
	var mode byte
	var archive string
	var chdir string
	verbose := false
	useGzip := false
	var files []string

	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-C" && i+1 < len(p.Args) {
			i++
			chdir = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "--") {
			p.Errorf("tar: %s: unknown function modifier", arg)
			return 1
		}
		if (i == 1 && !strings.HasPrefix(arg, "-")) || (strings.HasPrefix(arg, "-") && len(arg) > 1) {
			flags := strings.TrimPrefix(arg, "-")
			for j := range len(flags) {
				switch flags[j] {
				case 'c', 'x', 't':
					mode = flags[j]
				case 'v':
					verbose = true
				case 'z':
					useGzip = true
				case 'f':
					if i+1 < len(p.Args) {
						i++
						archive = p.Args[i]
					}
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}

	baseDir := p.Sh.Dir
	if chdir != "" {
		baseDir = p.Abs(chdir)
	}

	switch mode {
	case 'c':
		return tarCreate(p, archive, baseDir, files, useGzip, verbose)
	case 'x', 't':
		return tarRead(p, archive, baseDir, mode == 'x', useGzip, verbose)
	default:
		p.Errorf("tar: usage: tar {c|t|x}[vfz] [archive] [file ...]")
		return 1
	}
}

func tarCreate(p *shell.Proc, archive, baseDir string, files []string, useGzip, verbose bool) int {
	var buf bytes.Buffer
	var out io.Writer = &buf
	var gz *gzip.Writer
	if useGzip {
		gz = gzip.NewWriter(&buf)
		out = gz
	}
	tw := tar.NewWriter(out)
	for _, f := range files {
		abs := f
		if !path.IsAbs(abs) {
			abs = path.Join(baseDir, f)
		}
		if err := tarAddPath(p.Sh.FS, tw, abs, strings.TrimPrefix(f, "/"), p, verbose); err != nil {
			p.Errorf("tar: %s: %s", f, vfsErrMsg(err))
			return 1
		}
	}
	if err := tw.Close(); err != nil {
		p.Errorf("tar: %v", err)
		return 1
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			p.Errorf("tar: %v", err)
			return 1
		}
	}
	if archive == "" || archive == "-" {
		writeBytes(p.Stdout, buf.Bytes())
		return 0
	}
	if err := p.Sh.FS.WriteFile(p.Abs(archive), buf.Bytes(), 0o644, false); err != nil {
		p.Errorf("tar: %s: %s", archive, vfsErrMsg(err))
		return 1
	}
	return 0
}

func tarAddPath(fsys *vfs.FS, tw *tar.Writer, abs, name string, p *shell.Proc, verbose bool) error {
	node, err := fsys.Lstat(abs)
	if err != nil {
		return err
	}
	if verbose {
		p.Errorf("a %s", name)
	}
	hdr := &tar.Header{
		Name:    name,
		Mode:    int64(node.Mode.Perm()),
		Size:    node.Size,
		ModTime: node.MTime,
	}
	switch {
	case node.Mode.IsDir():
		hdr.Typeflag = tar.TypeDir
		hdr.Size = 0
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, child := range names {
			if err := tarAddPath(fsys, tw, path.Join(abs, child), path.Join(name, child), p, verbose); err != nil {
				return err
			}
		}
		return nil
	case node.Mode&fs.ModeSymlink != 0:
		hdr.Typeflag = tar.TypeSymlink
		hdr.Linkname = node.Target
		hdr.Size = 0
		return tw.WriteHeader(hdr)
	default:
		hdr.Typeflag = tar.TypeReg
		data, err := fsys.ReadFile(abs)
		if err != nil {
			return err
		}
		hdr.Size = int64(len(data))
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	}
}

func tarRead(proc *shell.Proc, archive, baseDir string, extract, useGzip, verbose bool) int {
	var raw []byte
	var err error
	if archive == "" || archive == "-" {
		raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
	} else {
		raw, err = proc.Sh.FS.ReadFile(proc.Abs(archive))
	}
	if err != nil {
		proc.Errorf("tar: %s: %s", archive, vfsErrMsg(err))
		return 1
	}
	var reader io.Reader = bytes.NewReader(raw)
	if useGzip || bytes.HasPrefix(raw, []byte("\x1f\x8b")) {
		gz, gzErr := gzip.NewReader(reader)
		if gzErr != nil {
			proc.Errorf("tar: %v", gzErr)
			return 1
		}
		defer gz.Close() //nolint:errcheck // read-only gzip stream
		reader = io.LimitReader(gz, vfs.MaxBytes)
	}
	const maxTarEntries = 2048
	tr := tar.NewReader(reader)
	entries := 0
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			proc.Errorf("tar: directory checksum error")
			return 1
		}
		entries++
		if entries > maxTarEntries {
			proc.Errorf("tar: archive exceeds entry limit")
			return 1
		}
		clean := path.Clean("/" + hdr.Name)
		rel := strings.TrimPrefix(clean, "/")
		if !extract {
			proc.Printf("%s\n", hdr.Name)
			continue
		}
		if verbose {
			proc.Errorf("x %s", hdr.Name)
		}
		if rel == "" {
			continue
		}
		dst := path.Join(baseDir, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = mkdirAll(proc.Sh.FS, dst, fs.FileMode(hdr.Mode&0o777)) //nolint:errcheck // best-effort dir create
		case tar.TypeSymlink:
			_ = mkdirAll(proc.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			_ = proc.Sh.FS.Symlink(hdr.Linkname, dst)      //nolint:errcheck // best-effort symlink
		case tar.TypeReg:
			rem := int64(vfs.MaxBytes) - totalBytes
			if rem <= 0 {
				proc.Errorf("tar: %s: No space left on device", hdr.Name)
				return 1
			}
			_ = mkdirAll(proc.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			data, err := io.ReadAll(io.LimitReader(tr, rem+1))
			if err != nil {
				proc.Errorf("tar: %v", err)
				return 1
			}
			if int64(len(data)) > rem {
				proc.Errorf("tar: %s: No space left on device", hdr.Name)
				return 1
			}
			totalBytes += int64(len(data))
			mode := fs.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			if err := proc.Sh.FS.WriteFile(dst, data, mode, false); err != nil {
				proc.Errorf("tar: %s: %s", hdr.Name, vfsErrMsg(err))
				return 1
			}
		default:
		}
	}
	return 0
}

func cmdGzip(ctx context.Context, p *shell.Proc) int {
	return runGzip(ctx, p, false)
}

func cmdGunzip(ctx context.Context, p *shell.Proc) int {
	return runGzip(ctx, p, true)
}

func runGzip(_ context.Context, proc *shell.Proc, decompress bool) int {
	toStdout := false
	keep := false
	var files []string
	for _, arg := range proc.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'd':
					decompress = true
				case 'c':
					toStdout = true
				case 'k':
					keep = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		files = []string{"-"}
		toStdout = true
	}
	status := 0
	for _, name := range files {
		var raw []byte
		var err error
		if name == "-" {
			raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
		} else {
			raw, err = proc.Sh.FS.ReadFile(proc.Abs(name))
		}
		if err != nil {
			proc.Errorf("gzip: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		var out []byte
		if decompress {
			gz, gzErr := gzip.NewReader(bytes.NewReader(raw))
			if gzErr != nil {
				proc.Errorf("gzip: %s: not in gzip format", name)
				status = 1
				continue
			}
			out, err = io.ReadAll(io.LimitReader(gz, vfs.MaxBytes))
			_ = gz.Close() //nolint:errcheck // read-only stream
			if err != nil {
				proc.Errorf("gzip: %s: %v", name, err)
				status = 1
				continue
			}
		} else {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write(raw) //nolint:errcheck // bytes.Buffer write never fails
			_ = gz.Close()       //nolint:errcheck // bytes.Buffer close never fails
			out = buf.Bytes()
		}
		if toStdout || name == "-" {
			writeBytes(proc.Stdout, out)
			continue
		}
		abs := proc.Abs(name)
		dst := abs + ".gz"
		if decompress {
			if !strings.HasSuffix(abs, ".gz") {
				proc.Errorf("gzip: %s: unknown suffix -- ignored", name)
				status = 1
				continue
			}
			dst = strings.TrimSuffix(abs, ".gz")
		}
		if err := proc.Sh.FS.WriteFile(dst, out, 0o644, false); err != nil {
			proc.Errorf("gzip: %s: %s", dst, vfsErrMsg(err))
			status = 1
			continue
		}
		if !keep {
			_ = proc.Sh.FS.Remove(abs) //nolint:errcheck // best-effort remove source
		}
	}
	return status
}
