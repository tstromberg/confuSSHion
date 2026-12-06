package baseimage

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/tstromberg/confuSSHion/pkg/diskimage"
)

const (
	redStarMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`
	maxRedStarRootfsBytes = 1 << 30 // 1 GiB safety guard on converted server rootfs
)

// RedStar describes the Red Star OS 3.0 Server (《붉은별》봉사기용체계 3.0,
// update 1, i686) installation ISO and its pure-Go RPM-to-TAR conversion
// pipeline.
var RedStar = &Spec{
	Name:     "redstar",
	Filename: "rss3_32_key_gui_20131212.iso",
	URL:      "https://archive.org/download/red-star-os-3_0-server/original%20files/rss3_32_key_gui_20131212.iso",
	SHA256:   "c2391246f8e39a99e7d86b25d3f5dc6250e8d21f1b8616dc80e71b0635a9880f",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertRedStarISO,
}

// redStarExcludedRPMPrefixes trims desktop GUI, office/browser, printing,
// virtualization, MySQL, Samba, Java 6, and wireless-firmware packages from the
// 835-RPM server DVD so the converted rootfs.tar stays compact (~200-350 MiB)
// while preserving the full Red Star OS 3.0 Server CLI, kernel, core libraries,
// web/PostgreSQL server stack, and KCC/DPRK system packages.
var redStarExcludedRPMPrefixes = []string{
	"MySQL-",
	"samba",
	"java-1.6.0-openjdk",
	"xorg-x11-",
	"libX", "libxcb", "xcb-",
	"gnome-", "gdm", "gtk", "gdk-", "metacity", "nautilus", "gedit", "evince",
	"yelp", "zenity", "eog", "vte", "GConf2", "ORBit2", "gvfs", "libgnome",
	"libbonobo", "libwnck", "notification-daemon", "polkit-gnome", "usermode-gtk",
	"kdelibs", "qt-", "qt3", "phonon",
	"firefox", "xulrunner",
	"rss3-themes", "rss3-oxygen-icon", "rss3-cursor-theme",
	"plymouth",
	"beam-",
	"cups", "foomatic", "ghostscript", "hpijs", "hplip", "paps", "pbm212030",
	"printer-filters", "enscript", "urw-fonts", "fonts-", "dejavu-", "liberation-",
	"sazanami-", "baekmuk-", "cjkuni-", "lohit-", "smc-", "wqy-", "xkeyboard-",
	"ibus", "klocale-gui", "launcher-", "libkcg", "cdparanoia",
	"pango", "cairo", "mesa-", "pixman", "librsvg", "poppler", "pulseaudio",
	"alsa-", "gstreamer", "totem-", "esound", "libcanberra", "sound-theme",
	"qemu-", "libvirt", "virt-manager", "python-virtinst", "spice-", "usbredir",
	"vgabios", "seabios", "gpxe-", "febootstrap",
	"freeradius", "dovecot", "sendmail", "postfix", "squid", "tomcat",
	"php-", "php-5",
	"kernel-firmware", "aic94xx-firmware", "atmel-firmware", "b43-", "bfa-firmware",
	"ipw2", "ivtv-firmware", "iwl", "libertas-", "ql2", "rt61pci-", "rt73usb-",
	"zd1211-", "xorg-x11-drv-",
	"httpd-manual",
	"setools-libs-java", "policycoreutils-gui", "selinux-policy-rss-gui",
}

func skipRedStarRPM(baseName string) bool {
	for _, pfx := range redStarExcludedRPMPrefixes {
		if strings.HasPrefix(baseName, pfx) {
			return true
		}
	}
	return false
}

func skipRedStarPath(cleanPath string) bool {
	if cleanPath == "/tmp" || strings.HasPrefix(cleanPath, "/tmp/") {
		return true
	}
	// Skip the ~100 MiB raw locale-archive template (glibc-common %post normally
	// compiles and deletes it).
	if cleanPath == "/usr/lib/locale/locale-archive.tmpl" {
		return true
	}
	// Keep Korean (ko, ko_KP, ko_KR) and English locales; drop other languages.
	if rest, ok := strings.CutPrefix(cleanPath, "/usr/share/locale/"); ok && rest != "" {
		lang, _, _ := strings.Cut(rest, "/")
		if lang != "ko" && !strings.HasPrefix(lang, "ko_") &&
			lang != "en" && !strings.HasPrefix(lang, "en_") &&
			lang != "C" && lang != "locale.alias" {
			return true
		}
	}
	// Keep KCC/Red Star documentation while trimming bulky upstream package docs.
	if rest, ok := strings.CutPrefix(cleanPath, "/usr/share/doc/"); ok && rest != "" {
		dir, _, _ := strings.Cut(rest, "/")
		lower := strings.ToLower(dir)
		if !strings.Contains(lower, "redstar") && !strings.Contains(lower, "rss") &&
			!strings.Contains(lower, "intcheck") && !strings.Contains(lower, "kcj2") &&
			!strings.Contains(lower, "kdnkit") {
			return true
		}
	}
	return false
}

type redStarRPMJob struct {
	file *diskimage.File
	name string
}

type redStarRPMResult struct {
	err      error
	tarBytes []byte
}

func convertRedStarISO(isoPath, outDir string, logf func(string, ...any)) error {
	isoFile, err := os.Open(filepath.Clean(isoPath))
	if err != nil {
		return fmt.Errorf("open iso %s: %w", isoPath, err)
	}
	defer isoFile.Close() //nolint:errcheck // read-only ISO

	var jobs []redStarRPMJob
	walkErr := diskimage.Walk(isoFile, "/Packages", func(name string, df *diskimage.File) error {
		if df.Mode.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".rpm") {
			return nil
		}
		base := path.Base(name)
		if skipRedStarRPM(base) {
			return nil
		}
		jobs = append(jobs, redStarRPMJob{name: name, file: df})
		return nil
	})
	if walkErr != nil {
		return fmt.Errorf("walk /Packages in %s: %w", isoPath, walkErr)
	}
	if len(jobs) == 0 {
		return fmt.Errorf("no RPM packages found in /Packages of %s", isoPath)
	}
	slices.SortFunc(jobs, func(a, b redStarRPMJob) int { return strings.Compare(a.name, b.name) })

	logf("  extracting %d Red Star OS 3.0 Server RPMs -> rootfs.tar...", len(jobs))

	destPath := filepath.Join(outDir, "rootfs.tar")
	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) //nolint:gosec // read-only base image
	if err != nil {
		return fmt.Errorf("create %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:errcheck // best-effort cleanup on failure
		}
	}()

	// Decompress RPMs concurrently with bounded in-flight memory, then merge
	// their TAR streams in sorted RPM order so rootfs.tar is deterministic.
	workers := min(max(runtime.NumCPU(), 1), 8)
	sem := make(chan struct{}, workers*2)
	slots := make([]chan redStarRPMResult, len(jobs))
	for i := range slots {
		slots[i] = make(chan redStarRPMResult, 1)
	}
	workCh := make(chan int, workers*2)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := range workCh {
				job := jobs[idx]
				var buf bytes.Buffer
				tw := tar.NewWriter(&buf)
				sr := io.NewSectionReader(job.file.Data, 0, job.file.Size)
				_, err := diskimage.ExtractRPMToTAR(sr, tw, &diskimage.RPMExtractOptions{
					Skip: skipRedStarPath,
				})
				closeErr := tw.Close()
				var res redStarRPMResult
				switch {
				case err != nil:
					res.err = fmt.Errorf("extract %s: %w", job.name, err)
				case closeErr != nil:
					res.err = fmt.Errorf("close tar for %s: %w", job.name, closeErr)
				default:
					res.tarBytes = buf.Bytes()
				}
				slots[idx] <- res
			}
		})
	}

	go func() {
		for i := range jobs {
			sem <- struct{}{}
			workCh <- i
		}
		close(workCh)
	}()

	tw := tar.NewWriter(out)
	seenDirs := make(map[string]bool)
	seenFiles := make(map[string]bool)
	var totalBytes int64
	var mergeErr error

	for i := range jobs {
		res := <-slots[i]
		<-sem
		if mergeErr != nil {
			continue
		}
		if res.err != nil {
			mergeErr = res.err
			continue
		}
		if err := mergeTARStream(tw, bytes.NewReader(res.tarBytes), seenDirs, seenFiles, &totalBytes); err != nil {
			mergeErr = fmt.Errorf("merge %s: %w", jobs[i].name, err)
		}
	}
	wg.Wait()

	if mergeErr != nil {
		_ = tw.Close()  //nolint:errcheck // the merge error is the one worth reporting
		_ = out.Close() //nolint:errcheck // the deferred cleanup removes the partial file
		return mergeErr
	}

	if err := tw.Close(); err != nil {
		_ = out.Close() //nolint:errcheck // the finalize error is the one worth reporting
		return fmt.Errorf("finalize rootfs.tar: %w", err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(redStarMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	logf("  wrote rootfs.tar (%d dirs, %d files, %.1f MiB)", len(seenDirs), len(seenFiles), float64(totalBytes)/(1024*1024))
	return nil
}

func mergeTARStream(
	dst *tar.Writer,
	src io.Reader,
	seenDirs, seenFiles map[string]bool,
	totalBytes *int64,
) error {
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		clean := path.Clean("/" + strings.TrimPrefix(hdr.Name, "./"))
		if clean == "/" {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if seenDirs[clean] {
				continue
			}
			seenDirs[clean] = true
			if err := dst.WriteHeader(hdr); err != nil {
				return err
			}
			continue
		}
		if seenFiles[clean] {
			if hdr.Size > 0 {
				if _, err := io.Copy(io.Discard, tr); err != nil { //nolint:gosec // discarding a duplicate entry buffers nothing
					return err
				}
			}
			continue
		}
		*totalBytes += hdr.Size
		if *totalBytes > maxRedStarRootfsBytes {
			return fmt.Errorf("converted rootfs exceeds %d byte limit", maxRedStarRootfsBytes)
		}
		seenFiles[clean] = true
		if err := dst.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Size > 0 {
			if _, err := io.CopyN(dst, tr, hdr.Size); err != nil {
				return err
			}
		}
	}
}
