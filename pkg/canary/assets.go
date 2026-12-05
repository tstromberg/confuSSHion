package canary

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"k8s.io/klog/v2"
)

var (
	assetDirMu sync.RWMutex
	assetDir   string
)

// SetAssetDir overrides the directory from which binary/secret canary token
// files (such as handover.docx and kubeconfig) are loaded at runtime.
// Passing "" restores default resolution (CONFUSSHION_CANARY_DIR, ~/.canaries,
// /etc/confusshion/canaries, /usr/local/etc/confusshion/canaries).
func SetAssetDir(dir string) {
	assetDirMu.Lock()
	assetDir = strings.TrimSpace(dir)
	assetDirMu.Unlock()
}

// candidateAssetDirs returns the ordered list of directories to search for
// canary token files.
func candidateAssetDirs() []string {
	assetDirMu.RLock()
	explicit := assetDir
	assetDirMu.RUnlock()

	if explicit != "" {
		return []string{explicit}
	}
	if envDir := strings.TrimSpace(os.Getenv("CONFUSSHION_CANARY_DIR")); envDir != "" {
		return []string{envDir}
	}

	var dirs []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".canaries"))
	}
	dirs = append(dirs,
		"/etc/confusshion/canaries",
		"/usr/local/etc/confusshion/canaries",
	)
	return dirs
}

// loadAsset reads a canary token file by filename from the configured canary
// directory. Returns nil if the file is not present so deployments without
// optional token files still build and run cleanly.
func loadAsset(name string) []byte {
	clean := filepath.Base(name)
	if clean == "" || clean == "." || clean == ".." {
		return nil
	}
	for _, dir := range candidateAssetDirs() {
		full := filepath.Join(dir, clean)
		data, err := os.ReadFile(full)
		if err == nil && len(data) > 0 {
			klog.V(2).Infof("canary: loaded %s (%d bytes) from %s", clean, len(data), full)
			return data
		}
	}
	klog.V(2).Infof("canary: asset %s not found in configured canary dirs; skipping", clean)
	return nil
}

// loadTextAsset reads a multi-line text canary file and returns its trimmed
// contents, or "" when the file is absent or empty.
func loadTextAsset(name string) string {
	data := loadAsset(name)
	if len(data) == 0 {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// loadTextLine reads a single-value canary config file (such as a URL or DNS
// domain), skipping blank lines and # comments.
func loadTextLine(name string) string {
	data := loadAsset(name)
	if len(data) == 0 {
		return ""
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		return trimmed
	}
	return ""
}
