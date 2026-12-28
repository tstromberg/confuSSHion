package vfs

import (
	"bytes"
	"crypto/sha256"
	"slices"
)

// A copy through shell redirection carries no source path to the destination.
const maxStockExecutables = 64

type stockExecutable struct {
	digest [sha256.Size]byte
	size   int
}

func (o *Overlay) rememberStockExecutable(data []byte, executable bool) {
	if len(data) == 0 || (!executable && !bytes.HasPrefix(data, []byte("\x7fELF"))) {
		return
	}
	file := stockExecutable{digest: sha256.Sum256(data), size: len(data)}
	o.mu.Lock()
	defer o.mu.Unlock()
	if slices.Contains(o.stockExecutables, file) {
		return
	}
	if len(o.stockExecutables) == maxStockExecutables {
		copy(o.stockExecutables, o.stockExecutables[1:])
		o.stockExecutables = o.stockExecutables[:maxStockExecutables-1]
	}
	o.stockExecutables = append(o.stockExecutables, file)
}

// IsStockExecutable reports whether data exactly matches an executable
// previously read from this overlay's base image.
func (o *Overlay) IsStockExecutable(data []byte) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	for i, file := range o.stockExecutables {
		if file.size == len(data) {
			match := stockExecutable{digest: sha256.Sum256(data), size: len(data)}
			return slices.Contains(o.stockExecutables[i:], match)
		}
	}
	return false
}
