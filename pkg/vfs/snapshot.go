package vfs

import (
	"path"
	"strings"
)

// SnapshotTree returns the simulated subtree at p rooted at /, with the
// overlay applied. The returned nodes are immutable and their contents are
// shared with the source tree. Links inside the subtree are copied as links.
func (f *FS) SnapshotTree(p string) (map[string]*Node, error) {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	root, node, err := f.walk(p, true)
	if err != nil {
		return nil, err
	}
	nodes := map[string]*Node{"/": node}
	prefix := strings.TrimSuffix(root, "/") + "/"
	for p, n := range f.Base.nodes {
		if relative, ok := strings.CutPrefix(p, prefix); ok && relative != "" {
			nodes[path.Join("/", relative)] = n
		}
	}
	for p, n := range f.Over.nodes {
		if relative, ok := strings.CutPrefix(p, prefix); ok && relative != "" {
			if n == nil {
				delete(nodes, "/"+relative)
			} else {
				nodes["/"+relative] = n
			}
		}
	}
	return nodes, nil
}
