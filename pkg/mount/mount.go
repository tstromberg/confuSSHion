// Package mount builds the base tree of a virtual filesystem from
// directories of disk images, as listed in a mount table.
//
// Each line of a table names an image, a directory within it, and where that
// directory appears. Images are named relative to the table's directory. A
// "hide" line removes a path and everything beneath it:
//
//	# image   directory  mount point
//	root.ufs  /          /
//	usr.iso   /          /usr
//	misc.iso  /var       /var
//	hide      /.autoinstall
//
// Later lines are laid over earlier ones: directories merge, and anything
// else replaces what was there. See package diskimage for the formats.
package mount

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/diskimage"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Tree is the filesystem a mount table describes. File contents are read
// from the images as needed, so they stay open until Close.
type Tree struct {
	Nodes  map[string]*vfs.Node // by absolute path, for vfs.NewBase
	images []*os.File
}

// Close closes the images.
func (t *Tree) Close() error {
	var errs []error
	for _, f := range t.images {
		errs = append(errs, f.Close())
	}
	return errors.Join(errs...)
}

// Load reads the mount table in the named file.
func Load(table string) (*Tree, error) {
	src, err := os.ReadFile(table) //nolint:gosec // the operator names this file
	if err != nil {
		return nil, err
	}
	t := &Tree{Nodes: make(map[string]*vfs.Node)}
	line := 0
	for text := range strings.Lines(string(src)) {
		line++
		f := strings.Fields(text)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch {
		case len(f) == 2 && f[0] == "hide":
			p := path.Clean("/" + f[1])
			delete(t.Nodes, p)
			t.removeBelow(p)
		case len(f) == 3:
			image := f[0]
			if !filepath.IsAbs(image) {
				image = filepath.Join(filepath.Dir(table), image)
			}
			err = t.mount(image, f[1], path.Clean("/"+f[2]))
		default:
			err = errors.New("want an image, a directory, and a mount point")
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("%s:%d: %w", table, line, err), t.Close())
		}
	}
	if t.Nodes["/"] == nil {
		return nil, errors.Join(fmt.Errorf("%s: nothing is mounted on /", table), t.Close())
	}
	if err := t.nameOwners(); err != nil {
		return nil, errors.Join(err, t.Close())
	}
	return t, nil
}

// removeBelow removes everything beneath the path p.
func (t *Tree) removeBelow(p string) {
	prefix := strings.TrimSuffix(p, "/") + "/"
	maps.DeleteFunc(t.Nodes, func(k string, _ *vfs.Node) bool { return strings.HasPrefix(k, prefix) })
}

// mount lays the directory dir of the named image over the tree at the path at.
func (t *Tree) mount(image, dir, at string) error {
	f, err := os.Open(image) //nolint:gosec // the operator names this file
	if err != nil {
		return err
	}
	t.images = append(t.images, f)
	return diskimage.Walk(f, dir, func(name string, file *diskimage.File) error {
		p := path.Join(at, name)
		if old := t.Nodes[p]; old != nil && old.Mode.IsDir() && !file.Mode.IsDir() {
			t.removeBelow(p)
		}
		owner := file.Owner
		if owner == "" {
			owner = strconv.Itoa(file.UID)
		}
		group := file.Group
		if group == "" {
			group = strconv.Itoa(file.GID)
		}
		n := &vfs.Node{
			Mode:   file.Mode,
			Owner:  owner,
			Group:  group,
			MTime:  file.ModTime,
			Target: file.Target,
			Size:   file.Size,
			Source: file.Data,
		}
		t.Nodes[p] = n
		return nil
	})
}

// nameOwners replaces numeric owners and groups with the names that the
// tree's own passwd and group files give them.
func (t *Tree) nameOwners() error {
	users, err := t.idNames("/etc/passwd")
	if err != nil {
		return err
	}
	groups, err := t.idNames("/etc/group")
	if err != nil {
		return err
	}
	for _, n := range t.Nodes {
		n.Owner = cmp.Or(users[n.Owner], n.Owner)
		n.Group = cmp.Or(groups[n.Group], n.Group)
	}
	return nil
}

// idNames maps each ID in a passwd or group file to the first name listed
// for it. A missing file maps nothing.
func (t *Tree) idNames(p string) (map[string]string, error) {
	names := make(map[string]string)
	n := t.Nodes[p]
	if n == nil || n.Source == nil {
		return names, nil
	}
	data, err := io.ReadAll(io.NewSectionReader(n.Source, 0, n.Size))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) > 2 && names[f[2]] == "" {
			names[f[2]] = f[0]
		}
	}
	return names, nil
}
