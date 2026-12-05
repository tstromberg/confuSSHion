package baseimage

const fedora42MountsTable = `# image      directory  mount point
rootfs.tar   /          /
hide         /etc/wsl.conf
hide         /etc/wsl-distribution.conf
hide         /usr/lib/wsl-distribution.conf
hide         /usr/lib/tmpfiles.d/wsl-setup.conf
hide         /usr/share/licenses/wsl-setup
hide         /usr/share/user-tmpfiles.d/wsl-setup.conf
hide         /usr/libexec/wsl
`

// Fedora42 describes the official Fedora Linux 42 x86_64 base rootfs tarball
// (with WSL metadata stripped via base.mounts) and its pure-Go conversion pipeline.
var Fedora42 = &Spec{
	Name:     "fedora",
	Filename: "Fedora-WSL-Base-42-1.1.x86_64.tar.xz",
	URL:      "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/42/Container/x86_64/images/Fedora-WSL-Base-42-1.1.x86_64.tar.xz",
	SHA256:   "99fb3d05d78ca17c6815bb03cf528da8ef82ebc6260407f2b09461e0da8a1b8d",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertFedora42Txz,
}

func convertFedora42Txz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertXzTar(srcPath, outDir, "Fedora 42 x86_64 rootfs", fedora42MountsTable, maxFreeBSDRootfsBytes, logf)
}
