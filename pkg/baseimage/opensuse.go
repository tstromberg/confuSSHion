package baseimage

const openSUSELeapMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`

// OpenSUSELeap describes the official openSUSE Leap 15.6 x86_64 base rootfs
// tarball from download.opensuse.org and its pure-Go conversion pipeline.
var OpenSUSELeap = &Spec{
	Name:     "opensuse-leap",
	Filename: "opensuse-leap-image.x86_64-15.6.0-lxc-Build19.146.tar.xz",
	URL:      "https://download.opensuse.org/distribution/leap/15.6/appliances/opensuse-leap-image.x86_64-15.6.0-lxc-Build19.146.tar.xz",
	SHA256:   "90e5eaa92ceb86a1f62f06f7400ca5ddd35c12c7768c0bdf72dc9a2d391df084",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertOpenSUSELeapTxz,
}

func convertOpenSUSELeapTxz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertXzTar(srcPath, outDir, "openSUSE Leap 15.6 x86_64 rootfs", openSUSELeapMountsTable, maxFreeBSDRootfsBytes, logf)
}
