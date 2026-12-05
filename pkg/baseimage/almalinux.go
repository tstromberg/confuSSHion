package baseimage

const almaLinuxUAMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`

// AlmaLinuxUA describes the official AlmaLinux 9 x86_64 base rootfs tarball
// from AlmaLinux/container-images and its pure-Go conversion pipeline.
var AlmaLinuxUA = &Spec{
	Name:     "almalinux-ua",
	Filename: "almalinux-9-default-amd64.tar.xz",
	URL: "https://raw.githubusercontent.com/AlmaLinux/container-images/" +
		"4c7693aeaade1d62fa407b3b37b500f55ee51871/default/amd64/almalinux-9-default-amd64.tar.xz",
	SHA256:  "02786cb8a380e2430946e42154d9b1bfb84c72503cce7389ebba4d51344ee012",
	Outputs: []string{"base.mounts", "rootfs.tar"},
	Convert: convertAlmaLinuxUATxz,
}

func convertAlmaLinuxUATxz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertXzTar(srcPath, outDir, "AlmaLinux 9 x86_64 rootfs", almaLinuxUAMountsTable, maxFreeBSDRootfsBytes, logf)
}
