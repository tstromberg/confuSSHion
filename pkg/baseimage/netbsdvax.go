package baseimage

// NetBSDVax describes the official NetBSD 10.1/vax base.tgz distribution set
// and its pure-Go conversion pipeline.
var NetBSDVax = &Spec{
	Name:     "netbsd-vax",
	Filename: "netbsd-10.1-vax-base.tgz",
	URL:      "https://archive.netbsd.org/pub/NetBSD-archive/NetBSD-10.1/vax/binary/sets/base.tgz",
	SHA256:   "04d72bfb5943e11aaabd7ce353c2c2bd90d438ee2603806cab96668ca4e6e082",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertNetBSDVaxTarGz,
}

func convertNetBSDVaxTarGz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertGzipTar(srcPath, outDir, "NetBSD 10.1/vax base.tgz", debianRISCVMountsTable, maxOpenBSDRootfsBytes, logf)
}
