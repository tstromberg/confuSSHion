package baseimage

// DebianAmd64 describes the official Debian 14 (forky) amd64 base rootfs
// tarball from debuerreotype/docker-debian-artifacts and its pure-Go
// conversion pipeline.
var DebianAmd64 = &Spec{
	Name:     "debian-amd64",
	Filename: "debian-14-forky-amd64-rootfs.tar.gz",
	URL: "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/" +
		"865e49bb5782df1fa4b4c4d8d474e3583b67bfda/forky/oci/blobs/rootfs.tar.gz",
	SHA256:  "e0532024bbbbe838be5cdb81657e837efca9a68f1a5e2c55bc6bd02a30fae548",
	Outputs: []string{"base.mounts", "rootfs.tar"},
	Convert: convertDebianRISCVTarGz,
}
