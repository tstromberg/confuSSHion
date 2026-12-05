package baseimage

// UbuntuAmd64 describes the official Ubuntu 24.04.5 LTS (Noble Numbat) amd64
// base rootfs tarball from cdimage.ubuntu.com.
var UbuntuAmd64 = &Spec{
	Name:     "ubuntu-amd64",
	Filename: "ubuntu-base-24.04.5-base-amd64.tar.gz",
	URL:      "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz",
	SHA256:   "e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertDebianRISCVTarGz,
}
