package baseimage

// OpenWrtMipsel is the official OpenWrt 24.10.1 mipsel (malta/le) rootfs tarball.
var OpenWrtMipsel = &Spec{
	Name:     "openwrt-mipsel",
	Filename: "openwrt-24.10.1-malta-le-default-rootfs.tar.gz",
	URL:      "https://downloads.openwrt.org/releases/24.10.1/targets/malta/le/openwrt-24.10.1-malta-le-default-rootfs.tar.gz",
	SHA256:   "3a9ed3b8f229adef4387f537def90da514c0094f488ca66fda34c99f5fc518ee",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertDebianRISCVTarGz,
}
