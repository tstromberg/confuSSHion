package wolfi

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// applets are the 219 applets of Wolfi's busybox 1.38.0-r4 build, as its
// binary lists them. busyboxconfig leaves out wget, nc, ip, ifconfig,
// nslookup, telnet, tftp, and mount.
var applets = []string{
	"[", "[[", "add-shell", "addgroup", "adduser", "adjtimex", "arch", "arping", "ash", "awk", "base64",
	"basename", "bbconfig", "bc", "beep", "bunzip2", "bzcat", "bzip2", "cal", "cat", "chattr", "chgrp", "chmod",
	"chown", "chpasswd", "chroot", "chrt", "cksum", "clear", "cmp", "comm", "cp", "cpio", "cryptpw", "cut",
	"date", "dc", "dd", "delgroup", "deluser", "df", "diff", "dirname", "dmesg", "dnsdomainname", "dos2unix",
	"du", "echo", "ed", "egrep", "env", "expand", "expr", "factor", "fallocate", "false", "fgrep", "find",
	"findfs", "flock", "fold", "free", "fsync", "fuser", "getfattr", "getopt", "getty", "grep", "groups",
	"gunzip", "gzip", "hd", "head", "hexdump", "hostid", "hostname", "id", "inotifyd", "install", "ionice",
	"iostat", "ipcrm", "ipcs", "kill", "killall", "killall5", "less", "link", "linux32", "linux64", "ln",
	"logger", "login", "ls", "lsattr", "lsblk", "lsof", "lzcat", "lzma", "lzop", "lzopcat", "md5sum",
	"microcom", "mkdir", "mkfifo", "mknod", "mkpasswd", "mktemp", "more", "mountpoint", "mpstat", "mv",
	"netstat", "nice", "nl", "nmeter", "nohup", "nologin", "nproc", "nsenter", "od", "passwd", "paste", "pgrep",
	"pidof", "ping", "ping6", "pipe_progress", "pivot_root", "pkill", "pmap", "printenv", "printf", "ps",
	"pstree", "pwd", "pwdx", "rdev", "readahead", "readlink", "realpath", "remove-shell", "renice", "reset",
	"resize", "rev", "rm", "rmdir", "run-parts", "sed", "seq", "setpriv", "setserial", "setsid", "sh",
	"sha1sum", "sha256sum", "sha384sum", "sha3sum", "sha512sum", "shred", "shuf", "sleep", "sort", "split",
	"stat", "strings", "stty", "su", "sum", "sync", "sysctl", "tac", "tail", "tar", "tee", "test", "time",
	"timeout", "top", "touch", "tr", "traceroute", "traceroute6", "tree", "true", "truncate", "tsort", "tty",
	"ttysize", "tunctl", "uname", "unexpand", "uniq", "unix2dos", "unlink", "unlzma", "unlzop", "unxz", "unzip",
	"uptime", "usleep", "uudecode", "uuencode", "uuidgen", "vconfig", "vi", "vlock", "vmstat", "watch", "wc",
	"which", "who", "whoami", "xargs", "xxd", "xzcat", "yes", "zcat",
}

// passwd is wolfi-baselayout's /etc/passwd plus the image's nonroot user.
//
//nolint:gosec // /etc/passwd has no password hashes, only "x"
const passwd = `root:x:0:0:root:/root:/bin/ash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
adm:x:3:4:adm:/var/adm:/sbin/nologin
lp:x:4:7:lp:/var/spool/lpd:/sbin/nologin
sync:x:5:0:sync:/sbin:/bin/sync
shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown
halt:x:7:0:halt:/sbin:/sbin/halt
mail:x:8:12:mail:/var/mail:/sbin/nologin
news:x:9:13:news:/var/lib/news:/sbin/nologin
uucp:x:10:14:uucp:/var/spool/uucppublic:/sbin/nologin
operator:x:11:0:operator:/root:/sbin/nologin
man:x:13:15:man:/usr/man:/sbin/nologin
postmaster:x:14:12:postmaster:/var/mail:/sbin/nologin
cron:x:16:16:cron:/var/spool/cron:/sbin/nologin
ftp:x:21:21::/var/lib/ftp:/sbin/nologin
sshd:x:22:22:sshd:/dev/null:/sbin/nologin
nobody:x:65534:65534:nobody:/:/sbin/nologin
nonroot:x:65532:65532::/home/nonroot:/bin/sh
`

// group is wolfi-baselayout's /etc/group plus the image's nonroot group.
const group = `root:x:0:root
bin:x:1:root,bin,daemon
daemon:x:2:root,bin,daemon
sys:x:3:root,bin,adm
adm:x:4:root,adm,daemon
tty:x:5:
disk:x:6:root,adm
lp:x:7:lp
mem:x:8:
kmem:x:9:
wheel:x:10:root
floppy:x:11:root
mail:x:12:mail
news:x:13:news
uucp:x:14:uucp
man:x:15:man
cron:x:16:cron
console:x:17:
audio:x:18:
cdrom:x:19:
dialout:x:20:root
ftp:x:21:
sshd:x:22:
input:x:23:
at:x:25:at
tape:x:26:root
video:x:27:root
netdev:x:28:
readproc:x:30:
kvm:x:34:kvm
games:x:35:
shadow:x:42:
cdrw:x:80:
usb:x:85:
ntp:x:123:
nofiles:x:200:
smmsp:x:209:smmsp
locate:x:245:
utmp:x:406:
nogroup:x:65533:
nobody:x:65534:
nonroot:x:65532:
`

// profile is wolfi-baselayout's /etc/profile.
const profile = `# Append "$1" to $PATH when not already in.
# Copied from Arch Linux, see #12803 for details.
append_path () {
	case ":$PATH:" in
		*:"$1":*)
			;;
		*)
			PATH="${PATH:+$PATH:}$1"
			;;
	esac
}

append_path "/usr/local/sbin"
append_path "/usr/local/bin"
append_path "/usr/bin"
append_path "/usr/sbin"
append_path "/sbin"
append_path "/bin"
unset -f append_path

export PATH
export PAGER=less
umask 022

PS1='\h:\w\$ '
export PS1

for script in /etc/profile.d/*.sh ; do
	if [ -r "$script" ] ; then
		. "$script"
	fi
done
unset script
`

// sshdConfig is openssh-server-config's sshd_config, comments left out.
const sshdConfig = `Include /etc/ssh/sshd_config.d/*.conf
AuthorizedKeysFile	.ssh/authorized_keys
Subsystem	sftp	/usr/lib/ssh/sftp-server
`

// wolfiSigningKey is the wolfi-keys package's /etc/apk/keys/wolfi-signing.rsa.pub.
const wolfiSigningKey = `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA5qQUHmzqX9oa/RS3OSgL
YTYB1mzvVmnWC0JXsAafdgRkavJ9xRhsXMKXWPKMghZw6UnkxuxQCZlB9UhaFqed
X7SWfQ8qRgECFmdGUjoeV7P3VUkg17RU0mUKsXZZF/2mU+jCGyk5eweKcLWrk6bn
lNNF1vBJ9EXbHdfvbQsA5GfLku5tJhqRJ4FVQAGCw+1JoSKu+o3q+6xP7z6kMfR9
cp54FSj48rTJUibbAv+cPtZ3AnbpjdyarV7SYMfxp14Q/KR0CJYDihG3CFoU+TaM
dr7LUrgXaYw7m7g8hA2PY1jF8aqDqVFjVu/csPKnKVQSqNHfm4C4gljwT6TDVhPe
6xKSGKfAUNvHx2RIqSsZJCh68Af+VnfuimbHMYzGhzV4/efihpJlYsDnOXJj/PeY
SbEIYG2yoI3AYvDFyFX2OAOtQ9d4TPs4zS4aDg4R3UseXLib46FX3ZTfIi1/W0IO
eC3AFU5mK+02jq+7swcGbgzem30dFA/B3n8NQExJjF2WlGNJxFw2WnJQqKIkIh0s
km5jaxJ28xYgik+bEgxy1LsilKTowdkbEPRKv36JGdap4dOEGR+LwZsM+ontF1AO
wY6tvwtZKJWhgj7ES3BdtiC1GA2htFnP90lA7KnKbSMOxwWtSCH8spitdPdzgI8G
SxrOb0SZs6ZFAxYYe3GlvS0CAwEAAQ==
-----END PUBLIC KEY-----
`

// clusterCA is the cluster's CA certificate (CN=kubernetes).
const clusterCA = `-----BEGIN CERTIFICATE-----
MIIC+jCCAeKgAwIBAgIUYuk6KpkY0dWlbDzyrHGBugEQBSQwDQYJKoZIhvcNAQEL
BQAwFTETMBEGA1UEAwwKa3ViZXJuZXRlczAeFw0yNjEyMDcwMjI4NTZaFw0zNjEy
MDQwMjI4NTZaMBUxEzARBgNVBAMMCmt1YmVybmV0ZXMwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQC56I7D/D8ghK4WX4ibKDxPMa149+wNSXb9xI/DIsIc
9yxOEKk3pABA7m1U1YgOOMqpy7MA/0Lbj46GTtPZrl9gZloYkJz+UKMr0IvWTQ6g
MJNLS8M01oky8bb6HxMCGazST7VEfUsVi4bvztqtIo7amo88m/XMZHxqO6hOrvqh
5LiqQgpoGhv+r8qqAoj3YPu6+IJuuS20ymSKK0P90XcT/RxJcOxa2q+60ElwlW0P
Km4Lkr+1pGyq1VHaktHAU3wXTuQPQ8YD9e81+iEzeA24yvvIJSwPvtDJ9D9W3xYh
dRvWw+V4IYCmbptSeEFxpD5W3bTv8hVRDFh70VSNbHqnAgMBAAGjQjBAMB0GA1Ud
DgQWBBS+1fR2CltuAk2kuYrPBFcSsz9/ODAPBgNVHRMBAf8EBTADAQH/MA4GA1Ud
DwEB/wQEAwICpDANBgkqhkiG9w0BAQsFAAOCAQEANIrCN7WqSO8O+yRfDurKhNZD
/1709uAbFV6Wnxmd1GvQD4eFGkEV/r4V9kfTckJRIj9ORtNH0+qEsM5RRrKoBLkm
cAQ54BE1jjnJ0DGKO6352jObOOjX/IWLxkgiLVXYULLYGL7auyUontD0PxyS8ePp
vaS6pbqtzOT1UC2Wr0o7P+l/D6L4v2vOAtBOJvxy9NlyC0LpK+CvS87X9xJvwbJd
dMbzAPASEABqtfDzeB6KQWKRp4m6er1PFnmmfCtBZb0E2rgTXG+9s+RLheMeBPub
rz1KZELf2z8b6qteObozx9iVFkCXe8JIE2N9BSFIEHTjhP1FDefj0+xaZs/d0w==
-----END CERTIFICATE-----
`

const (
	hostKeyPub    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHziv0nEyFhXMqIaa2ZcywbQBz6v3yiSwFSnXHuU2usu"
	authorizedKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM437gR9mNeO9ABTVnt7k1uuE6z4iYL3XWnEQOY1B8aW ci-bot@runner-images\n"
)

// serviceAccountToken is the projected token of the pod's service account.
func serviceAccountToken(host string) string {
	enc := base64.RawURLEncoding.EncodeToString
	const iat = 1796300000
	claims := fmt.Sprintf(`{"aud":["https://kubernetes.default.svc"],"exp":%d,"iat":%d,`+
		`"iss":"https://oidc.eks.us-east-1.amazonaws.com/id/7E3B9C41D2A85F06B1C4E9D378A2F150",`+
		`"jti":"0f6b2c9e-4a71-4d38-9e52-c1a7b3d8e604","kubernetes.io":{"namespace":"ci",`+
		`"node":{"name":"ip-10-0-3-114.ec2.internal","uid":"a3e1c6f4-2b7d-4e98-8c15-6d9f0b2a7e43"},`+
		`"pod":{"name":%q,"uid":"c84d2e17-95ab-4f63-b0d1-3e7a9c5f2b86"},`+
		`"serviceaccount":{"name":"build-runner","uid":"e2b9f4a1-7c35-4d86-a1e0-5f3c8b6d9a27"},"warnafter":%d},`+
		`"nbf":%d,"sub":"system:serviceaccount:ci:build-runner"}`, iat+31536000, iat, host, iat+3607, iat)
	return enc([]byte(`{"alg":"RS256","kid":"5c1f3b0e8a7d4f62b9e04c1d7a3e6f90b2c8d415"}`)) + "." +
		enc([]byte(claims)) + ".4YLuX0E0ntyb09dhIfA7BLwKzKCsA6Af6ZJzq2W-6zv33DQzC1q8ZkwEEAttkRe9ekles3LfzxIoV_HrYMqitkcswldH4C2Io-RS" +
		"6xCMh0VBiSSuMXGheEQgDueDjCEbYI8R8Jj1XG_hQzMhCuOjq0YfOaINcwb1DrbaSvsSyXOOXw58txfflnCB4fC2TZ2EuxxIHIHb" +
		"RAbRBLLirgz71idIjkDHJtIMWSfz2XSEE7v497fzUZNXki5qi_sG7EdfuA17Bkp-xPyC_W8qNzXn7FzxuzC4-64rFOg9T0A7nHOb" +
		"-FUiYQtEuYUB2RhCUXmze2hqoPPtesDHg49jsTV9Mg"
}

// apkPackage is one entry of apk's installed database.
type apkPackage struct {
	name, version, description string
	size                       int64 // installed size in bytes
}

// installed is what apk resolves for "wolfi-base openssh-server curl" from
// the x86_64 index, in install order: provider priorities pick glibc-2.44
// and the heimdal SASL libraries.
var installed = []apkPackage{
	{"wolfi-baselayout", "20230201-r31", "baselayout data for Wolfi", 137722},
	{"ld-linux-2.44", "2.44-r32", "the GLIBC ELF interpreter", 315116},
	{"glibc-2.44-locale-posix", "2.44-r32", "POSIX locale data for glibc", 421850},
	{"libgcc", "16.2.0-r5", "GCC runtime library", 236504},
	{"glibc-2.44", "2.44-r32", "the GNU C library", 6596676},
	{"libxcrypt", "4.5.2-r8", "Modern library for one-way hashing of passwords", 255531},
	{"libcrypt1-2.44", "2.44-r32", "Password hashing library included with glibc", 26438},
	{"busybox", "1.38.0-r4", "swiss-army knife for embedded systems", 740243},
	{"openssl-provider-legacy-allowed", "4.1.1-r0", "Chainguard Legacy Allowed FIPS 140-3 I.G. 2.4.A Provider", 845759},
	{"openssl-4.0-libcrypto", "4.0.4-r0", "OpenSSL libcrypto library", 6128861},
	{"openssl-4.0-libssl", "4.0.4-r0", "OpenSSL libssl library", 1236712},
	{"zlib", "1.4-r0", "a library implementing the zlib compression algorithms", 151082},
	{"apk-tools", "2.14.13-r1", "apk-tools (Wolfi package manager)", 456604},
	{"wolfi-keys", "1-r15", "Wolfi signing keyring", 63936},
	{"ca-certificates-bundle", "20261118-r0", "", 218376},
	{"wolfi-base", "1-r8", "Wolfi base metapackage", 24663},
	{"openssh-keygen", "10.6_p2-r0", "OpenSSH key generator", 682456},
	{"openssh-server-config", "10.6_p2-r0", "OpenSSH server configuration", 41668},
	{"libpcre2-8-0", "10.49-r4", "pcre2 runtime library 8-bit", 773758},
	{"libsepol", "3.12-r0", "SELinux binary policy manipulation library", 1130052},
	{"libselinux", "3.12-r0", "SELinux library and simple utilities", 1096725},
	{"linux-pam", "1.7.4-r0", "Linux PAM (Pluggable Authentication Modules for Linux)", 2810275},
	{"openssh-server", "10.6_p2-r0", "OpenSSH server", 3078361},
	{"libbrotlicommon1", "1.2.1-r4", "", 177261},
	{"libbrotlidec1", "1.2.1-r4", "", 97682},
	{"libbrotlienc1", "1.2.1-r4", "", 936714},
	{"krb5-conf", "1.0-r11", "Shared krb5.conf for both MIT krb5 and heimdal", 29269},
	{"libcom_err", "1.47.4-r6", "Common error description library", 59974},
	{"keyutils-libs", "1.6.3-r42", "keyutils library", 61131},
	{"libverto", "0.3.2-r12", "Main loop abstraction library", 65243},
	{"krb5-libs", "1.22.3-r0", "The shared libraries used by Kerberos 5", 2633482},
	{"libunistring", "1.5-r1", "Library for manipulating Unicode strings and C strings", 2156937},
	{"libidn2", "2.3.8-r13", "Encode/Decode library for internationalized domain names", 253715},
	{"gdbm", "1.26-r10", "GNU dbm is a set of database routines which use extensible hashing", 940569},
	{"sqlite-libs", "3.54.1-r1", "sqlite library", 1852624},
	{"lmdb", "0.9.35-r4", "Lightning Memory-Mapped Database", 141092},
	{"ncurses-terminfo-base", "6.6.20261205-r0", "descriptions of common terminals", 623238},
	{"ncurses", "6.6.20261205-r0", "console display library", 1522504},
	{"readline", "8.3-r4", "GNU readline library", 988978},
	{"heimdal-libs", "7.8.0-r56", "libraries shipped by heimdal", 3709819},
	{"cyrus-sasl-heimdal-libs", "2.1.28-r59", "Shared libraries for cyrus-sasl-heimdal", 573125},
	{"libldap-2.7", "2.7.2-r1", "OpenLDAP libraries", 639205},
	{"libnghttp2-14", "1.71.0-r2", "nghttp2 client library", 263312},
	{"nghttp3", "1.19.0-r1", "HTTP/3 library written in C", 272756},
	{"ngtcp2", "1.26.0-r1", "ngtcp2 project is an effort to implement IETF QUIC protocol", 565767},
	{"libpsl", "0.23.3-r5", "C library for the Publix Suffix List", 121420},
	{"libcurl-openssl4", "8.23.0-r5", "curl library (openssl backend)", 1276320},
	{"curl", "8.23.0-r5", "URL retrieval utility and library", 429625},
}

// installedDB is /usr/lib/apk/db/installed for installed.
func installedDB() string {
	var b strings.Builder
	for _, p := range installed {
		fmt.Fprintf(&b, "P:%s\nV:%s\nA:x86_64\nI:%d\nT:%s\nU:https://wolfi.dev\no:%s\n\n",
			p.name, p.version, p.size, p.description, p.name)
	}
	return b.String()
}

// busyboxPathsFile is /etc/busybox-paths.d/busybox listing all installed applet paths.
func busyboxPathsFile() string {
	var b strings.Builder
	for _, a := range applets {
		fmt.Fprintf(&b, "/usr/bin/%s\n", a)
	}
	return b.String()
}

// apkoJSON is /etc/apko.json recording the image's apko build manifest.
func apkoJSON() string {
	pkgs := make([]string, 0, len(installed))
	for _, p := range installed {
		pkgs = append(pkgs, fmt.Sprintf("%q", p.name+"="+p.version))
	}
	return fmt.Sprintf(
		`{"contents":{"repositories":[%q],"packages":[%s]},"entrypoint":{"command":"/usr/bin/sshd -D -e"},`+
			`"accounts":{"run-as":"0","users":[{"username":"nonroot","uid":65532,"gid":65532,"homedir":"/home/nonroot"}],`+
			`"groups":[{"groupname":"nonroot","gid":65532}]},"archs":["amd64"],`+
			`"annotations":{"dev.chainguard.image.title":"wolfi-base","org.opencontainers.image.vendor":"Chainguard"}}`+"\n",
		repository, strings.Join(pkgs, ","),
	)
}

// packageSBOM returns the SPDX 2.3 JSON document Wolfi installs at
// /var/lib/db/sbom/<name>-<version>.spdx.json for each apk package.
func packageSBOM(p apkPackage) string {
	return fmt.Sprintf(
		"{\n  \"spdxVersion\": \"SPDX-2.3\",\n  \"dataLicense\": \"CC0-1.0\",\n  \"SPDXID\": \"SPDXRef-DOCUMENT\",\n"+
			"  \"name\": \"apk-%s-%s\",\n  \"creationInfo\": {\"licenseListVersion\": \"3.22\", \"creators\": [\"Tool: melange\", \"Organization: Wolfi\"]},\n"+
			"  \"packages\": [{\"name\": %q, \"SPDXID\": \"SPDXRef-Package\", \"versionInfo\": %q, \"supplier\": \"Organization: Wolfi\", \"filesAnalyzed\": false}]\n}\n",
		p.name, p.version, p.name, p.version,
	)
}

type elfLib struct {
	path string
	size int64
}

type symEntry struct {
	path, target string
}

// sharedLibs are the regular ELF shared libraries and modules installed by
// wolfi-base (sizes taken directly from cgr.dev/chainguard/wolfi-base:latest)
// plus the dependency closure of openssh-server and curl.
var sharedLibs = []elfLib{
	// wolfi-base (glibc-2.44, openssl-4.0, zlib, brotli, apk-tools, libgcc, libxcrypt)
	{"/usr/lib/ld-linux-x86-64.so.2", 272272},
	{"/usr/lib/libBrokenLocale.so.1", 15696},
	{"/usr/lib/libanl.so.1", 15456},
	{"/usr/lib/libapk.so.2.14.10", 275832},
	{"/usr/lib/libbrotlicommon.so.1.2.1", 143320},
	{"/usr/lib/libbrotlidec.so.1.2.1", 63792},
	{"/usr/lib/libbrotlienc.so.1.2.1", 902824},
	{"/usr/lib/libc.so.6", 2428904},
	{"/usr/lib/libc_malloc_debug.so.0", 63304},
	{"/usr/lib/libcrypt.so.1.1.0", 221496},
	{"/usr/lib/libcrypto.so.4", 6076384},
	{"/usr/lib/libdl.so.2", 15624},
	{"/usr/lib/libgcc_s.so.1", 202104},
	{"/usr/lib/libm.so.6", 1248936},
	{"/usr/lib/libmemusage.so", 22256},
	{"/usr/lib/libmvec.so.1", 1062776},
	{"/usr/lib/libnsl.so.1", 123288},
	{"/usr/lib/libnss_compat.so.2", 49528},
	{"/usr/lib/libnss_dns.so.2", 15224},
	{"/usr/lib/libnss_files.so.2", 15224},
	{"/usr/lib/libpthread.so.0", 16472},
	{"/usr/lib/libresolv.so.2", 77408},
	{"/usr/lib/librt.so.1", 16352},
	{"/usr/lib/libssl.so.4", 1202272},
	{"/usr/lib/libthread_db.so.1", 54536},
	{"/usr/lib/libutil.so.1", 15456},
	{"/usr/lib/libz.so.1.4", 116936},
	{"/usr/lib/ossl-modules/legacy.so", 266352},
	{"/usr/lib/ossl-modules-3/legacy.so", 266352},
	{"/usr/lib/ossl-modules-4/legacy.so", 266352},

	// openssh-server & curl dependency libraries (matching installed[])
	{"/usr/lib/libpcre2-8.so.0.14.0", 721408},
	{"/usr/lib/libsepol.so.2", 1048576},
	{"/usr/lib/libselinux.so.1", 218368},
	{"/usr/lib/libpam.so.0.85.1", 79872},
	{"/usr/lib/libpam_misc.so.0.82.1", 22528},
	{"/usr/lib/libpamc.so.0.82.1", 22528},
	{"/usr/lib/libcom_err.so.2.1", 24576},
	{"/usr/lib/libkeyutils.so.1.10", 28672},
	{"/usr/lib/libverto.so.1.0.0", 45056},
	{"/usr/lib/libkrb5.so.3.3", 917504},
	{"/usr/lib/libk5crypto.so.3.1", 184320},
	{"/usr/lib/libkrb5support.so.0.1", 61440},
	{"/usr/lib/libgssapi_krb5.so.2.2", 348160},
	{"/usr/lib/libunistring.so.5.2.0", 2048000},
	{"/usr/lib/libidn2.so.0.4.0", 212992},
	{"/usr/lib/libgdbm.so.6.0.0", 81920},
	{"/usr/lib/libsqlite3.so.0.8.6", 1720320},
	{"/usr/lib/liblmdb.so.0.0.0", 114688},
	{"/usr/lib/libncursesw.so.6.6", 458752},
	{"/usr/lib/libtinfow.so.6.6", 245760},
	{"/usr/lib/libreadline.so.8.3", 393216},
	{"/usr/lib/libhistory.so.8.3", 57344},
	{"/usr/lib/libasn1.so.8.0.0", 720896},
	{"/usr/lib/libheimbase.so.1.0.0", 49152},
	{"/usr/lib/libhx509.so.5.0.0", 360448},
	{"/usr/lib/libroken.so.18.1.0", 114688},
	{"/usr/lib/libwind.so.0.0.0", 180224},
	{"/usr/lib/libhcrypto.so.4.1.0", 245760},
	{"/usr/lib/libsasl2.so.3.0.0", 131072},
	{"/usr/lib/libldap.so.2.0.200", 425984},
	{"/usr/lib/liblber.so.2.0.200", 73728},
	{"/usr/lib/libnghttp2.so.14.28.0", 212992},
	{"/usr/lib/libnghttp3.so.9.2.0", 229376},
	{"/usr/lib/libngtcp2.so.16.4.0", 458752},
	{"/usr/lib/libngtcp2_crypto_ossl.so.0.0.0", 73728},
	{"/usr/lib/libpsl.so.5.3.5", 98304},
	{"/usr/lib/libcurl.so.4.8.0", 1241968},

	// linux-pam modules (/usr/lib/security)
	{"/usr/lib/security/pam_access.so", 32768},
	{"/usr/lib/security/pam_deny.so", 16384},
	{"/usr/lib/security/pam_echo.so", 20480},
	{"/usr/lib/security/pam_env.so", 28672},
	{"/usr/lib/security/pam_exec.so", 24576},
	{"/usr/lib/security/pam_faildelay.so", 16384},
	{"/usr/lib/security/pam_faillock.so", 40960},
	{"/usr/lib/security/pam_filter.so", 24576},
	{"/usr/lib/security/pam_ftp.so", 20480},
	{"/usr/lib/security/pam_group.so", 28672},
	{"/usr/lib/security/pam_issue.so", 20480},
	{"/usr/lib/security/pam_keyinit.so", 24576},
	{"/usr/lib/security/pam_limits.so", 36864},
	{"/usr/lib/security/pam_listfile.so", 24576},
	{"/usr/lib/security/pam_localuser.so", 20480},
	{"/usr/lib/security/pam_loginuid.so", 20480},
	{"/usr/lib/security/pam_mail.so", 28672},
	{"/usr/lib/security/pam_mkhomedir.so", 28672},
	{"/usr/lib/security/pam_motd.so", 24576},
	{"/usr/lib/security/pam_namespace.so", 49152},
	{"/usr/lib/security/pam_nologin.so", 16384},
	{"/usr/lib/security/pam_permit.so", 16384},
	{"/usr/lib/security/pam_pwhistory.so", 28672},
	{"/usr/lib/security/pam_rootok.so", 16384},
	{"/usr/lib/security/pam_securetty.so", 20480},
	{"/usr/lib/security/pam_shells.so", 16384},
	{"/usr/lib/security/pam_succeed_if.so", 28672},
	{"/usr/lib/security/pam_time.so", 28672},
	{"/usr/lib/security/pam_umask.so", 20480},
	{"/usr/lib/security/pam_unix.so", 65536},
	{"/usr/lib/security/pam_warn.so", 16384},
	{"/usr/lib/security/pam_wheel.so", 20480},

	// cyrus-sasl-heimdal-libs plugins (/usr/lib/sasl2)
	{"/usr/lib/sasl2/libanonymous.so.3.0.0", 24576},
	{"/usr/lib/sasl2/libcrammd5.so.3.0.0", 28672},
	{"/usr/lib/sasl2/libdigestmd5.so.3.0.0", 61440},
	{"/usr/lib/sasl2/libgssapiv2.so.3.0.0", 40960},
	{"/usr/lib/sasl2/liblogin.so.3.0.0", 24576},
	{"/usr/lib/sasl2/libplain.so.3.0.0", 24576},
	{"/usr/lib/sasl2/libscram.so.3.0.0", 49152},
}

var libSymlinks = []symEntry{
	{"/usr/lib/libbrotlicommon.so.1", "libbrotlicommon.so.1.2.1"},
	{"/usr/lib/libbrotlidec.so.1", "libbrotlidec.so.1.2.1"},
	{"/usr/lib/libbrotlienc.so.1", "libbrotlienc.so.1.2.1"},
	{"/usr/lib/libcrypt.so.1", "libcrypt.so.1.1.0"},
	{"/usr/lib/libz.so.1", "libz.so.1.4"},
	{"/usr/lib/libpcre2-8.so.0", "libpcre2-8.so.0.14.0"},
	{"/usr/lib/libpam.so.0", "libpam.so.0.85.1"},
	{"/usr/lib/libpam_misc.so.0", "libpam_misc.so.0.82.1"},
	{"/usr/lib/libpamc.so.0", "libpamc.so.0.82.1"},
	{"/usr/lib/libcom_err.so.2", "libcom_err.so.2.1"},
	{"/usr/lib/libkeyutils.so.1", "libkeyutils.so.1.10"},
	{"/usr/lib/libverto.so.1", "libverto.so.1.0.0"},
	{"/usr/lib/libkrb5.so.3", "libkrb5.so.3.3"},
	{"/usr/lib/libk5crypto.so.3", "libk5crypto.so.3.1"},
	{"/usr/lib/libkrb5support.so.0", "libkrb5support.so.0.1"},
	{"/usr/lib/libgssapi_krb5.so.2", "libgssapi_krb5.so.2.2"},
	{"/usr/lib/libunistring.so.5", "libunistring.so.5.2.0"},
	{"/usr/lib/libidn2.so.0", "libidn2.so.0.4.0"},
	{"/usr/lib/libgdbm.so.6", "libgdbm.so.6.0.0"},
	{"/usr/lib/libsqlite3.so.0", "libsqlite3.so.0.8.6"},
	{"/usr/lib/liblmdb.so.0", "liblmdb.so.0.0.0"},
	{"/usr/lib/libncursesw.so.6", "libncursesw.so.6.6"},
	{"/usr/lib/libtinfow.so.6", "libtinfow.so.6.6"},
	{"/usr/lib/libreadline.so.8", "libreadline.so.8.3"},
	{"/usr/lib/libhistory.so.8", "libhistory.so.8.3"},
	{"/usr/lib/libasn1.so.8", "libasn1.so.8.0.0"},
	{"/usr/lib/libheimbase.so.1", "libheimbase.so.1.0.0"},
	{"/usr/lib/libhx509.so.5", "libhx509.so.5.0.0"},
	{"/usr/lib/libroken.so.18", "libroken.so.18.1.0"},
	{"/usr/lib/libwind.so.0", "libwind.so.0.0.0"},
	{"/usr/lib/libhcrypto.so.4", "libhcrypto.so.4.1.0"},
	{"/usr/lib/libsasl2.so.3", "libsasl2.so.3.0.0"},
	{"/usr/lib/libldap.so.2", "libldap.so.2.0.200"},
	{"/usr/lib/liblber.so.2", "liblber.so.2.0.200"},
	{"/usr/lib/libnghttp2.so.14", "libnghttp2.so.14.28.0"},
	{"/usr/lib/libnghttp3.so.9", "libnghttp3.so.9.2.0"},
	{"/usr/lib/libngtcp2.so.16", "libngtcp2.so.16.4.0"},
	{"/usr/lib/libngtcp2_crypto_ossl.so.0", "libngtcp2_crypto_ossl.so.0.0.0"},
	{"/usr/lib/libpsl.so.5", "libpsl.so.5.3.5"},
	{"/usr/lib/libcurl.so.4", "libcurl.so.4.8.0"},
}

var localeFiles = []struct {
	name, stub string
}{
	{"LC_ADDRESS", "C.UTF-8\n"},
	{"LC_COLLATE", "C.UTF-8\n"},
	{"LC_CTYPE", "C.UTF-8\n"},
	{"LC_IDENTIFICATION", "C.UTF-8\n"},
	{"LC_MEASUREMENT", "C.UTF-8\n"},
	{"LC_MESSAGES/SYS_LC_MESSAGES", "^[yY]\n^[nN]\n"},
	{"LC_MONETARY", "C.UTF-8\n"},
	{"LC_NAME", "C.UTF-8\n"},
	{"LC_NUMERIC", "C.UTF-8\n"},
	{"LC_PAPER", "C.UTF-8\n"},
	{"LC_TELEPHONE", "C.UTF-8\n"},
	{"LC_TIME", "C.UTF-8\n"},
}

var terminfoEntries = []string{
	"a/ansi", "d/dumb", "l/linux", "s/screen", "s/screen-256color",
	"v/vt100", "v/vt102", "v/vt220", "x/xterm", "x/xterm-256color", "x/xterm-color",
}

var pamFiles = map[string]string{
	"sshd":        "auth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n",
	"system-auth": "auth       required     pam_env.so\nauth       sufficient   pam_unix.so nullok\nauth       required     pam_deny.so\naccount    required     pam_unix.so\nsession    required     pam_limits.so\nsession    required     pam_unix.so\n",
	"other":       "auth       required     pam_deny.so\naccount    required     pam_deny.so\npassword   required     pam_deny.so\nsession    required     pam_deny.so\n",
	"login":       "auth       include      system-auth\naccount    include      system-auth\nsession    include      system-auth\n",
	"su":          "auth       sufficient   pam_rootok.so\nauth       include      system-auth\naccount    include      system-auth\nsession    include      system-auth\n",
}

const etcProtocols = `# Internet (IP) protocols
ip	0	IP		# internet protocol, pseudo protocol number
icmp	1	ICMP		# internet control message protocol
igmp	2	IGMP		# internet group management protocol
tcp	6	TCP		# transmission control protocol
udp	17	UDP		# user datagram protocol
ipv6	41	IPv6		# IPv6 encapsulation
gre	47	GRE		# Generic Routing Encapsulation
esp	50	ESP		# Encap Security Payload
ah	51	AH		# Authentication Header
ipv6-icmp 58	IPv6-ICMP	# ICMP for IPv6
sctp	132	SCTP		# Stream Control Transmission Protocol
`

const etcRPC = `# RPC program numbers
portmapper	100000	portmap sunrpc
rstatd		100001	rstat rusersd rup perfmeter
nfs		100003	nfsprog
mountd		100005	mount showmount
`

const etcServices = `# Network services, Internet style
tcpmux		1/tcp
echo		7/tcp
echo		7/udp
discard		9/tcp		sink null
ftp-data	20/tcp
ftp		21/tcp
ssh		22/tcp
telnet		23/tcp
smtp		25/tcp		mail
domain		53/tcp
domain		53/udp
http		80/tcp		www
ntp		123/udp
https		443/tcp
smtps		465/tcp
ldaps		636/tcp
imaps		993/tcp
`

const etcKrb5Conf = `[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_realm = false
    dns_lookup_kdc = true
    rdns = false
    ticket_lifetime = 24h
    forwardable = true
`

const etcOpenSSLConf = `openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect

[default_sect]
activate = 1
`

const etcCAConf = `[ca]
default_ca = CA_default

[CA_default]
default_days = 365
default_md = sha256
`

const sshModuli = `# Time Type Tests Tries Size Generator Modulus
20250804120000 2 6 100 3071 2 FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
20250804120001 2 6 100 4095 2 FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
`
