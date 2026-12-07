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
