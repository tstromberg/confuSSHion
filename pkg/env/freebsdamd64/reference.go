package freebsdamd64

import (
	"context"
	"embed"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Reference output is a point-in-time capture; counters and pool usage will
// naturally change on the real machines after the capture.
//
//go:embed reference/*/*.txt
var referenceOutput embed.FS

func (e *Env) registerReferenceCommands(reg func(shell.Command, ...string)) {
	register := func(path string, cases map[string]string, fallback shell.Command) {
		reg(func(ctx context.Context, p *shell.Proc) int {
			key := strings.Join(p.Args[1:], " ")
			if file, ok := cases[key]; ok {
				if file == "dmesg" && p.Sh.FS.User != "root" {
					p.Errorf("dmesg: sysctl kern.msgbuf: Operation not permitted")
					return 1
				}
				data, err := referenceOutput.ReadFile("reference/" + e.Config.ReferenceHost + "/" + file + ".txt")
				if err != nil {
					p.Errorf("%s: reference output unavailable", p.Args[0])
					return 1
				}
				p.Printf("%s", data)
				if file == "service-e" {
					p.Printf("/usr/local/etc/rc.d/postgresql\n/usr/local/etc/rc.d/apache24\n/usr/local/etc/rc.d/metabase\n/usr/local/etc/rc.d/%s\n/usr/local/etc/rc.d/kestra\n", e.next.Name)
				}
				return 0
			}
			return fallback(ctx, p)
		}, path)
	}
	register("/sbin/zpool", map[string]string{"status": "zpool-status", "list": "zpool-list"}, cmdZpool)
	register("/sbin/zfs", map[string]string{"list": "zfs-list"}, cmdZfs)
	register("/sbin/gpart", map[string]string{"show": "gpart-show"}, cmdGpart)
	register("/bin/df", map[string]string{"-h": "df-h", "-h /": "df-root"}, cmdDf)
	register("/sbin/mount", map[string]string{"": "mount"}, cmdMount)
	register("/usr/sbin/jls", map[string]string{"": "jls"}, cmdJls)
	register("/usr/sbin/service", map[string]string{"-e": "service-e"}, e.cmdService)
	register("/usr/sbin/pkg", map[string]string{"info": "pkg-info"}, cmdPkg)
	register("/sbin/ifconfig", map[string]string{"": "ifconfig", "-a": "ifconfig"}, e.cmdIfconfig)
	register("/sbin/dmesg", map[string]string{"": "dmesg"}, cmdDmesg)
	register("/usr/sbin/pciconf", map[string]string{"-lv": "pciconf-lv", "-vl": "pciconf-lv"}, cmdPciconf)
	reg(e.referenceIfconfig, "/sbin/ifconfig")
}

func (e *Env) referenceIfconfig(ctx context.Context, p *shell.Proc) int {
	data, err := referenceOutput.ReadFile("reference/" + e.Config.ReferenceHost + "/ifconfig.txt")
	if err != nil {
		p.Errorf("ifconfig: reference output unavailable")
		return 1
	}
	text := string(data)
	if len(p.Args) == 1 || len(p.Args) == 2 && p.Args[1] == "-a" {
		p.Printf("%s", text)
		return 0
	}
	sections := make(map[string]string)
	var names, up []string
	var current string
	for _, line := range strings.SplitAfter(text, "\n") {
		if line == "" {
			continue
		}
		if line[0] != '\t' && line[0] != ' ' {
			name, _, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			current = name
			names = append(names, name)
			if strings.Contains(line, "<UP,") || strings.Contains(line, ",UP,") {
				up = append(up, name)
			}
		}
		if current != "" {
			sections[current] += line
		}
	}
	if len(p.Args) == 2 && p.Args[1] == "-l" {
		p.Printf("%s\n", strings.Join(names, " "))
		return 0
	}
	if len(p.Args) == 3 && p.Args[1] == "-l" && p.Args[2] == "-u" {
		p.Printf("%s\n", strings.Join(up, " "))
		return 0
	}
	if len(p.Args) == 2 && !strings.HasPrefix(p.Args[1], "-") {
		if section, ok := sections[p.Args[1]]; ok {
			p.Printf("%s", section)
			return 0
		}
		p.Errorf("ifconfig: interface %s does not exist", p.Args[1])
		return 1
	}
	return e.cmdIfconfig(ctx, p)
}
