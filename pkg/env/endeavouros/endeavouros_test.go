package endeavouros_test

import (
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/livedin"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runAs(t *testing.T, e *endeavouros.Env, user, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	base := livedin.SeedBase(e.Info())
	usr, ok := e.LookupPersonaUser(user)
	if !ok {
		t.Fatalf("unknown user %q", user)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	sh := shell.New(fsys, 2000, usr.Home, e.InitialEnv(usr.Name))
	sh.Cmds = e.Commands()
	sh.SetBash(e.Bash(), usr.Shell)
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q %v", p.Path, p.Args)
		return 127
	}
	var out, errb strings.Builder
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errb
	code = sh.RunCommand(t.Context(), cmd)
	return out.String(), errb.String(), code
}

func TestGaladrielAuditCommands(t *testing.T) {
	e, err := endeavouros.New(nil, endeavouros.Config{})
	if err != nil {
		t.Fatalf("endeavouros.New: %v", err)
	}
	if e.Info().Hostname != "galadriel" || e.Info().Name != "endeavouros" {
		t.Fatalf("Info() = %+v", e.Info())
	}
	if got := e.Prompt("alex", "/home/alex"); got != "[alex@galadriel ~]$ " {
		t.Errorf("Prompt = %q, want %q", got, "[alex@galadriel ~]$ ")
	}
	if got := e.Prompt("root", "/root"); got != "[root@galadriel ~]# " {
		t.Errorf("root Prompt = %q, want %q", got, "[root@galadriel ~]# ")
	}

	checks := []struct {
		name     string
		user     string
		cmd      string
		wantCode int
		wantOut  []string
		wantErr  string
	}{
		{
			name: "uname -a", user: "alex", cmd: "uname -a",
			wantOut: []string{"Linux galadriel 6.18.64-1-lts", "x86_64 GNU/Linux"},
		},
		{
			name: "os-release", user: "alex", cmd: "cat /etc/os-release",
			wantOut: []string{`PRETTY_NAME="EndeavourOS"`, `ID="endeavouros"`, `ID_LIKE="arch"`, `BUILD_ID="2026.08.15"`},
		},
		{
			name: "hostnamectl", user: "alex", cmd: "hostnamectl",
			wantOut: []string{"Static hostname: galadriel", "Operating System: EndeavourOS", "Gigabyte Technology Co., Ltd.", "TRX50 AI TOP", "Firmware Version: F12g"},
		},
		{
			name: "nproc", user: "alex", cmd: "nproc",
			wantOut: []string{"128\n"},
		},
		{
			name: "cpuinfo threads", user: "alex", cmd: "grep -c '^processor' /proc/cpuinfo",
			wantOut: []string{"128\n"},
		},
		{
			name: "lscpu", user: "alex", cmd: "lscpu",
			wantOut: []string{"AMD Ryzen Threadripper 9980X 64-Cores", "CPU(s):", "128", "L3 cache:", "256 MiB", "avx512f"},
		},
		{
			name: "free -h", user: "alex", cmd: "free -h",
			wantOut: []string{"251Gi", "93Gi", "102Gi", "35Gi", "92Gi", "157Gi", "Swap:"},
		},
		{
			name: "nvidia-smi table", user: "alex", cmd: "nvidia-smi",
			wantOut: []string{"NVIDIA-SMI 620.73.04", "KMD Version: 620.73.04", "CUDA UMD Version: 13.5", "NVIDIA RTX PRO 6000 Blac...", "95410MiB /  97887MiB", "492W /  500W", "VLLM::EngineCore"},
		},
		{
			name: "nvidia-smi -L", user: "alex", cmd: "nvidia-smi -L",
			wantOut: []string{"GPU 0: NVIDIA RTX PRO 6000 Blackwell Workstation Edition (UUID: GPU-81fc8eb0-8a53-a33a-c1d3-436d5f668fcd)"},
		},
		{
			name: "nvidia-smi query", user: "alex",
			cmd:     "nvidia-smi --query-gpu=name,driver_version,memory.total,vbios_version,compute_cap --format=csv,noheader",
			wantOut: []string{"NVIDIA RTX PRO 6000 Blackwell Workstation Edition, 620.73.04, 97887 MiB, 98.02.81.00.07, 12.0"},
		},
		{
			name: "nvidia-smi -q", user: "alex", cmd: "nvidia-smi -q",
			wantOut: []string{"Product Architecture", "Blackwell", "VBIOS Version", "98.02.81.00.07", "KMD Version"},
		},
		{
			name: "lspci gpu filter", user: "alex", cmd: "lspci -nn -d 10de:",
			wantOut: []string{"01:00.0 VGA compatible controller [0300]: NVIDIA Corporation GB202GL [RTX PRO 6000 Blackwell Workstation Edition] [10de:2bb1] (rev a1)"},
		},
		{
			name: "lspci slot filter", user: "alex", cmd: "lspci -s 64:00.0",
			wantOut: []string{"Aquantia Corp. AQC113C"},
		},
		{
			name: "doas dmidecode system (alex permitted)", user: "alex", cmd: "doas -n dmidecode -t system",
			wantOut: []string{"# dmidecode 3.7", "SMBIOS 3.7.0 present.", "Gigabyte Technology Co., Ltd.", "Product Name: TRX50 AI TOP"},
		},
		{
			name: "doas dmidecode bios", user: "alex", cmd: "doas -n dmidecode -t bios",
			wantOut: []string{"American Megatrends International, LLC.", "Version: F12g", "Release Date: 03/31/2026"},
		},
		{
			name: "doas dmidecode string", user: "alex", cmd: "doas -n dmidecode -s system-product-name",
			wantOut: []string{"TRX50 AI TOP\n"},
		},
		{
			name: "doas blkid", user: "alex", cmd: "doas -n blkid",
			wantOut: []string{`LABEL="endeavouros"`, `TYPE="zfs_member"`, `LABEL="tank"`, `LABEL="evo"`},
		},
		{
			name: "doas fdisk -l", user: "alex", cmd: "doas -n fdisk -l",
			wantOut: []string{"WD_BLACK SN8100 4000GB", "WD_BLACK SN8100 HS 8000GB", "Samsung SSD 970 EVO Plus 1TB"},
		},
		{
			name: "doas dmesg", user: "alex", cmd: "doas -n dmesg",
			wantOut: []string{"AMD Ryzen Threadripper 9980X 64-Cores", "NVRM: loading NVIDIA UNIX Open Kernel Module"},
		},
		{
			name: "dmesg denied non-root", user: "alex", cmd: "dmesg",
			wantCode: 1, wantErr: "Operation not permitted",
		},
		{
			name: "doas denied for deploy", user: "deploy", cmd: "doas -n id",
			wantCode: 1, wantErr: "doas: Authorization required",
		},
		{
			name: "doas invalid option", user: "alex", cmd: "doas -v",
			wantCode: 1, wantErr: "doas: invalid option -- 'v'",
		},
		{
			name: "pacman query", user: "alex", cmd: "pacman -Q linux-lts nvidia-open cuda postgresql",
			wantOut: []string{"linux-lts 6.18.65-1", "nvidia-open 620.73.04-2", "cuda 13.5.0-1", "postgresql 18.7-1"},
		},
		{
			name: "pacman info", user: "alex", cmd: "pacman -Qi linux-lts",
			wantOut: []string{"Name            : linux-lts", "Version         : 6.18.65-1", "Installed Size  : 156.13 MiB"},
		},
		{
			name: "pacman sync non-root denied", user: "alex", cmd: "pacman -Syu",
			wantCode: 1, wantErr: "unless you are root",
		},
		{
			name: "doas pacman -Syu", user: "alex", cmd: "doas pacman -Syu",
			wantOut: []string{"endeavouros is up to date", "there is nothing to do"},
		},
		{
			name: "yay version", user: "alex", cmd: "yay --version",
			wantOut: []string{"yay v13.1.0 - libalpm v16.0.1"},
		},
		{
			name: "zpool status", user: "alex", cmd: "zpool status",
			wantOut: []string{"pool: evo", "pool: tank", "Samsung_SSD_970_EVO_Plus_1TB", "WD_BLACK_SN8100_HS_8000GB"},
		},
		{
			name: "zfs list", user: "alex", cmd: "zfs list",
			wantOut: []string{"evo/vllm", "/data/vllm", "tank/pgdata", "/var/lib/postgres/data"},
		},
		{
			name: "sensors", user: "alex", cmd: "sensors",
			wantOut: []string{"k10temp-pci-00c3", "Tctl:", "eno1-pci-6400"},
		},
		{
			name: "df -h", user: "alex", cmd: "df -h",
			wantOut: []string{"/dev/nvme2n1p2", "3.6T", "evo/vllm", "/data/vllm", "tank/pgdata"},
		},
		{
			name: "lsblk", user: "alex", cmd: "lsblk",
			wantOut: []string{"nvme2n1", "/efi", "nvme1n1", "nvme0n1"},
		},
		{
			name: "ip -br addr", user: "alex", cmd: "ip -br addr",
			wantOut: []string{"eno1", "10.18.4.40/24", "enp103s0", "wlan0"},
		},
		{
			name: "ss -tlnp", user: "alex", cmd: "ss -tlnp",
			wantOut: []string{"0.0.0.0:22", "0.0.0.0:5432", "0.0.0.0:8000", "vllm"},
		},
		{
			name: "systemctl status", user: "alex", cmd: "systemctl is-active vllm-qwen postgresql sshd",
			wantOut: []string{"active"},
		},
		{
			name: "loginctl enable-linger non-root", user: "deploy", cmd: "loginctl enable-linger 1001",
			wantCode: 1, wantErr: "Interactive authentication required",
		},
		{
			name: "systemd-detect-virt", user: "alex", cmd: "systemd-detect-virt",
			wantCode: 1, wantOut: []string{"none"},
		},
		{
			name: "nvcc --version", user: "alex", cmd: "nvcc --version",
			wantOut: []string{"release 13.5, V13.5.37"},
		},
		{
			name: "psql --version", user: "alex", cmd: "psql --version",
			wantOut: []string{"psql (PostgreSQL) 18.7"},
		},
		{
			name: "toolchains", user: "alex", cmd: "python3 --version; gcc --version | head -1; go version; rustc --version",
			wantOut: []string{"Python 3.14.10", "gcc (GCC) 16.2.1 20260810", "go1.27.4-X:nodwarf5", "rustc 1.100.0"},
		},
		{
			name: "livedin workspace script", user: "alex", cmd: "cat ~/notes/gpu-bench.md; cat /data/vllm/bench-qwen38.json",
			wantOut: []string{"TRX50 AI TOP", "Threadripper 9980X", "Qwen3.8-27B-FP8"},
		},
		{
			name: "tr octal NUL preserves zeros", user: "alex", cmd: `uname -r | tr -d '\000'`,
			wantOut: []string{"6.18.64-1-lts\n"},
		},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			out, errb, code := runAs(t, e, tc.user, tc.cmd)
			if code != tc.wantCode {
				t.Errorf("%q exit=%d, want %d (stdout=%q stderr=%q)", tc.cmd, code, tc.wantCode, out, errb)
			}
			for _, w := range tc.wantOut {
				if !strings.Contains(out, w) {
					t.Errorf("%q stdout missing %q:\n%s", tc.cmd, w, out)
				}
			}
			if tc.wantErr != "" && !strings.Contains(errb, tc.wantErr) {
				t.Errorf("%q stderr = %q, want %q", tc.cmd, errb, tc.wantErr)
			}
		})
	}

	// Verify nvidia-smi table box lines all have consistent 91-character width (no overflow from long GPU name).
	smiOut, _, code := runAs(t, e, "alex", "nvidia-smi")
	if code != 0 {
		t.Fatalf("nvidia-smi exit=%d", code)
	}
	for line := range strings.Lines(smiOut) {
		line = strings.TrimSuffix(line, "\n")
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "|") {
			if len(line) != 91 {
				t.Errorf("nvidia-smi box line width = %d, want 91: %q", len(line), line)
			}
		}
	}
}

func TestEndeavourOSDocker(t *testing.T) {
	e, err := endeavouros.New(nil, endeavouros.Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if e.Docker() == nil || len(e.WebSites()) != 1 || e.WebSites()[0].Port != 2375 {
		t.Fatalf("unexpected Docker setup: docker=%v sites=%+v", e.Docker(), e.WebSites())
	}
	for _, tc := range []struct{ cmd, want string }{
		{"docker ps", "embed-worker"},
		{"docker info", "Runtimes: io.containerd.runc.v2 nvidia runc"},
		{"curl -s http://127.0.0.1:2375/version", `"Version":"28.5.1"`},
		{"ss -tlnp", "0.0.0.0:2375"},
		{"netstat -tlnp", "dockerd"},
		{"ps aux", "/usr/bin/dockerd"},
		{"pacman -Q docker nvidia-container-toolkit", "docker 1:28.5.1-1"},
		{"ip addr", "docker0"},
		{"systemctl status docker.service", "Docker Application Container Engine"},
	} {
		out, errOut, code := runAs(t, e, "root", tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}
}

func TestEndeavourOSRedis(t *testing.T) {
	e, err := endeavouros.New(nil, endeavouros.Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if e.Redis() == nil || e.Redis().User != "alex" {
		t.Fatalf("Redis() = %+v, want one run by alex", e.Redis())
	}
	for _, tc := range []struct{ cmd, want string }{
		{"ss -tlnp", `0.0.0.0:6379      0.0.0.0:*     users:(("redis-server",pid=931,fd=7))`},
		{"ss -tlnp", "[::]:6379"},
		{"netstat -tlnp", "931/redis-server"},
		{"ps aux", "/home/alex/redis-6.2.14/src/redis-server *:6379"},
		{"cat /var/spool/cron/alex", "@reboot cd /home/alex/redis-6.2.14"},
		{"ls -l /home/alex/redis-6.2.14", "alex alex"},
	} {
		out, errOut, code := runAs(t, e, "root", tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}
}
