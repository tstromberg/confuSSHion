package dockerapi

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The API's JSON shapes keep their fields in the order dockerd encodes them,
// which outranks field alignment.

type portSummary struct { //nolint:govet // dockerd's field order
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

type endpoint struct { //nolint:govet // dockerd's field order
	IPAMConfig          any      `json:"IPAMConfig"`
	Links               []string `json:"Links"`
	Aliases             []string `json:"Aliases"`
	MacAddress          string   `json:"MacAddress"`
	DriverOpts          any      `json:"DriverOpts"`
	GwPriority          *int     `json:"GwPriority,omitempty"` // since Docker 28
	NetworkID           string   `json:"NetworkID"`
	EndpointID          string   `json:"EndpointID"`
	Gateway             string   `json:"Gateway"`
	IPAddress           string   `json:"IPAddress"`
	IPPrefixLen         int      `json:"IPPrefixLen"`
	IPv6Gateway         string   `json:"IPv6Gateway"`
	GlobalIPv6Address   string   `json:"GlobalIPv6Address"`
	GlobalIPv6PrefixLen int      `json:"GlobalIPv6PrefixLen"`
	DNSNames            []string `json:"DNSNames"`
}

type mountPoint struct { //nolint:govet // dockerd's field order
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	Mode        string `json:"Mode"`
	RW          bool   `json:"RW"`
	Propagation string `json:"Propagation"`
}

type containerSummary struct { //nolint:govet // dockerd's field order
	ID              string                       `json:"Id"`
	Names           []string                     `json:"Names"`
	Image           string                       `json:"Image"`
	ImageID         string                       `json:"ImageID"`
	Command         string                       `json:"Command"`
	Created         int64                        `json:"Created"`
	Ports           []portSummary                `json:"Ports"`
	Labels          map[string]string            `json:"Labels"`
	State           string                       `json:"State"`
	Status          string                       `json:"Status"`
	HostConfig      struct{ NetworkMode string } `json:"HostConfig"`
	NetworkSettings struct {
		Networks map[string]endpoint `json:"Networks"`
	} `json:"NetworkSettings"`
	Mounts []mountPoint `json:"Mounts"`
}

type imageSummary struct { //nolint:govet // dockerd's field order
	Containers  int               `json:"Containers"`
	Created     int64             `json:"Created"`
	ID          string            `json:"Id"`
	Labels      map[string]string `json:"Labels"`
	ParentID    string            `json:"ParentId"`
	RepoDigests []string          `json:"RepoDigests"`
	RepoTags    []string          `json:"RepoTags"`
	SharedSize  int64             `json:"SharedSize"`
	Size        int64             `json:"Size"`
}

type processConfig struct { //nolint:govet // dockerd's field order
	Arguments  []string `json:"arguments"`
	Entrypoint string   `json:"entrypoint"`
	Privileged bool     `json:"privileged"`
	Tty        bool     `json:"tty"`
	User       string   `json:"user"`
}

type execInspect struct { //nolint:govet // dockerd's field order
	ID            string        `json:"ID"`
	Running       bool          `json:"Running"`
	ExitCode      *int          `json:"ExitCode"`
	ProcessConfig processConfig `json:"ProcessConfig"`
	OpenStdin     bool          `json:"OpenStdin"`
	OpenStderr    bool          `json:"OpenStderr"`
	OpenStdout    bool          `json:"OpenStdout"`
	CanRemove     bool          `json:"CanRemove"`
	ContainerID   string        `json:"ContainerID"`
	DetachKeys    []byte        `json:"DetachKeys"`
	Pid           int           `json:"Pid"`
}

// mounts returns the container's bind mounts.
func mounts(c *container) []mountPoint {
	out := []mountPoint{}
	for _, b := range c.cfg.HostConfig.Binds {
		parts := strings.Split(b, ":")
		if len(parts) < 2 {
			continue
		}
		mode := ""
		if len(parts) > 2 {
			mode = parts[2]
		}
		out = append(out, mountPoint{
			Type: "bind", Source: parts[0], Destination: parts[1], Mode: mode,
			RW: !slices.Contains(strings.Split(mode, ","), "ro"), Propagation: "rprivate",
		})
	}
	for _, m := range c.cfg.HostConfig.Mounts {
		out = append(out, mountPoint{Type: m.Type, Source: m.Source, Destination: m.Target, RW: !m.ReadOnly, Propagation: "rprivate"})
	}
	return out
}

// sinceDocker28 reports whether the daemon is Docker 28 or later.
func (a *App) sinceDocker28() bool { return compareVersions(a.Engine.APIVersion, "1.48") >= 0 }

// macOf returns the MAC address of the container id, which has the address
// ip on the default bridge, or "". Before Docker 28 it was made of that
// address; since, it is random.
func (a *App) macOf(id, ip string) string {
	ip4 := net.ParseIP(ip).To4()
	switch {
	case ip4 == nil:
		return ""
	case a.isWindows():
		return fmt.Sprintf("00:15:5d:50:00:%02x", ip4[3])
	case a.sinceDocker28():
		h := sha256.Sum256([]byte("mac|" + id))
		return net.HardwareAddr{h[0]&0xfc | 2, h[1], h[2], h[3], h[4], h[5]}.String()
	default:
		return net.HardwareAddr{2, 0x42, ip4[0], ip4[1], ip4[2], ip4[3]}.String()
	}
}

// endpoints returns the container's network endpoints.
func (a *App) endpoints(c *container) map[string]endpoint {
	ep := endpoint{NetworkID: a.hash("network|" + c.network)}
	if a.sinceDocker28() {
		ep.GwPriority = new(int)
	}
	if c.state == stateRunning {
		ep.EndpointID = a.hash("endpoint|" + c.id)
		ep.MacAddress = a.macOf(c.id, c.ip)
		if net.ParseIP(c.ip) != nil {
			if a.isWindows() {
				ep.Gateway, ep.IPAddress, ep.IPPrefixLen = "172.24.80.1", c.ip, 20
			} else {
				ep.Gateway, ep.IPAddress, ep.IPPrefixLen = "172.17.0.1", c.ip, 16
			}
		}
	}
	return map[string]endpoint{c.network: ep}
}

// status returns the Status column of a container.
func status(c *container, now time.Time) string {
	switch c.state {
	case stateRunning:
		return "Up " + humanDuration(now.Sub(c.run.started))
	case stateExited:
		return "Exited (" + strconv.Itoa(c.run.exitCode) + ") " + humanDuration(now.Sub(c.run.finished)) + " ago"
	default:
		return "Created"
	}
}

// summary returns a container as GET /containers/json lists it.
func (a *App) summary(c *container) containerSummary {
	s := containerSummary{
		Labels: map[string]string{}, ID: c.id, Image: c.image, ImageID: a.imageID(NormalizeRef(c.image)),
		Command: strings.Join(c.argv, " "), State: c.state, Status: status(c, time.Now()),
		Names: []string{"/" + c.name}, Ports: []portSummary{}, Mounts: mounts(c), Created: c.created.Unix(),
	}
	s.HostConfig.NetworkMode = c.network
	s.NetworkSettings.Networks = a.endpoints(c)
	for _, p := range c.ports {
		s.Ports = append(s.Ports, portSummary{IP: p.HostIP, PrivatePort: p.Port, PublicPort: p.HostPort, Type: "tcp"})
	}
	return s
}

// inspectJSON returns a container as GET /containers/{id}/json shows it.
func (a *App) inspectJSON(c *container) map[string]any {
	path, args := "", []string{}
	if len(c.argv) > 0 {
		path, args = c.argv[0], c.argv[1:]
	}
	pid := 0
	if c.state == stateRunning {
		pid = 2000 + int(a.hash("pid|" + c.id)[0])*31
	}
	finished := "0001-01-01T00:00:00Z"
	if c.state == stateExited {
		finished = c.run.finished.UTC().Format(time.RFC3339Nano)
	}
	started := "0001-01-01T00:00:00Z"
	if !c.run.started.IsZero() {
		started = c.run.started.UTC().Format(time.RFC3339Nano)
	}
	sep := "/"
	if a.isWindows() {
		sep = `\`
	}
	dir := a.rootDir() + sep + "containers" + sep + c.id
	appArmor := "docker-default"
	if a.isWindows() {
		appArmor = ""
	}
	return map[string]any{
		"Id": c.id, "Created": c.created.UTC().Format(time.RFC3339Nano), "Path": path, "Args": args,
		"State": map[string]any{
			"Status": c.state, "Running": c.state == stateRunning, "Paused": false, "Restarting": false, "OOMKilled": false,
			"Dead": false, "Pid": pid, "ExitCode": c.run.exitCode, "Error": "", "StartedAt": started, "FinishedAt": finished,
		},
		"Image": a.imageID(NormalizeRef(c.image)), "ResolvConfPath": dir + sep + "resolv.conf", "HostnamePath": dir + sep + "hostname",
		"HostsPath": dir + sep + "hosts", "LogPath": dir + sep + c.id + "-json.log", "Name": "/" + c.name, "RestartCount": 0,
		"Driver": a.storageDriver(), "Platform": a.osType(), "MountLabel": "", "ProcessLabel": "", "AppArmorProfile": appArmor,
		"ExecIDs": nil,
		"HostConfig": map[string]any{
			"Binds": c.cfg.HostConfig.Binds, "NetworkMode": c.network, "PidMode": c.cfg.HostConfig.PidMode,
			"Privileged": c.privileged, "CapAdd": c.cfg.HostConfig.CapAdd,
			"LogConfig": map[string]any{"Type": a.logDriver(), "Config": map[string]string{}},
		},
		"Mounts": mounts(c),
		"Config": map[string]any{
			"Hostname": cmp.Or(c.cfg.Hostname, c.id[:12]), "Domainname": "", "User": c.cfg.User,
			"AttachStdin": false, "AttachStdout": false, "AttachStderr": false,
			"Tty": c.cfg.Tty, "OpenStdin": false, "StdinOnce": false, "Env": c.cfg.Env, "Cmd": c.argv, "Image": c.image,
			"Volumes": nil, "WorkingDir": c.cfg.WorkingDir, "Entrypoint": nil, "OnBuild": nil, "Labels": map[string]string{},
		},
		"NetworkSettings": map[string]any{
			"Bridge": "", "SandboxID": a.hash("sandbox|" + c.id), "Ports": map[string]any{}, "Networks": a.endpoints(c),
		},
	}
}

// version returns GET /version.
func (a *App) version() map[string]any {
	e := a.Engine
	osType := a.osType()
	built := e.BuildTime.UTC().Format("2006-01-02T15:04:05.000000000-07:00")
	components := []map[string]any{
		{"Name": "Engine", "Version": e.Version, "Details": map[string]string{
			"ApiVersion": e.APIVersion, "Arch": goArch(a.Arch), "BuildTime": built, "Experimental": "false", "GitCommit": e.GitCommit,
			"GoVersion": e.GoVersion, "KernelVersion": a.Kernel, "MinAPIVersion": e.MinAPIVersion, "Os": osType,
		}},
	}
	if e.Containerd != "" {
		components = append(components, map[string]any{"Name": "containerd", "Version": e.Containerd, "Details": map[string]string{"GitCommit": e.ContainerdCommit}})
	}
	if e.Runc != "" {
		components = append(components, map[string]any{"Name": "runc", "Version": e.Runc, "Details": map[string]string{"GitCommit": e.RuncCommit}})
	}
	if e.Init != "" {
		components = append(components, map[string]any{"Name": "docker-init", "Version": e.Init, "Details": map[string]string{"GitCommit": e.InitCommit}})
	}
	return map[string]any{
		"Platform": map[string]string{"Name": e.Platform}, "Components": components,
		"Version": e.Version, "ApiVersion": e.APIVersion, "MinAPIVersion": e.MinAPIVersion, "GitCommit": e.GitCommit,
		"GoVersion": e.GoVersion, "Os": osType, "Arch": goArch(a.Arch), "KernelVersion": a.Kernel, "BuildTime": built,
	}
}

// goArch returns the Go architecture name of a uname -m machine.
func goArch(machine string) string {
	switch machine {
	case "x86_64", "AMD64":
		return "amd64"
	case "aarch64":
		return "arm64"
	case "loongarch64":
		return "loong64"
	case "i686", "i386", "x86":
		return "386"
	case "mips", "mipsel":
		return "mipsle"
	default:
		return machine
	}
}

// apiWarning is what dockerd warns of when it listens on TCP without TLS.
const apiWarning = "WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n" +
	"         Access to the remote API is equivalent to root access on the host. Refer\n" +
	"         to the 'Docker daemon attack surface' section in the documentation for\n" +
	"         more information: https://docs.docker.com/go/attack-surface/"

// counts returns how many of the containers client key sees are running
// and stopped, and how many images it sees.
func (a *App) counts(key string) (running, stopped, images int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cl := a.peek(key)
	for _, c := range a.containers(cl) {
		if c.state == stateRunning {
			running++
		} else {
			stopped++
		}
	}
	return running, stopped, len(a.images(cl))
}

// driverStatus returns DriverStatus entries matching the configured storage driver.
func (a *App) driverStatus() [][]string {
	switch a.storageDriver() {
	case "windowsfilter":
		return [][]string{{"Windows", ""}}
	case "devicemapper":
		return [][]string{
			{"Pool Name", "docker-253:0-131073-pool"},
			{"Pool Blocksize", "65.54 kB"},
			{"Backing Filesystem", "extfs"},
			{"Data file", "/dev/loop0"},
			{"Metadata file", "/dev/loop1"},
			{"Data Space Used", "1.42 GB"},
			{"Data Space Total", "107.4 GB"},
			{"Data Space Available", "42.8 GB"},
			{"Metadata Space Used", "2.11 MB"},
			{"Metadata Space Total", "2.147 GB"},
			{"Udev Sync Supported", "true"},
		}
	default:
		return [][]string{
			{"Backing Filesystem", "extfs"},
			{"Supports d_type", "true"},
			{"Using metacopy", "false"},
			{"Native Overlay Diff", "true"},
			{"userxattr", "false"},
		}
	}
}

// info returns GET /info as client key sees it.
func (a *App) info(key string) map[string]any {
	running, stopped, images := a.counts(key)
	e := a.Engine
	var runtimes map[string]any
	defaultRuntime, initBinary := "", ""
	networkPlugins := []string{"bridge", "host", "ipvlan", "macvlan", "null", "overlay"}
	logPlugins := []string{"awslogs", "fluentd", "gcplogs", "gelf", "journald", "json-file", "local", "splunk", "syslog"}
	if a.isWindows() {
		networkPlugins = []string{"ics", "internal", "l2bridge", "l2tunnel", "nat", "null", "overlay", "private", "transparent"}
		logPlugins = []string{"awslogs", "etwlogs", "fluentd", "gcplogs", "gelf", "json-file", "local", "splunk", "syslog"}
	} else if !a.NoContainerd {
		runtimes = map[string]any{"io.containerd.runc.v2": map[string]string{"path": "runc"}, "runc": map[string]string{"path": "runc"}}
		for _, r := range a.Runtimes {
			runtimes[r] = map[string]string{"path": r + "-container-runtime"}
		}
		defaultRuntime, initBinary = "runc", "docker-init"
	}
	return map[string]any{
		"ID": a.engineID(), "Containers": running + stopped, "ContainersRunning": running, "ContainersPaused": 0,
		"ContainersStopped": stopped, "Images": images, "Driver": a.storageDriver(),
		"DriverStatus": a.driverStatus(),
		"Plugins": map[string]any{
			"Volume": []string{"local"}, "Network": networkPlugins, "Authorization": nil, "Log": logPlugins,
		},
		"MemoryLimit": true, "SwapLimit": !a.isWindows(), "CpuCfsPeriod": !a.isWindows(), "CpuCfsQuota": !a.isWindows(),
		"CPUShares": true, "CPUSet": !a.isWindows(), "PidsLimit": !a.isWindows(), "IPv4Forwarding": true,
		"Debug": false, "NFd": 41 + 7*(running+stopped), "OomKillDisable": false,
		"NGoroutines": 58 + 9*running, "SystemTime": time.Now().Format(time.RFC3339Nano), "LoggingDriver": a.logDriver(),
		"CgroupDriver": a.cgroupDriver(), "CgroupVersion": a.cgroupVersion(), "NEventsListener": 0, "KernelVersion": a.Kernel,
		"OperatingSystem": a.OS, "OSVersion": a.OSVersion, "OSType": a.osType(), "Architecture": a.Arch,
		"IndexServerAddress": "https://index.docker.io/v1/",
		"RegistryConfig": map[string]any{
			"AllowNondistributableArtifactsCIDRs": nil, "AllowNondistributableArtifactsHostnames": nil,
			"InsecureRegistryCIDRs": []string{"::1/128", "127.0.0.0/8"}, "IndexConfigs": map[string]any{
				"docker.io": map[string]any{"Name": "docker.io", "Mirrors": []string{}, "Secure": true, "Official": true},
			},
			"Mirrors": nil,
		},
		"NCPU": a.NCPU, "MemTotal": a.MemTotal, "GenericResources": nil, "DockerRootDir": a.rootDir(),
		"HttpProxy": "", "HttpsProxy": "", "NoProxy": "", "Name": a.Hostname, "Labels": []string{}, "ExperimentalBuild": false,
		"ServerVersion": e.Version, "Runtimes": runtimes, "DefaultRuntime": defaultRuntime,
		"Swarm": map[string]any{
			"NodeID": "", "NodeAddr": "", "LocalNodeState": "inactive", "ControlAvailable": false, "Error": "", "RemoteManagers": nil,
		},
		"LiveRestoreEnabled": false, "Isolation": a.Isolation, "InitBinary": initBinary,
		"ContainerdCommit": map[string]string{"ID": e.ContainerdCommit}, "RuncCommit": map[string]string{"ID": e.RuncCommit},
		"InitCommit": map[string]string{"ID": e.InitCommit}, "SecurityOptions": a.Security, "CDISpecDirs": []string{},
		"Warnings": []string{apiWarning},
	}
}

// networks returns GET /networks: the default networks every daemon has.
func (a *App) networks() []map[string]any {
	created := a.Started.Format(time.RFC3339Nano)
	network := func(name, driver string, ipam []map[string]string, opts map[string]string) map[string]any {
		return map[string]any{
			"Name": name, "Id": a.hash("network|" + name), "Created": created, "Scope": "local", "Driver": driver, "EnableIPv6": false,
			"IPAM": map[string]any{"Driver": "default", "Options": nil, "Config": ipam}, "Internal": false, "Attachable": false,
			"Ingress": false, "ConfigFrom": map[string]string{"Network": ""}, "ConfigOnly": false, "Containers": map[string]any{},
			"Options": opts, "Labels": map[string]string{},
		}
	}
	if a.isWindows() {
		natOpts := map[string]string{"com.docker.network.windowsshim.networkname": "nat"}
		return []map[string]any{
			network("nat", "nat", []map[string]string{{"Subnet": "172.24.80.0/20", "Gateway": "172.24.80.1"}}, natOpts),
			network("none", "null", []map[string]string{}, map[string]string{}),
		}
	}
	bridgeOpts := map[string]string{
		"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.enable_icc": "true",
		"com.docker.network.bridge.enable_ip_masquerade": "true", "com.docker.network.bridge.host_binding_ipv4": "0.0.0.0",
		"com.docker.network.bridge.name": "docker0", "com.docker.network.driver.mtu": "1500",
	}
	return []map[string]any{
		network("bridge", "bridge", []map[string]string{{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}}, bridgeOpts),
		network("host", "host", []map[string]string{}, map[string]string{}),
		network("none", "null", []map[string]string{}, map[string]string{}),
	}
}
