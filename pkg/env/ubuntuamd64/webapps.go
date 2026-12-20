package ubuntuamd64

import (
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/aiapi"
	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/laravel"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/traefik"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/vite"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Web daemon process IDs, chosen around the persona's own.
const (
	apachePID  = 1052
	nextPID    = 1071
	kestraPID  = 1120
	vitePID    = 48113
	traefikPID = 1018
	nginxPID   = 1034
	fpmPID     = 1029
	runnerPID  = 1144
)

// Loopback ports of the applications behind Traefik.
const (
	metabasePort = 3001
	nginxPort    = 8088
	runnerPort   = 8090
)

// addWebApps installs the persona's web applications as systemd services,
// each with its account, files, and unit:
//   - Traefik on 80/443, routing by URL path to the applications below;
//     unmatched paths reach the portal's Laravel back office, which nginx
//     serves from its project directory (so its .env leaks)
//   - Metabase on the distribution's OpenJDK 11 (behind Traefik)
//   - the ML team's notebook code runner, a uvicorn service (behind Traefik)
//   - the model registry portal, a Next.js app on NodeSource's Node.js 22 (3000)
//   - Kestra on the distribution's OpenJDK 21 (8080/8081)
//   - Apache serving an unfinished Movable Type (8000), bound to the host
//     address because the inference worker's docker-proxy holds 127.0.0.1:8000
//   - Docker CE from Docker's apt repository, its API opened on 2375 by a
//     systemd drop-in so the training notebooks could reach it
//   - a Vite dev server Maya Chen started with --host for her GPU fleet
//     dashboard and left running after logging out (5173)
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(41 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      995,
		GID:      995,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-11-openjdk-amd64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 11.0.25+9-post-Ubuntu-1ubuntu124.04)\n" +
			"OpenJDK 64-Bit Server VM (build 11.0.25+9-post-Ubuntu-1ubuntu124.04, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1098,
		Init:       metabase.Systemd,
		HTTPPort:   metabasePort,
		JettyHost:  "127.0.0.1",
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -96))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		CloudMetadata: true,
		Started:       e.BootTime.Add(44 * time.Second),
		Account:       webapp.Account{Name: "portal", UID: 994, GID: 994, GECOS: "Model Registry Portal", Shell: "/usr/sbin/nologin"},
		Hostname:      e.Config.Hostname,
		Title:         "Model Registry Portal",
		Name:          "portal",
		Dir:           "/srv/portal",
		Node:          "/usr/bin/node",
		NodeVersion:   "v22.21.1",
		Comm:          "next-server (v1",
		LogFile:       "/var/log/portal/next.log",
		PID:           nextPID,
		Init:          webapp.Systemd,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -61))

	e.vite = vite.New(&vite.Install{
		Started:  e.BootTime.Add(9*24*time.Hour + 5*time.Hour + 12*time.Minute),
		Hostname: e.Config.Hostname, Title: "GPU Fleet Dashboard", Name: "fleet-dash",
		Dir: "/home/mchen/fleet-dash", Node: "/usr/bin/node",
		Account: webapp.Account{Name: "mchen", UID: 1002, GID: 1002},
		PID:     vitePID, PPID: 1, // reparented when her session ended
		NPMAgent: "npm/10.9.4 node/v22.21.1 linux x64 workspaces/false",
	})
	e.vite.Seed(nodes, e.BootTime.AddDate(0, 0, -23))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(49 * time.Second),
		Account:  webapp.Account{Name: "kestra", UID: 993, GID: 993, GECOS: "Kestra", Shell: "/usr/sbin/nologin"},
		Hostname: e.Config.Hostname,
		Dir:      "/opt/kestra",
		Java:     "/usr/lib/jvm/java-21-openjdk-amd64/bin/java",
		JavaVersion: "openjdk version \"21.0.8\" 2025-07-15\n" +
			"OpenJDK Runtime Environment (build 21.0.8+9-Ubuntu-0ubuntu124.04.1)\n" +
			"OpenJDK 64-Bit Server VM (build 21.0.8+9-Ubuntu-0ubuntu124.04.1, mixed mode, sharing)",
		LogFile: "/var/log/kestra/kestra.log",
		PID:     kestraPID,
		Init:    webapp.Systemd,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -52))

	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(36 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.58 (Ubuntu)",
		HttpdBuilt:   "2025-08-11T11:10:09",
		Httpd:        "/usr/sbin/apache2",
		Comm:         "apache2",
		HttpdArgs:    "-k start",
		User:         "www-data",
		Group:        "www-data",
		ConfFile:     "/etc/apache2/sites-available/movabletype.conf",
		CGIDir:       "/usr/lib/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML:    debianriscv.DefaultApachePage("Ubuntu"),
		PIDs:         []int{apachePID, apachePID + 2, apachePID + 3},
		Port:         8000,
		Init:         webapp.Systemd,
		Service:      "apache2",
	})
	installed := e.BootTime.AddDate(0, 0, -19)
	e.mt.Seed(nodes, installed)
	const conf = "/etc/apache2/sites-available/movabletype.conf"
	if n, ok := nodes[conf]; ok {
		webapp.Replace(nodes, conf, strings.Replace(env.ReadNodeText(n), "\nListen 8000\n", "\nListen "+e.Config.IPv4+":8000\n", 1), installed)
	}
	debianriscv.EnableApacheSite(nodes, "movabletype", installed)

	e.laravel = laravel.New(&laravel.Install{
		Started: e.BootTime.Add(31 * time.Second), Hostname: e.Config.Hostname, AppName: "backoffice",
		User: "www-data", Group: "www-data", PHPVersion: "8.3.6", ServerHeader: "nginx/1.24.0 (Ubuntu)",
		FPMComm: "php-fpm8.3", FPMConf: "/etc/php/8.3/fpm/php-fpm.conf", FPMBin: "/usr/sbin/php-fpm8.3",
		FPMSocket: "/run/php/php8.3-fpm.sock", PHPIni: "/etc/php/8.3/fpm/php.ini",
		System:    "Linux " + e.Config.Hostname + " " + kernelRelease + " " + kernelVersion + " x86_64",
		NginxSite: "/etc/nginx/sites-enabled/backoffice", NginxPort: nginxPort,
		DeployUser: "deploy", NginxPID: nginxPID, FPMPID: fpmPID, DBPort: pgsql.Port, DockerPort: dockerapi.Port,
		RedisPort: redis.Port,
	})
	e.laravel.Seed(nodes, e.BootTime.AddDate(0, 0, -74))
	e.ai = &aiapi.App{User: "mlops"}
	e.traefik = traefik.New(&traefik.Install{Started: e.BootTime.Add(29 * time.Second), User: "traefik", Group: "traefik", PID: traefikPID})
	webapp.AddAccount(nodes, webapp.Account{
		Name: "traefik", Group: "traefik", GECOS: "Traefik", Home: "/nonexistent",
		Shell: "/usr/sbin/nologin", UID: 992, GID: 992,
	}, e.BootTime.AddDate(0, 0, -74))
	fb := e.frontFallback()
	e.traefik.Seed(nodes, e.BootTime.AddDate(0, 0, -74), &fb, e.frontBackends())

	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(19 * time.Second),
		// Docker CE 27.3.1 and the components its packages ship. The commit
		// IDs, Go version, and build time are from memory and unverified.
		Engine: dockerapi.Engine{
			BuildTime: time.Date(2024, 9, 20, 11, 41, 0, 0, time.UTC),
			Platform:  "Docker Engine - Community", Version: "27.3.1", APIVersion: "1.47", MinAPIVersion: "1.24",
			GitCommit: "41ca978", ClientCommit: "ce12230", GoVersion: "go1.22.7",
			Containerd: "1.7.22", ContainerdCommit: "7f7fdf5fed64eb6a7caf99b3e12efcf9d60e311c",
			Runc: "1.1.14", RuncCommit: "v1.1.14-0-g2c9f560", Init: "0.19.0", InitCommit: "de40ad0",
			Buildx: "v0.17.1", Compose: "v2.29.7",
		},
		Hostname: e.Config.Hostname, OS: "Ubuntu 24.04.5 LTS", OSVersion: "24.04", Kernel: kernelRelease, Arch: "x86_64",
		Dockerd:   "/usr/bin/dockerd",
		Args:      "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock",
		ExecStart: "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Files: map[string]string{
			"/etc/systemd/system/docker.service.d/override.conf": "[Service]\nExecStart=\n" +
				"ExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n",
			"/etc/docker/daemon.json": "{\n    \"runtimes\": {\n        \"nvidia\": {\n            \"args\": [],\n" +
				"            \"path\": \"nvidia-container-runtime\"\n        }\n    }\n}\n",
		},
		Security: []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"},
		Runtimes: []string{"nvidia"},
		Images: []dockerapi.Image{
			{Ref: "pytorch/pytorch:2.4.0-cuda12.4-cudnn9-runtime", Size: 8_420_000_000, Created: e.BootTime.AddDate(0, -2, 0)},
			{Ref: "nvidia/cuda:12.4.1-base-ubuntu22.04", Cmd: []string{"/bin/bash"}, Size: 243_000_000, Created: e.BootTime.AddDate(0, -3, -9)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_830_000, Created: e.BootTime.AddDate(0, 0, -41)},
		},
		Containers: []dockerapi.Container{{
			Created: e.BootTime.Add(containerUp - 3*time.Minute), Started: e.BootTime.Add(containerUp),
			Name: "inference-worker", Image: "pytorch/pytorch:2.4.0-cuda12.4-cudnn9-runtime",
			Cmd:   []string{"python3", "-m", "vllm.entrypoints.openai.api_server", "--model", "/models/llama-3.1-8b-instruct", "--port", "8000"},
			Ports: []dockerapi.PortMap{{HostIP: "127.0.0.1", HostPort: 8000, Port: 8000}},
			IP:    "172.17.0.2", Comm: "python3", ShimPID: shimPID, PID: vllmPID, RSSKB: 1_076_448, VSZKB: 13_204_116,
			Helpers: e.vllmHelpers,
		}},
		MemTotal: memTotalKB * 1024, NCPU: cpuCores, GID: 998, PID: 944, ContainerdPID: 880,
	})
	e.docker.Seed(nodes, e.BootTime.AddDate(0, 0, -44))

	e.Units = append(e.Units,
		debianriscv.Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: apachePID, Since: e.mt.Started,
		},
		debianriscv.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: kestraPID, Since: e.kestra.Started,
		},
		debianriscv.Unit{
			Name: "traefik.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Traefik", MainPID: traefikPID, Since: e.traefik.Started,
		},
		debianriscv.Unit{
			Name: "nginx.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "A high performance web server and a reverse proxy server", MainPID: nginxPID, Since: e.laravel.Started,
		},
		debianriscv.Unit{
			Name: "php8.3-fpm.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The PHP 8.3 FastCGI Process Manager", MainPID: fpmPID, Since: e.laravel.Started,
		},
		debianriscv.Unit{
			Name: "code-runner.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Notebook code runner (uvicorn)", MainPID: runnerPID, Since: e.laravel.Started,
		},
		debianriscv.Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
		debianriscv.Unit{
			Name: "geoserver.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "GeoServer", MainPID: e.geo.PID, Since: e.geo.Started,
		},
		debianriscv.Unit{
			Name: "portal.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Model Registry Portal (Next.js)", MainPID: nextPID, Since: e.next.Started,
		},
	)
}

// webDaemons returns every web application's processes, and PostgreSQL's.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	runner := webapp.Daemon{
		PID: runnerPID, PPID: 1, User: "mlops", Comm: "uvicorn", Started: e.laravel.Started.Add(7 * time.Second),
		Args:  "/opt/code-runner/venv/bin/python3 /opt/code-runner/venv/bin/uvicorn runner.app:app --host 127.0.0.1 --port 8090",
		Ports: []int{runnerPort}, CPU: 12 * time.Second, RSSKB: 88_412, VSZKB: 412_772,
	}
	return slices.Concat([]webapp.Daemon{e.traefik.Daemon(), e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon(), e.vite.Daemon(), runner},
		e.laravel.Daemons(), e.mt.Daemons(), e.docker.Daemons(), e.pg.Daemons(), e.redis.Daemons())
}

// webSockets returns the web daemons' listening sockets as ss and netstat
// show them.
func (e *Env) webSockets(fsys *vfs.FS) []debianriscv.WebSocket {
	listeners := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), fsys))
	socks := make([]debianriscv.WebSocket, 0, len(listeners))
	for i := range listeners {
		l := listeners[i]
		s := debianriscv.WebSocket{Listener: l, Addr: "::", Backlog: 511, FD: 21 + i}
		switch l.Port {
		case metabase.HTTPPort, metabase.HTTPSPort:
			s.Backlog, s.FD = 4096, 7+i // Traefik binds both stacks
		case metabasePort:
			s.Addr, s.Backlog, s.FD = "127.0.0.1", 50, 41+i
		case nginxPort, runnerPort:
			s.Addr = "127.0.0.1"
		case kestra.Port, kestra.ManagementPort:
			s.Backlog = 4096
		case e.mt.Port:
			s.Addr, s.FD = e.Config.IPv4, 3
		case dockerapi.Port:
			s.Addr, s.Backlog = "0.0.0.0", 4096
		case pgsql.Port:
			socks = append(socks, e.pgSockets(l)...)
			continue
		default:
		}
		socks = append(socks, s)
	}
	return socks
}

// Metabase returns the Metabase server this persona runs behind Traefik.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// AI returns the AI API decoy this persona runs as mlops, or nil.
func (e *Env) AI() *aiapi.App { return e.ai }

// Docker returns the Docker Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// Vite returns the dev server mchen left running on port 5173.
func (e *Env) Vite() *vite.App { return e.vite }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	mt := e.mt.Sites()
	for i := range mt {
		mt[i].Addr = e.Config.IPv4 // docker-proxy holds 127.0.0.1:8000
	}
	return slices.Concat(e.next.Sites(), e.kestra.Sites(), mt, e.docker.Sites(), e.vite.Sites())
}

// frontFallback is the application Traefik sends unmatched paths to.
func (e *Env) frontFallback() traefik.Backend {
	return traefik.Backend{Name: "backoffice", App: e.laravel, Port: nginxPort}
}

// frontBackends are the applications Traefik routes to by path.
func (e *Env) frontBackends() []traefik.Backend {
	return []traefik.Backend{
		{Name: "metabase", App: e.mb, Port: metabasePort},
		{Name: "geoserver", App: e.geo, Port: geoserver.Port},
		{Name: "code-runner", App: e.ai, Port: runnerPort},
	}
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site {
	return e.traefik.Sites(e.geo.WithSites(e.baseWebSites()), e.laravel, e.frontBackends())
}
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
