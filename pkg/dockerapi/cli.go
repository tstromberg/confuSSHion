package dockerapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Command returns the docker client for this daemon. It shows the
// persona's own containers and images; containers it runs or execs into run
// their commands as root in the caller's filesystem.
func (a *App) Command() shell.Command {
	return a.cli
}

// cliIO abstracts shell.Proc so both POSIX shells and Windows cmd.exe/PowerShell
// share the same Docker CLI logic.
type cliIO struct {
	stdout io.Writer
	stderr io.Writer
	runCmd func(ctx context.Context, cmd string, stdout, stderr io.Writer) int
	mayUse func() bool
	// pulled, if set, receives the package URL of each image downloaded.
	pulled func(purl string)
}

func (c *cliIO) printf(format string, args ...any) {
	fmt.Fprintf(c.stdout, format, args...) //nolint:errcheck // shell output
}

func (c *cliIO) errorf(format string, args ...any) {
	fmt.Fprintf(c.stderr, format+"\n", args...) //nolint:errcheck // shell output
}

// RunWindowsCLI executes docker.exe arguments from a Windows shell (cmd.exe or
// PowerShell), translating LF line endings in CLI output to CRLF.
func (a *App) RunWindowsCLI(
	ctx context.Context, args []string, stdout, stderr io.Writer,
	runCmd func(ctx context.Context, cmd string, stdout, stderr io.Writer) int,
) int {
	var outBuf, errBuf bytes.Buffer
	ioCtx := &cliIO{
		stdout: &outBuf,
		stderr: &errBuf,
		runCmd: func(rctx context.Context, cmd string, wOut, wErr io.Writer) int {
			if runCmd == nil || cmd == "" {
				return 0
			}
			return runCmd(rctx, cmd, wOut, wErr)
		},
		mayUse: func() bool { return true },
	}
	code := a.runCLI(ctx, ioCtx, args)
	if outBuf.Len() > 0 {
		_, _ = io.WriteString(stdout, toCRLF(outBuf.String())) //nolint:errcheck // shell output
	}
	if errBuf.Len() > 0 {
		_, _ = io.WriteString(stderr, toCRLF(errBuf.String())) //nolint:errcheck // shell output
	}
	return code
}

func toCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// runValueOpts are docker run's options that take a separate value.
var runValueOpts = map[string]bool{
	"-v": true, "--volume": true, "-e": true, "--env": true, "--name": true, "--network": true, "--net": true,
	"--pid": true, "-u": true, "--user": true, "-w": true, "--workdir": true, "--entrypoint": true, "-p": true,
	"--publish": true, "--restart": true, "--cap-add": true, "--cap-drop": true, "--mount": true, "-h": true,
	"--hostname": true, "-l": true, "--label": true, "-m": true, "--memory": true, "--cpus": true, "--device": true,
	"--add-host": true, "--ipc": true, "--gpus": true, "--runtime": true, "--platform": true, "--log-driver": true,
	"--env-file": true, "--security-opt": true, "--ulimit": true, "--dns": true, "--tmpfs": true, "--shm-size": true,
	"--pull": true, "--uts": true, "--userns": true, "--cgroupns": true, "--detach-keys": true,
}

func (a *App) cli(ctx context.Context, p *shell.Proc) int {
	ioCtx := &cliIO{
		stdout: p.Stdout,
		stderr: p.Stderr,
		runCmd: func(rctx context.Context, cmd string, wOut, wErr io.Writer) int {
			return subshell(rctx, p, cmd, wOut, wErr)
		},
		mayUse: func() bool { return mayConnect(p) },
		pulled: p.Sh.FS.OnPackage,
	}
	return a.runCLI(ctx, ioCtx, p.Args[1:])
}

func (a *App) runCLI(ctx context.Context, p *cliIO, args []string) int {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-v", "--version":
			p.printf("Docker version %s, build %s\n", a.Engine.Version, a.Engine.ClientCommit)
			return 0
		case "-H", "--host", "-c", "--context", "-l", "--log-level", "--config":
			args = args[1:]
		default:
		}
		if len(args) > 0 {
			args = args[1:]
		}
	}
	if len(args) == 0 {
		p.printf("\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\n" +
			"Common Commands:\n  run         Create and run a new container from an image\n" +
			"  exec        Execute a command in a running container\n  ps          List containers\n" +
			"  build       Build an image from a Dockerfile\n  pull        Download an image from a registry\n" +
			"  images      List images\n  version     Show the Docker version information\n" +
			"  info        Display system-wide information\n\nRun 'docker COMMAND --help' for more information on a command.\n")
		return 0
	}
	sub, rest := args[0], args[1:]
	if sub == "container" || sub == "image" {
		if len(rest) == 0 {
			p.printf("\nUsage:  docker %s COMMAND\n", sub)
			return 0
		}
		switch rest[0] {
		case "ls", "list":
			sub, rest = map[string]string{"container": "ps", "image": "images"}[sub], rest[1:]
		default:
			sub, rest = rest[0], rest[1:]
		}
	}
	if !p.mayUse() {
		return a.denied(p, sub)
	}
	switch sub {
	case "version":
		a.printVersion(p)
	case "info":
		a.printInfo(p)
	case "ps":
		a.printPS(p, rest)
	case "images":
		a.printImages(p, rest)
	case "pull":
		if len(rest) == 0 {
			p.errorf("\"docker pull\" requires exactly 1 argument.\nSee 'docker pull --help'.")
			return 1
		}
		if !a.pull(p, p.stdout, rest[len(rest)-1], true) {
			p.errorf("%s", a.noManifest())
			return 1
		}
	case "run":
		return a.cliRun(ctx, p, rest)
	case "exec":
		return a.cliExec(ctx, p, rest)
	case "inspect":
		return a.cliInspect(p, rest)
	case "top":
		return a.cliTop(p, rest)
	case "rm", "stop", "kill", "restart", "start", "logs", "stats":
		if sub != "logs" && sub != "stats" {
			for _, arg := range rest {
				if !strings.HasPrefix(arg, "-") {
					p.printf("%s\n", arg)
				}
			}
		}
	default:
		p.errorf("docker: '%s' is not a docker command.\nSee 'docker --help'", sub)
		return 1
	}
	return 0
}

// mayConnect reports whether the caller may use the daemon's socket: root
// and members of the docker group may.
func mayConnect(p *shell.Proc) bool {
	user := p.Sh.FS.User
	if user == "root" {
		return true
	}
	group, err := p.Sh.FS.ReadFile("/etc/group")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(group)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) == 4 && f[0] == "docker" && slices.Contains(strings.Split(f[3], ","), user) {
			return true
		}
	}
	return false
}

// denied reports that the socket refused the caller, as the client does.
func (a *App) denied(p *cliIO, sub string) int {
	const sock = "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: "
	const dial = ": dial unix /var/run/docker.sock: connect: permission denied"
	base := "http://%2Fvar%2Frun%2Fdocker.sock/v" + a.Engine.APIVersion + "/" //nolint:revive // the client's URL for a Unix socket
	switch sub {
	case "ps", "images", "info", "version", "inspect":
		endpoint := map[string]string{
			"ps": "containers/json", "images": "images/json", "info": "info", "version": "version", "inspect": "containers/json",
		}[sub]
		if sub == "version" {
			a.printClientVersion(p)
			p.printf("\n")
		}
		p.errorf("%sGet %q%s", sock, base+endpoint, dial)
	default:
		p.errorf("docker: %sHead %q%s.\nSee 'docker %s --help'.", sock, "http://%2Fvar%2Frun%2Fdocker.sock/_ping", dial, sub) //nolint:revive // see above
	}
	return 1
}

// builtTime formats the build time as docker version shows it.
func (a *App) builtTime() string { return a.Engine.BuildTime.UTC().Format("Mon Jan _2 15:04:05 2006") }

func (a *App) printClientVersion(p *cliIO) {
	e := a.Engine
	p.printf("%s\n", strings.TrimRight("Client: "+e.Platform, " "))
	p.printf(" Version:           %s\n API version:       %s\n Go version:        %s\n Git commit:        %s\n"+
		" Built:             %s\n OS/Arch:           %s/%s\n Context:           default\n",
		e.Version, e.APIVersion, e.GoVersion, e.ClientCommit, a.builtTime(), a.osType(), goArch(a.Arch))
}

func (a *App) printVersion(p *cliIO) {
	e := a.Engine
	a.printClientVersion(p)
	p.printf("\n%s\n", strings.TrimRight("Server: "+e.Platform, " "))
	p.printf(" Engine:\n  Version:          %s\n  API version:      %s (minimum version %s)\n  Go version:       %s\n"+
		"  Git commit:       %s\n  Built:            %s\n  OS/Arch:          %s/%s\n  Experimental:     false\n",
		e.Version, e.APIVersion, e.MinAPIVersion, e.GoVersion, e.GitCommit, a.builtTime(), a.osType(), goArch(a.Arch))
	if e.Containerd != "" {
		p.printf(" containerd:\n  Version:          %s\n  GitCommit:        %s\n", e.Containerd, e.ContainerdCommit)
	}
	if e.Runc != "" {
		p.printf(" runc:\n  Version:          %s\n  GitCommit:        %s\n", e.Runc, e.RuncCommit)
	}
	if e.Init != "" {
		p.printf(" docker-init:\n  Version:          %s\n  GitCommit:        %s\n", e.Init, e.InitCommit)
	}
}

func (a *App) printInfo(p *cliIO) {
	e := a.Engine
	running, stopped, images := a.counts("")
	p.printf("%s\n Version:    %s\n Context:    default\n Debug Mode: false\n", strings.TrimRight("Client: "+e.Platform, " "), e.Version)
	if e.Buildx != "" || e.Compose != "" {
		p.printf(" Plugins:\n")
		if e.Buildx != "" {
			p.printf("  buildx: Docker Buildx (Docker Inc.)\n    Version:  %s\n"+
				"    Path:     /usr/libexec/docker/cli-plugins/docker-buildx\n", e.Buildx)
		}
		if e.Compose != "" {
			p.printf("  compose: Docker Compose (Docker Inc.)\n    Version:  %s\n"+
				"    Path:     /usr/libexec/docker/cli-plugins/docker-compose\n", e.Compose)
		}
	}
	p.printf("\nServer:\n Containers: %d\n  Running: %d\n  Paused: 0\n  Stopped: %d\n Images: %d\n Server Version: %s\n"+
		" Storage Driver: %s\n",
		running+stopped, running, stopped, images, e.Version, a.storageDriver())
	for _, row := range a.driverStatus() {
		if row[1] == "" {
			p.printf("  %s:\n", row[0])
		} else {
			p.printf("  %s: %s\n", row[0], row[1])
		}
	}
	p.printf(" Logging Driver: %s\n", a.logDriver())
	if cd := a.cgroupDriver(); cd != "" {
		p.printf(" Cgroup Driver: %s\n Cgroup Version: %s\n", cd, a.cgroupVersion())
	}
	if a.isWindows() {
		p.printf(" Plugins:\n  Volume: local\n  Network: ics internal l2bridge l2tunnel nat null overlay private transparent\n"+
			"  Log: awslogs etwlogs fluentd gcplogs gelf json-file local splunk syslog\n Swarm: inactive\n"+
			" Default Isolation: %s\n", a.Isolation)
	} else {
		p.printf(" Plugins:\n  Volume: local\n  Network: bridge host ipvlan macvlan null overlay\n" +
			"  Log: awslogs fluentd gcplogs gelf journald json-file local splunk syslog\n Swarm: inactive\n")
		if !a.NoContainerd {
			runtimes := slices.Sorted(slices.Values(append([]string{"io.containerd.runc.v2", "runc"}, a.Runtimes...)))
			p.printf(" Runtimes: %s\n Default Runtime: runc\n Init Binary: docker-init\n"+
				" containerd version: %s\n runc version: %s\n init version: %s\n",
				strings.Join(runtimes, " "), e.ContainerdCommit, e.RuncCommit, e.InitCommit)
		}
		if len(a.Security) > 0 {
			p.printf(" Security Options:\n")
			for _, opt := range a.Security {
				name, profile, _ := strings.Cut(strings.TrimPrefix(opt, "name="), ",profile=")
				p.printf("  %s\n", name)
				if profile != "" {
					p.printf("   Profile: %s\n", profile)
				}
			}
		}
	}
	p.printf(" Kernel Version: %s\n Operating System: %s\n OSType: %s\n Architecture: %s\n CPUs: %d\n Total Memory: %s\n"+
		" Name: %s\n ID: %s\n Docker Root Dir: %s\n Debug Mode: false\n Experimental: false\n"+
		" Insecure Registries:\n  127.0.0.0/8\n Live Restore Enabled: false\n\n%s\n",
		a.Kernel, a.OS, a.osType(), a.Arch, a.NCPU, binarySize(a.MemTotal), a.Hostname, a.engineID(), a.rootDir(), apiWarning)
}

// table returns a writer that lays out columns as the client's tables do.
func table(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 10, 1, 3, ' ', 0) }

// ellipsis shortens s to n characters, ending in an ellipsis, as the client
// shortens long columns.
func ellipsis(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// cliTop lists a container's processes as the host's ps -ef shows them.
func (a *App) cliTop(p *cliIO, args []string) int {
	if len(args) == 0 {
		p.errorf("\"docker top\" requires at least 1 argument.\nSee 'docker top --help'.\n\n" +
			"Usage:  docker top CONTAINER [ps OPTIONS]\n\nDisplay the running processes of a container")
		return 1
	}
	a.mu.Lock()
	c, ok := a.lookup(a.peek(""), args[0])
	a.mu.Unlock()
	if !ok {
		p.errorf("Error response from daemon: No such container: %s", args[0])
		return 1
	}
	if c.state != stateRunning {
		p.errorf("Error response from daemon: container %s is not running", c.id)
		return 1
	}
	now := time.Now()
	var rows []webapp.Daemon
	for i := range a.Containers {
		pc := &a.Containers[i]
		if !c.persona || a.containerID(pc.Name) != c.id {
			continue
		}
		rows = slices.DeleteFunc(a.Daemons(), func(d webapp.Daemon) bool { return d.PID != pc.PID })
		if pc.Helpers != nil {
			rows = append(rows, pc.Helpers(now)...)
		}
	}
	tw := tabwriter.NewWriter(p.stdout, 20, 1, 3, ' ', 0)
	fmt.Fprintln(tw, "UID\tPID\tPPID\tC\tSTIME\tTTY\tTIME\tCMD") //nolint:errcheck // shell output
	for i := range rows {
		d := &rows[i]
		stime := d.Started.UTC().Format("Jan02")
		if now.Sub(d.Started) < 24*time.Hour {
			stime = d.Started.UTC().Format("15:04")
		}
		secs := int(d.CPU.Seconds())
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t?\t%02d:%02d:%02d\t%s\n", d.User, d.PID, d.PPID, //nolint:errcheck // shell output
			int(100*d.CPU/max(now.Sub(d.Started), time.Second)), stime, secs/3600, secs/60%60, secs%60, d.Args)
	}
	_ = tw.Flush() //nolint:errcheck // shell output
	return 0
}

func (a *App) printPS(p *cliIO, args []string) {
	all, quiet, noTrunc := false, false, false
	for _, arg := range args {
		switch arg {
		case "-a", "--all":
			all = true
		case "-q", "--quiet":
			quiet = true
		case "-aq", "-qa":
			all, quiet = true, true
		case "--no-trunc":
			noTrunc = true
		default:
		}
	}
	a.mu.Lock()
	cs := a.containers(a.peek(""))
	a.mu.Unlock()
	now := time.Now()
	tw := table(p.stdout)
	if !quiet {
		fmt.Fprintln(tw, "CONTAINER ID\tIMAGE\tCOMMAND\tCREATED\tSTATUS\tPORTS\tNAMES") //nolint:errcheck // shell output
	}
	for _, c := range cs {
		if !all && c.state != stateRunning {
			continue
		}
		id, cmd := c.id[:12], strings.Join(c.argv, " ")
		if noTrunc {
			id = c.id
		} else {
			cmd = ellipsis(cmd, 20)
		}
		if quiet {
			fmt.Fprintln(tw, id) //nolint:errcheck // shell output
			continue
		}
		ports := make([]string, len(c.ports))
		for i, pm := range c.ports {
			ports[i] = fmt.Sprintf("%s:%d->%d/tcp", pm.HostIP, pm.HostPort, pm.Port)
		}
		fmt.Fprintf(tw, "%s\t%s\t%q\t%s ago\t%s\t%s\t%s\n", //nolint:errcheck // shell output
			id, c.image, cmd, humanDuration(now.Sub(c.created)), status(c, now), strings.Join(ports, ", "), c.name)
	}
	_ = tw.Flush() //nolint:errcheck // shell output
}

func (a *App) printImages(p *cliIO, args []string) {
	quiet := slices.Contains(args, "-q") || slices.Contains(args, "--quiet")
	a.mu.Lock()
	images := a.images(a.peek(""))
	a.mu.Unlock()
	tw := table(p.stdout)
	if !quiet {
		fmt.Fprintln(tw, "REPOSITORY\tTAG\tIMAGE ID\tCREATED\tSIZE") //nolint:errcheck // shell output
	}
	for _, im := range images {
		ref := NormalizeRef(im.Ref)
		id := strings.TrimPrefix(a.imageID(ref), "sha256:")[:12]
		if quiet {
			fmt.Fprintln(tw, id) //nolint:errcheck // shell output
			continue
		}
		repo, tag, _ := strings.Cut(ref, ":")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s ago\t%s\n", //nolint:errcheck // shell output
			repo, tag, id, humanDuration(time.Since(im.Created)), humanSize(im.Size))
	}
	_ = tw.Flush() //nolint:errcheck // shell output
}

// pull is printPull, which also reports an image that is new here.
func (a *App) pull(p *cliIO, w io.Writer, ref string, final bool) bool {
	if !a.printPull(w, ref, final) {
		return false
	}
	norm := NormalizeRef(ref)
	if _, have := a.image(norm); !have && p.pulled != nil && ValidRef(norm) {
		if purl := ImagePURL(norm); purl != "" {
			p.pulled(purl)
		}
	}
	return true
}

// printPull writes the client's progress for pulling ref to w. It reports
// false, having written only the first line, when ref has no image for the
// daemon's platform.
func (a *App) printPull(w io.Writer, ref string, final bool) bool {
	norm := NormalizeRef(ref)
	if norm == ref+":latest" {
		fmt.Fprint(w, "Using default tag: latest\n") //nolint:errcheck // shell output
	}
	remote, tag := splitRemote(norm)
	fmt.Fprintf(w, "%s: Pulling from %s\n", tag, remote) //nolint:errcheck // shell output
	if !a.pullable(norm) {
		return false
	}
	if _, have := a.image(norm); have {
		fmt.Fprintf(w, "Digest: sha256:%s\nStatus: Image is up to date for %s\n", a.hash("digest|"+norm), norm) //nolint:errcheck // shell output
	} else {
		for i := range a.layers(norm) {
			fmt.Fprintf(w, "%s: Pull complete\n", a.layerID(norm, i)) //nolint:errcheck // shell output
		}
		fmt.Fprintf(w, "Digest: sha256:%s\nStatus: Downloaded newer image for %s\n", a.hash("digest|"+norm), norm) //nolint:errcheck // shell output
	}
	if final {
		full := norm
		if host, _, ok := strings.Cut(norm, "/"); !ok || !strings.ContainsAny(host, ".:") {
			full = "docker.io/" + remote + strings.TrimPrefix(norm, strings.TrimPrefix(remote, "library/"))
		}
		fmt.Fprintf(w, "%s\n", full) //nolint:errcheck // shell output
	}
	return true
}

// subshell runs cmd as root, as a container started by the daemon would,
// in the caller's filesystem, writing to stdout and stderr.
func subshell(ctx context.Context, p *shell.Proc, cmd string, stdout, stderr io.Writer) int {
	if cmd == "" {
		return 0
	}
	fsys := *p.Sh.FS
	fsys.User, fsys.Group = "root", "root"
	sub := p.Child(p.Env)
	sub.FS, sub.Dir = &fsys, "/"
	sub.OnCommandStart, sub.OnCommand = nil, nil // the session records docker itself
	sub.Stdin, sub.Stdout, sub.Stderr = strings.NewReader(""), stdout, stderr
	return sub.RunCommand(ctx, cmd)
}

func (a *App) cliRun(ctx context.Context, p *cliIO, args []string) int {
	detach, gpus := false, false
	var env, entrypoint []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		opt := args[0]
		args = args[1:]
		switch {
		case opt == "--":
		case runValueOpts[opt] && len(args) > 0:
			switch opt {
			case "-e", "--env":
				env = append(env, args[0])
			case "--entrypoint":
				entrypoint = []string{args[0]}
			case "--gpus":
				gpus = true
			default:
			}
			args = args[1:]
		case opt == "--detach" || (!strings.HasPrefix(opt, "--") && strings.Contains(opt, "d")):
			detach = true
		default:
		}
	}
	if len(args) == 0 {
		p.errorf("docker: 'docker run' requires at least 1 argument.\n\n" +
			"Usage:  docker run [OPTIONS] IMAGE [COMMAND] [ARG...]\n\nSee 'docker run --help' for more information")
		return 125
	}
	ref, argv := args[0], args[1:]
	im, ok := a.image(ref)
	if !ok {
		p.errorf("Unable to find image '%s' locally", NormalizeRef(ref))
		if !a.pull(p, p.stderr, ref, false) {
			p.errorf("docker: %s.\n\nRun 'docker run --help' for more information", a.noManifest())
			return 125
		}
		remote, _ := splitRemote(NormalizeRef(ref))
		im = Image{Cmd: defaultCmd(remote)}
	}
	if argv = slices.Concat(entrypoint, argv); len(argv) == 0 {
		argv = im.Cmd
	}
	if gpus {
		if msg := a.deviceError([]deviceRequest{{Count: -1, Capabilities: [][]string{{"gpu"}}}}); msg != "" {
			p.errorf("docker: Error response from daemon: %s.\n\nRun 'docker run --help' for more information", msg)
			return 125
		}
	}
	cmd := shellCommandForOS(argv, env, a.isWindows())
	if detach {
		ctx, _ = clock.Detached(ctx)
		p.runCmd(ctx, cmd, io.Discard, io.Discard)
		p.printf("%s\n", newID())
		return 0
	}
	return p.runCmd(ctx, cmd, p.stdout, p.stderr)
}

func (a *App) cliExec(ctx context.Context, p *cliIO, args []string) int {
	detach := false
	var env []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		opt := args[0]
		args = args[1:]
		switch {
		case opt == "-e" || opt == "--env":
			if len(args) > 0 {
				env, args = append(env, args[0]), args[1:]
			}
		case opt == "-u" || opt == "--user" || opt == "-w" || opt == "--workdir" || opt == "--env-file" || opt == "--detach-keys":
			if len(args) > 0 {
				args = args[1:]
			}
		case opt == "--detach" || (!strings.HasPrefix(opt, "--") && strings.Contains(opt, "d")):
			detach = true
		default:
		}
	}
	if len(args) < 2 {
		p.errorf("docker: 'docker exec' requires at least 2 arguments.\n\n" +
			"Usage:  docker exec [OPTIONS] CONTAINER COMMAND [ARG...]\n\nSee 'docker exec --help' for more information")
		return 1
	}
	a.mu.Lock()
	_, ok := a.lookup(a.peek(""), args[0])
	a.mu.Unlock()
	if !ok {
		p.errorf("Error response from daemon: No such container: %s", args[0])
		return 1
	}
	cmd := shellCommandForOS(args[1:], env, a.isWindows())
	if detach {
		ctx, _ = clock.Detached(ctx)
		p.runCmd(ctx, cmd, io.Discard, io.Discard)
		return 0
	}
	return p.runCmd(ctx, cmd, p.stdout, p.stderr)
}

func (a *App) cliInspect(p *cliIO, args []string) int {
	out := []map[string]any{}
	var missing []string
	a.mu.Lock()
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if c, ok := a.lookup(a.peek(""), arg); ok {
			out = append(out, a.inspectJSON(c))
		} else {
			missing = append(missing, arg)
		}
	}
	a.mu.Unlock()
	b, err := json.MarshalIndent(out, "", "    ")
	if err != nil {
		return 1
	}
	p.printf("%s\n", b)
	for _, arg := range missing {
		p.errorf("Error: No such object: %s", arg)
	}
	if len(missing) > 0 {
		return 1
	}
	return 0
}
