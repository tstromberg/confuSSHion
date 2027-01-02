package dockerapi

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Bounds on what is kept per client and across them, which hold memory to
// some tens of megabytes however many addresses a client comes from.
const (
	maxClients         = 2048
	maxContainers      = 64   // per client
	maxTotalContainers = 2048 // across clients
	maxExecs           = 256  // per client
	maxOutput          = 16 << 10
	clientTTL          = 24 * time.Hour
)

// Container states, as the API reports them.
const (
	stateCreated = "created"
	stateRunning = "running"
	stateExited  = "exited"
)

// client is what one remote address has done to the daemon.
type client struct {
	seen       time.Time
	containers map[string]*container // created by the client, by ID
	execs      map[string]*execInst
	pulled     map[string]Image // by normalized reference
	stopped    map[string]time.Time
	removed    map[string]bool // the persona's containers the client removed, by ID
	nextIP     int
}

// container is one container, the persona's or a client's.
type container struct {
	run        *containerRun
	created    time.Time
	id         string
	name       string
	image      string
	ip         string
	state      string
	network    string
	argv       []string
	ports      []PortMap
	cfg        createConfig
	persona    bool
	privileged bool
}

// A run retains its result for requests already waiting when a restart occurs.
type containerRun struct {
	started, finished time.Time
	done              chan struct{}
	stdout, stderr    string
	exitCode          int
	sleeps            time.Duration // how long its command sleeps
}

func (c *container) finishRun(now time.Time, code int) {
	c.state, c.run.finished, c.run.exitCode = stateExited, now, code
	close(c.run.done)
}

// execInst is an exec instance in a container.
type execInst struct {
	id          string
	containerID string
	exitCode    *int
	cfg         execConfig
	ran         bool
}

// clientKey returns the client a request comes from: its address without
// the port.
func clientKey(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// client returns the state of the client at key, creating it if needed.
// a.mu must be held.
func (a *App) client(key string, now time.Time) *client {
	if c, ok := a.clients[key]; ok {
		c.seen = now
		return c
	}
	if len(a.clients) >= maxClients {
		a.evict(now)
	}
	c := newClient(len(a.Containers) + 2)
	c.seen = now
	a.clients[key] = c
	return c
}

// newClient returns a client with nothing done, whose first container gets
// the n'th bridge address.
func newClient(n int) *client {
	return &client{
		containers: map[string]*container{},
		execs:      map[string]*execInst{},
		pulled:     map[string]Image{},
		stopped:    map[string]time.Time{},
		removed:    map[string]bool{},
		nextIP:     n,
	}
}

// peek returns the client at key, or one with nothing done, without
// keeping state for clients that only look. a.mu must be held.
func (a *App) peek(key string) *client {
	if c, ok := a.clients[key]; ok {
		return c
	}
	return newClient(len(a.Containers) + 2)
}

// evict drops clients unseen for clientTTL, or failing that the least
// recently seen one. a.mu must be held.
func (a *App) evict(now time.Time) {
	oldest := ""
	for k, c := range a.clients {
		if now.Sub(c.seen) > clientTTL {
			delete(a.clients, k)
			continue
		}
		if oldest == "" || c.seen.Before(a.clients[oldest].seen) {
			oldest = k
		}
	}
	if len(a.clients) >= maxClients {
		delete(a.clients, oldest)
	}
}

// makeRoom drops the least recently seen clients other than keep until
// fewer than maxTotalContainers containers are kept. a.mu must be held.
func (a *App) makeRoom(keep string) {
	total := 0
	for _, c := range a.clients {
		total += len(c.containers)
	}
	for total >= maxTotalContainers {
		oldest := ""
		for k, c := range a.clients {
			if k != keep && len(c.containers) > 0 && (oldest == "" || c.seen.Before(a.clients[oldest].seen)) {
				oldest = k
			}
		}
		if oldest == "" {
			return
		}
		total -= len(a.clients[oldest].containers)
		delete(a.clients, oldest)
	}
}

// truncate returns s cut to maxOutput bytes.
func truncate(s string) string { return s[:min(len(s), maxOutput)] }

// personaContainer returns the persona's container c as client cl sees it.
func (a *App) personaContainer(cl *client, c *Container) *container {
	id := a.containerID(c.Name)
	ct := &container{
		run:     &containerRun{started: c.Started},
		created: c.Created, id: id, name: c.Name, image: c.Image, ip: c.IP,
		state: stateRunning, network: a.defaultNetwork(), argv: c.Cmd, ports: c.Ports, persona: true,
	}
	if at, ok := cl.stopped[id]; ok {
		ct.state, ct.run.finished, ct.run.exitCode, ct.ip, ct.ports = stateExited, at, 137, "", nil
	}
	return ct
}

// containers returns every container client cl can see, newest first.
// a.mu must be held.
func (a *App) containers(cl *client) []*container {
	out := make([]*container, 0, len(a.Containers)+len(cl.containers))
	for i := range a.Containers {
		if c := &a.Containers[i]; !cl.removed[a.containerID(c.Name)] {
			out = append(out, a.personaContainer(cl, c))
		}
	}
	for _, c := range cl.containers {
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y *container) int { return y.created.Compare(x.created) })
	return out
}

// lookup finds a container by ID, name, or unique ID prefix, as the daemon
// resolves them. a.mu must be held.
func (a *App) lookup(cl *client, ref string) (*container, bool) {
	ref = strings.TrimPrefix(ref, "/")
	if ref == "" {
		return nil, false
	}
	all := a.containers(cl)
	for _, c := range all {
		if c.id == ref || c.name == ref {
			return c, true
		}
	}
	var found *container
	for _, c := range all {
		if strings.HasPrefix(c.id, ref) {
			if found != nil {
				return nil, false
			}
			found = c
		}
	}
	return found, found != nil
}

// nameInUse returns the ID of the container named name.
func (a *App) nameInUse(cl *client, name string) (string, bool) {
	for _, c := range a.containers(cl) {
		if c.name == name {
			return c.id, true
		}
	}
	return "", false
}

// images returns the images client cl can see, newest first.
func (a *App) images(cl *client) []Image {
	out := slices.Clone(a.Images)
	for _, im := range cl.pulled {
		if _, ok := a.image(im.Ref); !ok {
			out = append(out, im)
		}
	}
	slices.SortFunc(out, func(x, y Image) int { return cmp.Or(y.Created.Compare(x.Created), strings.Compare(x.Ref, y.Ref)) })
	return out
}

// hasImage reports whether client cl can see the image ref.
func (a *App) hasImage(cl *client, ref string) (Image, bool) {
	if im, ok := a.image(ref); ok {
		return im, true
	}
	im, ok := cl.pulled[NormalizeRef(ref)]
	return im, ok
}

// newID returns a random container or exec ID.
func newID() string {
	var b [32]byte
	rand.Read(b[:]) // never fails: it crashes the program instead
	return hex.EncodeToString(b[:])
}

// randomName returns a name the daemon gives an unnamed container.
func randomName() string {
	adjectives := []string{
		"admiring", "brave", "clever", "dreamy", "eager", "festive", "gifted", "hopeful", "jolly", "keen",
		"loving", "modest", "nifty", "objective", "pensive", "quirky", "relaxed", "serene", "tender", "upbeat",
		"vibrant", "wizardly", "xenodochial", "youthful", "zealous",
	}
	names := []string{
		"albattani", "bardeen", "curie", "darwin", "euclid", "fermi", "goldberg", "hopper", "jennings", "kepler",
		"lovelace", "mayer", "noether", "pascal", "ritchie", "shannon", "thompson", "turing", "wozniak", "yalow",
	}
	var b [2]byte
	rand.Read(b[:])
	return adjectives[int(b[0])%len(adjectives)] + "_" + names[int(b[1])%len(names)]
}

// bridgeIP returns the n'th address on the default network.
func (a *App) bridgeIP(n int) string {
	if a.isWindows() {
		return "172.24.80." + strconv.Itoa(min(n, 254))
	}
	return "172.17.0." + strconv.Itoa(min(n, 254))
}
