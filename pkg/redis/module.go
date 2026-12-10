package redis

import (
	"bytes"
	"encoding/binary"
	"maps"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxModuleCommands bounds the commands one module registers.
const maxModuleCommands = 32

// module is a module MODULE LOAD loaded.
type module struct {
	name     string
	commands []string // lowercase, such as "system.exec"
}

// moduleCommand matches a string in a module that names a command it
// registers, such as "system.exec": Redis modules name theirs after
// themselves.
var moduleCommand = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}\.[A-Za-z][A-Za-z0-9_]{0,31}$`)

// sourceSuffixes end strings that look like command names but are file
// names a build leaves in a shared object.
var sourceSuffixes = map[string]bool{
	"c": true, "h": true, "cc": true, "cpp": true, "o": true, "a": true, "s": true, "so": true,
	"go": true, "rs": true, "py": true, "sh": true, "dll": true, "dylib": true, "txt": true,
}

// loadModule reads data as dlopen and the module loader would: it must be a
// shared object for the platform and word size, with RedisModule_OnLoad.
// The module's name and commands are taken from its strings; file names it
// for a module with no dotted commands.
func (i *Instance) loadModule(file string, data []byte) (module, bool) {
	if !i.sharedObject(data) || !bytes.Contains(data, []byte("RedisModule_OnLoad")) {
		return module{}, false
	}
	byPrefix := map[string][]string{}
	for _, s := range printable(data) {
		if !moduleCommand.MatchString(s) {
			continue
		}
		s = strings.ToLower(s)
		prefix, suffix, _ := strings.Cut(s, ".")
		if !sourceSuffixes[suffix] && !slices.Contains(byPrefix[prefix], s) {
			byPrefix[prefix] = append(byPrefix[prefix], s)
		}
	}
	var m module
	for prefix, cmds := range byPrefix {
		if len(cmds) > len(m.commands) || (len(cmds) == len(m.commands) && prefix < m.name) {
			m = module{name: prefix, commands: cmds}
		}
	}
	if m.name == "" {
		base := path.Base(strings.ReplaceAll(file, `\`, "/"))
		m.name = strings.TrimSuffix(base, path.Ext(base))
	}
	slices.Sort(m.commands)
	m.commands = m.commands[:min(len(m.commands), maxModuleCommands)]
	return m, true
}

// sharedObject reports whether data is a shared object the platform's
// dynamic loader would open in a process of the server's word size.
func (i *Instance) sharedObject(data []byte) bool {
	switch i.Platform {
	case Darwin: // a 64-bit Mach-O dylib or bundle
		return len(data) >= 16 && string(data[:4]) == "\xcf\xfa\xed\xfe" &&
			slices.Contains([]uint32{6, 8}, binary.LittleEndian.Uint32(data[12:16]))
	case AIX: // XCOFF
		magic := map[int]string{32: "\x01\xdf", 64: "\x01\xf7"}[i.Bits]
		return len(data) >= 2 && string(data[:2]) == magic
	case Windows:
		return len(data) >= 2 && string(data[:2]) == "MZ"
	default: // ELF of type ET_DYN
		if len(data) < 18 || string(data[:4]) != "\x7fELF" || int(data[4])*32 != i.Bits {
			return false
		}
		var order binary.ByteOrder = binary.LittleEndian
		if data[5] == 2 {
			order = binary.BigEndian
		}
		return order.Uint16(data[16:18]) == 3
	}
}

// printable returns data's runs of printable ASCII, as strings(1) finds them.
func printable(data []byte) []string {
	var out []string
	start := -1
	for j := 0; j <= len(data); j++ {
		if j < len(data) && data[j] >= 0x20 && data[j] < 0x7f {
			if start < 0 {
				start = j
			}
			continue
		}
		if start >= 0 && j-start >= 3 {
			out = append(out, string(data[start:j]))
		}
		start = -1
	}
	return out
}

// moduleList is MODULE LIST's reply for st.
func moduleList(st *client) reply {
	names := slices.Sorted(maps.Keys(st.modules))
	out := make([]reply, len(names))
	for j, n := range names {
		out[j] = array(bulk("name"), bulk(n), bulk("ver"), integer(1))
	}
	return array(out...)
}

// moduleCommandLoaded reports whether name is a command of a module st loaded.
func moduleCommandLoaded(st *client, name string) bool {
	for _, m := range st.modules {
		if slices.Contains(m.commands, name) {
			return true
		}
	}
	return false
}

// The verbs, after a module command's dot, of the commands public Redis
// exploit modules register: those that run a command and reply with its
// output (system.exec), and those that connect a shell back to an address
// (system.rev).
var (
	execVerbs = map[string]bool{"exec": true, "cmd": true, "run": true, "shell": true, "system": true, "popen": true, "sh": true, "bash": true}
	revVerbs  = map[string]bool{"rev": true, "revshell": true, "reverse": true, "rshell": true, "connect": true, "back": true}
)

// hostname matches a host a reverse shell may name.
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// runModule simulates a loaded module's command name. A command runner runs
// its arguments in the persona's shell, as popen would, and replies with
// the output; a reverse shell connects a shell back to the address it is
// given. Any other command replies OK.
func (c *conn) runModule(name string, argv []string) reply {
	origin := "redis module command " + name
	_, verb, _ := strings.Cut(name, ".")
	switch {
	case execVerbs[verb]:
		if len(argv) == 0 {
			return errorReply("ERR wrong number of arguments for '" + name + "' command")
		}
		return bulk(c.b.Run(origin, strings.Join(argv, " ")))
	case revVerbs[verb]:
		if len(argv) != 2 {
			return errorReply("ERR wrong number of arguments for '" + name + "' command")
		}
		host, port := argv[0], argv[1]
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || (!hostname.MatchString(host) && net.ParseIP(host) == nil) {
			return simple("OK") // the module's connect(2) fails, and it reports nothing
		}
		c.b.ReverseShell(origin, host, port)
		return simple("OK")
	}
	return simple("OK")
}
