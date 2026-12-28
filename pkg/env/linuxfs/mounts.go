package linuxfs

import "strings"

// MountPermissions returns the read-only flag for each mount in a /proc/mounts
// fixture. For stacked mounts, the last entry at a path is the visible one.
func MountPermissions(table string) map[string]bool {
	permissions := make(map[string]bool)
	for line := range strings.SplitSeq(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		for option := range strings.SplitSeq(fields[3], ",") {
			switch option {
			case "ro":
				permissions[fields[1]] = true
			case "rw":
				permissions[fields[1]] = false
			}
		}
	}
	return permissions
}
