package dockerapi

import (
	"fmt"
	"slices"
	"strings"
)

// officialImages lists, per Go architecture outside amd64 and arm64, the
// Docker Hub official images known to publish it. dockerd on such a host can
// pull only these; any other image has no manifest for it. The list is a
// conservative subset: an image missing here is refused, as most are.
var officialImages = map[string][]string{
	"386": {"alpine", "busybox", "centos", "debian", "golang", "hello-world", "nginx", "python", "redis", "ubuntu"},
	"riscv64": {
		"alpine", "busybox", "buildpack-deps", "debian", "docker", "golang", "hello-world", "httpd", "memcached", "nginx", "postgres", "python",
		"redis", "ubuntu",
	},
}

// platform returns the daemon's platform as dockerd names it in pull errors,
// such as linux/arm64/v8 or windows/amd64.
func (a *App) platform() string {
	arch := goArch(a.Arch)
	if !a.isWindows() && arch == "arm64" {
		arch += "/v8"
	}
	return a.osType() + "/" + arch
}

// pullable reports whether ref, a normalized image reference, publishes an
// image for the daemon's architecture.
func (a *App) pullable(ref string) bool {
	arch := goArch(a.Arch)
	if arch == "amd64" || arch == "arm64" {
		return true
	}
	if _, ok := a.image(ref); ok {
		return true // the persona built or loaded it for itself
	}
	// A normalized official image has no slash: busybox:latest.
	name, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		name = name[:i]
	}
	return !strings.Contains(name, "/") && slices.Contains(officialImages[arch], name)
}

// noManifest is dockerd's error for an image without the host's platform.
func (a *App) noManifest() string {
	return "no matching manifest for " + a.platform() + " in the manifest list entries"
}

// deviceRequest is a HostConfig.DeviceRequests entry, as docker run --gpus
// sends one.
type deviceRequest struct {
	Driver       string
	DeviceIDs    []string
	Capabilities [][]string
	Count        int
}

// deviceError returns dockerd's error for starting a container with device
// requests no installed driver satisfies, or "" when the NVIDIA container
// toolkit is installed and satisfies them.
func (a *App) deviceError(reqs []deviceRequest) string {
	if len(reqs) == 0 || slices.Contains(a.Runtimes, "nvidia") {
		return ""
	}
	return fmt.Sprintf("could not select device driver %q with capabilities: %v", reqs[0].Driver, reqs[0].Capabilities)
}

// errorDetail is the error of a JSON progress stream.
type errorDetail struct {
	Message string `json:"message"`
}
