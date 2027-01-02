package dockerapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEndpointOfVersion checks what docker inspect tells of a container's
// network against what the container itself is told, for engines before and
// since the addresses became random.
func TestEndpointOfVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		api    string
		random bool
	}{{"1.19", false}, {"1.47", false}, {"1.48", true}, {"1.51", true}} {
		a := testApp()
		a.Engine.APIVersion = tc.api
		c := &container{id: strings.Repeat("ab", 32), ip: "172.17.0.2", network: "bridge", image: "alpine:latest", state: stateRunning}
		raw, err := json.Marshal(a.endpoints(c)["bridge"])
		if err != nil {
			t.Fatal(err)
		}
		var ep struct{ MacAddress string }
		if err := json.Unmarshal(raw, &ep); err != nil {
			t.Fatal(err)
		}
		if got := ep.MacAddress != "02:42:ac:11:00:02"; got != tc.random || len(ep.MacAddress) != 17 {
			t.Errorf("API %s: MacAddress = %q", tc.api, ep.MacAddress)
		}
		if got := strings.Contains(string(raw), `"DriverOpts":null,"GwPriority":0,"NetworkID"`); got != tc.random {
			t.Errorf("API %s: endpoint is %s", tc.api, raw)
		}
		if cfg := a.executionConfig(c, []string{"sh"}, ""); cfg == nil || cfg.MAC != ep.MacAddress {
			t.Errorf("API %s: the container has %+v, inspect has %s", tc.api, cfg, ep.MacAddress)
		}
	}
}
