package ingest

import "context"

// Checkin reports a live honeypot sensor's active OS persona and reachable
// terminal ports to the master server so /hosts can show online status and
// direct SSH/Telnet links.
type Checkin struct {
	Sensor     string `json:"sensor"`
	Env        string `json:"env"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	PublicHost string `json:"public_host,omitempty"`
	SSHPort    int    `json:"ssh_port,omitempty"`
	TelnetPort int    `json:"telnet_port,omitempty"`
}

// SendCheckin uploads a live sensor heartbeat describing its active persona
// and listening SSH/Telnet ports.
func (c *Client) SendCheckin(ctx context.Context, checkin *Checkin) error {
	return c.postJSON(ctx, "/api/v1/ingest/checkin", checkin)
}
