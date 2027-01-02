package fetch

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// tftpServer serves file to one client from a second port, as tftpd does. It
// drops the first copy of block drop, and answers options as optionReply says.
func tftpServer(t *testing.T, file []byte, drop uint16, optionReply string) netip.AddrPort {
	t.Helper()
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // test cleanup
		return c
	}
	well, data := listen(), listen()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, client, err := well.ReadFromUDP(buf)
			if err != nil {
				return
			}
			fields := strings.Split(string(buf[2:n]), "\x00")
			if fields[0] != "dir/bot.sh" {
				_, _ = data.WriteTo([]byte("\x00\x05\x00\x01File not found\x00"), client) //nolint:errcheck // test server
				continue
			}
			size := 512
			if options := len(fields) > 4; options && optionReply == "refuse" {
				_, _ = data.WriteTo([]byte("\x00\x05\x00\x00no options\x00"), client) //nolint:errcheck // test server
				continue
			} else if options && optionReply == "accept" {
				size = 1000
				_, _ = data.WriteTo([]byte("\x00\x06blksize\x001000\x00"), client) //nolint:errcheck // test server
				if _, _, err := data.ReadFrom(buf); err != nil {
					return
				}
			}
			dropped := false
			for block := uint16(1); ; block++ {
				off := min(int(block-1)*size, len(file))
				chunk := file[off:min(off+size, len(file))]
				pkt := append(binary.BigEndian.AppendUint16([]byte{0, 3}, block), chunk...)
				for {
					if block == drop && !dropped {
						dropped = true
					} else if _, err := data.WriteTo(pkt, client); err != nil {
						return
					}
					n, _, err := data.ReadFrom(buf)
					if err != nil {
						return
					}
					if n == 4 && binary.BigEndian.Uint16(buf[2:]) == block {
						break
					}
				}
				if len(chunk) < size {
					break
				}
			}
		}
	}()
	return netip.MustParseAddrPort(well.LocalAddr().String())
}

func TestTFTPGet(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, reply string
		size        int
		drop        uint16
	}{
		{"options ignored", "", 1300, 0},
		{"options accepted", "accept", 4321, 0},
		{"last block empty", "", 1024, 0},
		{"lost block", "", 1300, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file := bytes.Repeat([]byte("payload\n"), tt.size/8+1)[:tt.size]
			server := tftpServer(t, file, tt.drop, tt.reply)
			conn, err := net.ListenUDP("udp4", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() //nolint:errcheck // test socket
			got, err := tftpGet(conn, server, "dir/bot.sh", 1<<20, true)
			if err != nil || !bytes.Equal(got, file) {
				t.Errorf("tftpGet = %d bytes, %v, want %d", len(got), err, len(file))
			}
		})
	}
}

func TestTFTPGetErrors(t *testing.T) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // test socket
	var refused *TFTPError

	server := tftpServer(t, []byte("x"), 0, "")
	if _, err := tftpGet(conn, server, "missing", 1<<20, true); !errors.As(err, &refused) || refused.Code != 1 || refused.Message != "File not found" {
		t.Errorf("missing file error = %v", err)
	}
	server = tftpServer(t, []byte("small file"), 0, "refuse")
	if _, err := tftpGet(conn, server, "dir/bot.sh", 1<<20, true); !errors.As(err, &refused) {
		t.Errorf("refused options error = %v", err)
	}
	if got, err := tftpGet(conn, server, "dir/bot.sh", 1<<20, false); err != nil || string(got) != "small file" {
		t.Errorf("without options = %q, %v", got, err)
	}
	server = tftpServer(t, make([]byte, 2000), 0, "")
	if got, err := tftpGet(conn, server, "dir/bot.sh", 700, true); !errors.Is(err, ErrTooLarge) || len(got) != 700 {
		t.Errorf("over the limit = %d bytes, %v, want 700 and ErrTooLarge", len(got), err)
	}
}

// ftpServer serves body to one client on loopback, ending the transfer with
// the reply done, and returns its address and the commands it was sent.
func ftpServer(t *testing.T, body, done string, epsv bool) (addr string, sent <-chan []string) {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() }) //nolint:errcheck // test cleanup
		return ln
	}
	ctl, data := listen(), listen()
	commands := make(chan []string, 1)
	go func() {
		conn, err := ctl.Accept()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck // test connection
		var seen []string
		defer func() { commands <- seen }()
		port := netip.MustParseAddrPort(data.Addr().String()).Port()
		say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") } //nolint:errcheck // test server
		say("220-welcome\r\n220 ready")
		for in := bufio.NewScanner(conn); in.Scan(); {
			seen = append(seen, in.Text())
			switch verb, _, _ := strings.Cut(in.Text(), " "); {
			case verb == "USER":
				say("331 password")
			case verb == "PASS":
				say("230 in")
			case verb == "TYPE":
				say("200 binary")
			case verb == "EPSV" && epsv:
				say(fmt.Sprintf("229 Extended Passive Mode (|||%d|)", port))
			case verb == "PASV":
				// The address is not this server's, and is to be ignored.
				say(fmt.Sprintf("227 Passive Mode (10,9,8,7,%d,%d)", port>>8, port&255))
			case verb == "RETR":
				say("150 here it comes")
				if d, err := data.Accept(); err == nil {
					_, _ = io.WriteString(d, body) //nolint:errcheck // test server
					_ = d.Close()                  //nolint:errcheck // test server
				}
				say(done)
			default:
				say("500 what?")
			}
		}
	}()
	return ctl.Addr().String(), commands
}

func TestFTP(t *testing.T) {
	c := New(1<<20, 5*time.Second)
	c.dial = new(net.Dialer).DialContext // reach the loopback servers below
	for _, tt := range []struct {
		name, login, done, wantUser string
		epsv, wantErr               bool
	}{
		{"epsv", "", "226 done", "USER anonymous", true, false},
		{"pasv with a login", "bot:secret@", "226 done", "USER bot", false, false},
		{"aborted", "", "426 aborted", "USER anonymous", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, commands := ftpServer(t, "#!/bin/sh\nid\n", tt.done, tt.epsv)
			r, err := c.Download(t.Context(), "ftp://"+tt.login+addr+"/ftpget.sh")
			if (err != nil) != tt.wantErr {
				t.Fatalf("Download error = %v, want error %v", err, tt.wantErr)
			}
			if string(r.Body) != "#!/bin/sh\nid\n" || r.URL != "ftp://"+addr+"/ftpget.sh" {
				t.Errorf("Download = %q from %s", r.Body, r.URL)
			}
			seen := <-commands
			if seen[0] != tt.wantUser || seen[len(seen)-1] != "RETR ftpget.sh" {
				t.Errorf("server was sent %q", seen)
			}
		})
	}
}

func TestDownloadRefuses(t *testing.T) {
	c := New(1<<20, 5*time.Second)
	for _, u := range []string{
		"tftp://127.0.0.1/x", "tftp://10.0.0.1/x", "tftp://169.254.169.254/x", "tftp://[::1]/x", "tftp://[::ffff:10.0.0.1]/x",
		"tftp://8.8.8.8:53/x", "tftp://8.8.8.8/", "tftp://8.8.8.8/" + strings.Repeat("a", 300), "tftp://8.8.8.8/a%00b",
		"ftp://127.0.0.1/x", "ftp://192.168.1.1/x", "ftp://8.8.8.8/a%0d%0aDELE%20b", "ftp://u%0d%0aDELE:p@8.8.8.8/x",
		"http://8.8.8.8/x", "file:///etc/passwd",
	} {
		if _, err := c.Download(t.Context(), u); !errors.Is(err, ErrForbidden) {
			t.Errorf("Download(%q) error = %v, want ErrForbidden", u, err)
		}
	}
}
