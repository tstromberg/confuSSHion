package windows11

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

var (
	reDownloadFile   = regexp.MustCompile(`(?i)DownloadFile\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)`)
	reDownloadString = regexp.MustCompile(`(?i)DownloadString\s*\(\s*['"]([^'"]+)['"]\s*\)`)
)

func (s *cmdSession) cmdPowerShell(ctx context.Context, args []string, rawLine string, stdout, stderr io.Writer) int {
	script, err := extractPowerShellScript(args, rawLine)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "powershell: %v\r\n", err) //nolint:errcheck // best-effort
		return 1
	}
	if script == "" {
		wprint(stdout, "Windows PowerShell\r\nCopyright (C) Microsoft Corporation. All rights reserved.\r\n")
		return 0
	}
	if s.onStart != nil && script != rawLine {
		s.onStart("powershell(decoded): " + script)
	}
	return s.evalPowerShell(ctx, script, stdout, stderr, 0)
}

func extractPowerShellScript(args []string, rawLine string) (string, error) {
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		switch low {
		case "-encodedcommand", "-enc", "-ec", "-e":
			if i+1 >= len(args) {
				return "", errors.New("missing value for -EncodedCommand")
			}
			return decodeUTF16LEBase64(args[i+1])
		case "-command", "-c":
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " "), nil
			}
			return "", nil
		case "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-sta", "-mta":
			continue
		case "-executionpolicy", "-ep", "-windowstyle", "-w", "-inputformat", "-outputformat":
			i++ // skip flag argument
			continue
		default:
			if strings.HasPrefix(low, "-") {
				continue
			}
			return strings.Join(args[i:], " "), nil
		}
	}
	_ = rawLine
	return "", nil
}

func decodeUTF16LEBase64(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw)%2 != 0 {
		return string(raw), nil
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
	}
	return string(utf16.Decode(u16)), nil
}

func (s *cmdSession) evalPowerShell(ctx context.Context, script string, stdout, stderr io.Writer, depth int) int {
	if depth > 3 {
		return 0
	}
	code := 0
	for stmt := range strings.SplitSeq(script, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		code = s.evalPowerShellStmt(ctx, stmt, stdout, stderr, depth)
	}
	return code
}

func (s *cmdSession) evalPowerShellStmt(ctx context.Context, stmt string, stdout, stderr io.Writer, depth int) int {
	// Handle .NET WebClient DownloadFile(url, dest) cradle.
	if m := reDownloadFile.FindStringSubmatch(stmt); len(m) == 3 {
		if err := s.downloadToVFS(ctx, m[1], m[2], "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26300"); err != nil {
			wprintf(stderr, "Exception calling \"DownloadFile\": %v\r\n", err)
			return 1
		}
		return 0
	}
	// Handle .NET WebClient DownloadString(url) (optionally wrapped in IEX / Invoke-Expression).
	if m := reDownloadString.FindStringSubmatch(stmt); len(m) == 2 {
		lowStmt := strings.ToLower(stmt)
		execBody := strings.Contains(lowStmt, "iex") || strings.Contains(lowStmt, "invoke-expression")
		return s.psDownloadString(ctx, m[1], execBody, stdout, stderr, depth)
	}

	args := splitPSArgs(stmt)
	if len(args) == 0 {
		return 0
	}
	cmd := strings.ToLower(args[0])
	switch cmd {
	case "$psversiontable", "get-host":
		wprint(stdout, "\r\nName                           Value\r\n----                           -----\r\n"+
			"PSVersion                      5.1.26300.9974\r\n"+
			"PSEdition                      Desktop\r\n"+
			"CLRVersion                     4.0.30319.42000\r\n")
		return 0
	case "write-output", "write-host", "echo":
		_, _ = fmt.Fprintf(stdout, "%s\r\n", strings.Join(args[1:], " ")) //nolint:errcheck // best-effort
		return 0
	case "whoami":
		return s.cmdWhoami(args[1:], stdout)
	case "hostname":
		_, _ = fmt.Fprintf(stdout, "%s\r\n", s.env.Config.Hostname) //nolint:errcheck // best-effort
		return 0
	case "get-location", "pwd", "gl":
		_, _ = fmt.Fprintf(stdout, "\r\nPath\r\n----\r\n%s\r\n\r\n", vfsToWin(s.cwd)) //nolint:errcheck // best-effort
		return 0
	case "set-location", "cd", "sl":
		return s.cmdCD(args[1:], stdout, stderr)
	case "get-childitem", "gci", "ls", "dir":
		return s.cmdDir(args[1:], stdout, stderr)
	case "get-content", "gc", "cat", "type":
		return s.cmdType(args[1:], stdout, stderr)
	case "get-process", "gps", "ps":
		return s.cmdTasklist(stdout)
	case "stop-process", "spps", "kill":
		return s.cmdTaskkill(args[1:], stdout, stderr)
	case "get-service", "gsv":
		return s.cmdSC(append([]string{"query"}, args[1:]...), stdout, stderr)
	case "get-psdrive", "gdr":
		wprintf(stdout, "\r\nName           Used (GB)     Free (GB) Provider      Root"+
			"                                               CurrentLocation\r\n"+
			"----           ---------     --------- --------      ----"+
			"                                               ---------------\r\n"+
			"C                  84.12        176.61 FileSystem    C:\\"+
			"                                                Users\\Administrator\r\n"+
			"Z                   1.42        248.58 FileSystem    %s\r\n\r\n", canary.WebDAVWinUNC)
		return 0
	case "get-smbmapping":
		wprintf(stdout, "\r\nStatus Local Path Remote Path\r\n"+
			"------ ---------- -----------\r\n"+
			"OK     Z:         %s\r\n\r\n", canary.WebDAVWinUNC)
		return 0
	case "get-itemproperty", "gp":
		return s.psGetItemProperty(args[1:], stdout)
	case "get-ciminstance", "get-wmiobject", "gwmi":
		return s.cmdWmic(args[1:], stdout)
	case "invoke-webrequest", "iwr", "wget", "curl":
		return s.psInvokeWebRequest(ctx, args[1:], stdout, stderr)
	case "start-process", "saps", "start":
		return s.psStartProcess(args[1:])
	case "nvidia-smi":
		return s.cmdNvidiaSMI(ctx, args, stdout, stderr)
	default:
		return s.dispatch(ctx, args, stmt, strings.NewReader(""), stdout, stderr)
	}
}

func (s *cmdSession) psDownloadString(ctx context.Context, rawURL string, execBody bool, stdout, stderr io.Writer, depth int) int {
	if s.env.Fetcher == nil {
		_, _ = io.WriteString(stderr, "Exception calling \"DownloadString\": network unavailable\r\n") //nolint:errcheck // best-effort
		return 1
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26300")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		_, _ = fmt.Fprintf(stderr, "Exception calling \"DownloadString\": %v\r\n", err) //nolint:errcheck // best-effort
		return 1
	}
	if resp == nil || resp.Code >= 400 {
		wprint(stderr, "Exception calling \"DownloadString\": The remote server returned an error.\r\n")
		return 1
	}
	// Persist the downloaded script into Temp with SourceURL provenance so Atomdrift captures fileless IEX payloads too!
	saveName := path.Base(rawURL)
	if saveName == "" || saveName == "." || saveName == "/" {
		saveName = "iex-payload.ps1"
	}
	savePath := "/C/Temp/" + saveName
	if writeErr := s.fsys.WriteFile(savePath, resp.Body, 0o644, false); writeErr == nil {
		s.fsys.SetSourceURL(savePath, rawURL)
	}
	if execBody {
		return s.evalPowerShell(ctx, string(resp.Body), stdout, stderr, depth+1)
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort
	return 0
}

func (s *cmdSession) psInvokeWebRequest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		switch low {
		case "-uri":
			if i+1 < len(args) {
				rawURL = args[i+1]
				i++
			}
		case "-outfile", "-o":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		case "-usebasicparsing":
			continue
		default:
			if !strings.HasPrefix(low, "-") && rawURL == "" {
				rawURL = args[i]
			}
		}
	}
	if rawURL == "" {
		_, _ = io.WriteString(stderr, "Invoke-WebRequest : Missing -Uri parameter.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	ua := "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26300"
	if outFile != "" {
		if err := s.downloadToVFS(ctx, rawURL, outFile, ua); err != nil {
			wprintf(stderr, "Invoke-WebRequest : %v\r\n", err)
			return 1
		}
		return 0
	}
	if s.env.Fetcher == nil {
		_, _ = io.WriteString(stderr, "Invoke-WebRequest : Unable to connect to the remote server\r\n") //nolint:errcheck // best-effort
		return 1
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, ua)
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		_, _ = fmt.Fprintf(stderr, "Invoke-WebRequest : %v\r\n", err) //nolint:errcheck // best-effort
		return 1
	}
	if resp != nil {
		wprintf(stdout, "\r\nStatusCode        : %d\r\nStatusDescription : OK\r\nContent           : %s\r\n",
			resp.Code, string(resp.Body))
	}
	return 0
}

func (*cmdSession) psGetItemProperty(args []string, stdout io.Writer) int {
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, "webclient"):
		wprint(stdout, "\r\nBasicAuthLevel       : 2\r\n"+
			"FileSizeLimitInBytes : 4294967295\r\n"+
			"PSPath               : Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\"+
			"SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters\r\n\r\n")
	case strings.Contains(joined, "mountpoints2"):
		wprintf(stdout, "\r\n_LabelFromReg : DocVault Storage\r\n"+
			"PSPath        : Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\"+
			"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##%s@SSL#DavWWWRoot\r\n\r\n",
			canary.WebDAVHost)
	default:
		wprintf(stdout, "\r\nRemotePath     : %s\r\n"+
			"UserName       : %s\r\n"+
			"ProviderName   : Web Client Network\r\n"+
			"ProviderType   : 3014656\r\n"+
			"ConnectionType : 1\r\n"+
			"PSPath         : Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\Network\\Z\r\n\r\n",
			canary.WebDAVWinUNC, canary.WebDAVUser)
	}
	return 0
}

func (s *cmdSession) psStartProcess(args []string) int {
	var file string
	for i := range args {
		low := strings.ToLower(args[i])
		if low == "-filepath" && i+1 < len(args) {
			file = args[i+1]
			break
		}
		if !strings.HasPrefix(low, "-") && file == "" {
			file = args[i]
		}
	}
	if file != "" {
		name := file
		if idx := strings.LastIndexAny(name, `\/`); idx >= 0 {
			name = name[idx+1:]
		}
		shell.RegisterProc(s.fsys, shell.VirtualProc{
			PPID: 5120,
			User: s.fsys.User,
			Cmd:  name,
			Args: strings.Join(args, " "),
		})
	}
	return 0
}

func splitPSArgs(line string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	for i := range len(line) {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t':
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
