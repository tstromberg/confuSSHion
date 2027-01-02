package windows11

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
)

var (
	reDownloadFile   = regexp.MustCompile(`(?i)DownloadFile\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)`)
	reDownloadString = regexp.MustCompile(`(?i)DownloadString\s*\(\s*['"]([^'"]+)['"]\s*\)`)
	rePSWebURL       = regexp.MustCompile(`(?i)\b(?:irm|invoke-restmethod|iwr|invoke-webrequest)\b[^|;]*?(?:https?://[^\s'"\)\];|]+)`)
	reHTTPURL        = regexp.MustCompile(`(?i)https?://[^\s'"\)\];|]+`)
)

func (s *cmdSession) psUserAgent() string {
	return "Mozilla/5.0 (Windows NT; Windows NT " + s.env.flavor.VersionMajorMinor + "; en-US) WindowsPowerShell/5.1." + s.env.flavor.BuildNumber
}

func (s *cmdSession) cmdPowerShell(ctx context.Context, args []string, rawLine string, stdout, stderr io.Writer) int {
	if !s.env.flavor.HasPowerShell {
		wprint(stderr, "'powershell' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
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

// startSleep implements Start-Sleep, whose parameters may be abbreviated.
func (s *cmdSession) startSleep(ctx context.Context, args []string, stderr io.Writer) int {
	unit := time.Second
	for _, arg := range args {
		if low := strings.ToLower(arg); strings.HasPrefix(low, "-m") {
			unit = time.Millisecond
			continue
		} else if strings.HasPrefix(low, "-s") {
			continue
		}
		n, err := strconv.ParseFloat(arg, 64)
		if err != nil {
			wprintf(stderr, "Start-Sleep : Cannot bind parameter 'Seconds'. "+
				"Cannot convert value \"%s\" to type \"System.Int32\". Error: \"Input string was not in a correct format.\"\r\n", arg)
			return 1
		}
		// Windows PowerShell rounds to a whole number, which is an Int32.
		watched, stop := s.watch(ctx, func(byte) bool { return false })
		clock.Sleep(watched, time.Duration(min(math.RoundToEven(n), math.MaxInt32))*unit)
		if stop() {
			return 1
		}
	}
	return 0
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

func (s *cmdSession) evalPowerShellStmt(ctx context.Context, stmt string, stdout, stderr io.Writer, depth int) int {
	// Handle .NET WebClient DownloadFile(url, dest) cradle.
	if m := reDownloadFile.FindStringSubmatch(stmt); len(m) == 3 {
		if _, err := s.downloadToVFS(ctx, m[1], m[2], s.psUserAgent()); err != nil {
			wprintf(stderr, "Exception calling \"DownloadFile\" with \"2\" argument(s): \"%v\"\r\n", err)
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
	// Handle PowerShell IEX + IRM/IWR cradles (e.g. "irm http://.../s.ps1 | iex" or "iex (irm 'http://...')").
	if rePSWebURL.MatchString(stmt) {
		lowStmt := strings.ToLower(stmt)
		if strings.Contains(lowStmt, "iex") || strings.Contains(lowStmt, "invoke-expression") {
			if rawURL := reHTTPURL.FindString(stmt); rawURL != "" {
				return s.psDownloadString(ctx, rawURL, true, stdout, stderr, depth)
			}
		}
	}

	if strings.EqualFold(strings.TrimSpace(stmt), "$profile") {
		wprintf(stdout, "%s\r\n", s.psProfilePath())
		return 0
	}
	stmt = s.expandPSProfile(stmt)
	if code, handled := s.handlePSPipeWrite(stmt, stderr); handled {
		return code
	}

	args := splitPSArgs(stmt)
	if len(args) == 0 {
		return 0
	}
	cmd := strings.ToLower(args[0])
	if code, handled := s.dispatchPSPersistence(cmd, args[1:], stdout, stderr); handled {
		return code
	}
	if code, handled := s.dispatchPSHardware(stmt, cmd, args[1:], stdout); handled {
		return code
	}
	switch cmd {
	case "$psversiontable", "get-host":
		wprintf(stdout, "\r\nName                           Value\r\n----                           -----\r\n"+
			"PSVersion                      %s\r\n"+
			"PSEdition                      Desktop\r\n"+
			"CLRVersion                     4.0.30319.42000\r\n", s.env.flavor.PSVersion)
		return 0
	case "start-sleep", "sleep":
		return s.startSleep(ctx, args[1:], stderr)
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
		return s.cmdTasklist(nil, stdout)
	case "stop-process", "spps", "kill":
		if len(args) >= 3 && strings.EqualFold(args[1], "-Id") {
			return s.cmdTaskkill([]string{"/pid", args[2]}, stdout, stderr)
		}
		if len(args) >= 3 && strings.EqualFold(args[1], "-Name") {
			name := args[2]
			if !strings.HasSuffix(strings.ToLower(name), ".exe") {
				name += ".exe"
			}
			return s.cmdTaskkill([]string{"/im", name}, stdout, stderr)
		}
		if len(args) == 2 {
			return s.cmdTaskkill([]string{"/pid", args[1]}, stdout, stderr)
		}
		return s.cmdTaskkill(args[1:], stdout, stderr)
	case "get-service", "gsv":
		return s.cmdSC(append([]string{"query"}, args[1:]...), stdout, stderr)
	case "get-psdrive", "gdr":
		return s.psGetPSDrive(args[1:], stdout)
	case "get-disk":
		return s.psGetDisk(stdout)
	case "get-physicaldisk":
		return s.psGetPhysicalDisk(stdout)
	case "get-partition":
		return s.psGetPartition(args[1:], stdout)
	case "get-volume":
		return s.psGetVolume(args[1:], stdout)
	case "get-smbmapping":
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\nStatus Local Path Remote Path\r\n"+
				"------ ---------- -----------\r\n"+
				"OK     Z:         %s\r\n\r\n", dav.WinUNC)
		}
		return 0
	case "get-itemproperty", "gp":
		return s.psGetItemProperty(args[1:], stdout)
	case "invoke-webrequest", "iwr", "wget", "curl":
		return s.psInvokeWebRequest(ctx, args[1:], stdout, stderr)
	case "invoke-restmethod", "irm":
		if rawURL := reHTTPURL.FindString(stmt); rawURL != "" {
			return s.psDownloadString(ctx, rawURL, false, stdout, stderr, depth)
		}
		return s.psInvokeWebRequest(ctx, args[1:], stdout, stderr)
	case "start-process", "saps", "start":
		return s.psStartProcess(args[1:])
	case "new-localuser":
		return s.psNewLocalUser(args[1:], stdout, stderr)
	case "get-localuser":
		return s.psGetLocalUser(args[1:], stdout, stderr)
	case "remove-localuser":
		return s.psRemoveLocalUser(args[1:], stderr)
	case "add-localgroupmember":
		return s.psModifyLocalGroupMember(true, args[1:], stderr)
	case "remove-localgroupmember":
		return s.psModifyLocalGroupMember(false, args[1:], stderr)
	case "get-localgroupmember":
		return s.psGetLocalGroupMember(args[1:], stdout)
	case "get-localgroup":
		return s.cmdNetLocalgroup(nil, stdout, stderr)
	case "nvidia-smi":
		return s.cmdNvidiaSMI(ctx, args, stdout, stderr)
	default:
		return s.dispatch(ctx, args, stmt, s.stdin, stdout, stderr)
	}
}

func (s *cmdSession) psDownloadString(ctx context.Context, rawURL string, execBody bool, stdout, stderr io.Writer, depth int) int {
	if s.env.offline(rawURL) {
		_, _ = io.WriteString(stderr, "Exception calling \"DownloadString\": network unavailable\r\n") //nolint:errcheck // best-effort
		return 1
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, s.psUserAgent())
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
	_ = s.fsys.WriteDownload(savePath, rawURL, resp.Body, err != nil) //nolint:errcheck // the script runs from memory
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
	ua := s.psUserAgent()
	if outFile != "" {
		if _, err := s.downloadToVFS(ctx, rawURL, outFile, ua); err != nil {
			wprintf(stderr, "Invoke-WebRequest : %v\r\n", err)
			return 1
		}
		return 0
	}
	if s.env.offline(rawURL) {
		_, _ = io.WriteString(stderr, "Invoke-WebRequest : Unable to connect to the remote server\r\n") //nolint:errcheck // best-effort
		return 1
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, ua)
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

func (s *cmdSession) psGetItemProperty(args []string, stdout io.Writer) int {
	var regPath, valName string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-path", "-literalpath":
			if i+1 < len(args) {
				i++
				regPath = args[i]
			}
		case "-name":
			if i+1 < len(args) {
				i++
				valName = args[i]
			}
		default:
			if !strings.HasPrefix(args[i], "-") && regPath == "" {
				regPath = args[i]
			}
		}
	}
	if regPath != "" {
		entries := s.queryRegEntries(regPath, valName)
		if len(entries) == 0 {
			entries = s.queryHardwareReg(regPath, valName)
		}
		if len(entries) > 0 {
			wprint(stdout, "\r\n")
			for _, e := range entries {
				wprintf(stdout, "%-20s : %s\r\n", e.Value, e.Data)
			}
			wprintf(stdout, "PSPath               : Microsoft.PowerShell.Core\\Registry::%s\r\n\r\n", entries[0].Key)
			return 0
		}
	}
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, "webclient"):
		wprint(stdout, "\r\nBasicAuthLevel       : 2\r\n"+
			"FileSizeLimitInBytes : 4294967295\r\n"+
			"PSPath               : Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\"+
			"SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters\r\n\r\n")
	case strings.Contains(joined, "mountpoints2"):
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\n_LabelFromReg : DocVault Storage\r\n"+
				"PSPath        : Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\"+
				"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##%s@SSL#DavWWWRoot\r\n\r\n",
				dav.Host)
		}
	default:
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\nRemotePath     : %s\r\n"+
				"UserName       : %s\r\n"+
				"ProviderName   : Web Client Network\r\n"+
				"ProviderType   : 3014656\r\n"+
				"ConnectionType : 1\r\n"+
				"PSPath         : Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\Network\\Z\r\n\r\n",
				dav.WinUNC, dav.User)
		}
	}
	return 0
}

type psDriveEntry struct {
	name     string
	used     string
	free     string
	provider string
	root     string
	curLoc   string
}

func (s *cmdSession) psGetPSDrive(args []string, stdout io.Writer) int {
	var filterProvider, filterName string
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		switch low {
		case "-psprovider":
			if i+1 < len(args) {
				filterProvider = args[i+1]
				i++
			}
		case "-name":
			if i+1 < len(args) {
				filterName = strings.TrimSuffix(args[i+1], ":")
				i++
			}
		default:
			if !strings.HasPrefix(low, "-") && filterName == "" {
				filterName = strings.TrimSuffix(args[i], ":")
			}
		}
	}

	fl := s.env.flavor
	curLoc := strings.TrimPrefix(vfsToWin(s.cwd), `C:\`)
	cUsedGB := fmt.Sprintf("%.2f", float64(fl.cUsedBytes())/float64(1<<30))
	cFreeGB := fmt.Sprintf("%.2f", float64(fl.CFreeBytes)/float64(1<<30))

	drives := []psDriveEntry{
		{name: "Alias", provider: "Alias"},
		{name: "C", used: cUsedGB, free: cFreeGB, provider: "FileSystem", root: `C:\`, curLoc: curLoc},
		{name: "Cert", provider: "Certificate", root: `\`},
		{name: "Env", provider: "Environment"},
		{name: "Function", provider: "Function"},
		{name: "HKCU", provider: "Registry", root: "HKEY_CURRENT_USER"},
		{name: "HKLM", provider: "Registry", root: "HKEY_LOCAL_MACHINE"},
		{name: "Variable", provider: "Variable"},
		{name: "WSMan", provider: "WSMan"},
	}
	if dav, ok := canary.WebDAV(); ok {
		zUsedGB := fmt.Sprintf("%.2f", float64(zUsedBytes)/float64(1<<30))
		zFreeGB := fmt.Sprintf("%.2f", float64(zFreeBytes)/float64(1<<30))
		drives = append(drives, psDriveEntry{
			name: "Z", used: zUsedGB, free: zFreeGB, provider: "FileSystem", root: dav.WinUNC,
		})
	}

	wprint(stdout, "\r\nName           Used (GB)     Free (GB) Provider      Root"+
		"                                               CurrentLocation\r\n"+
		"----           ---------     --------- --------      ----"+
		"                                               ---------------\r\n")
	for _, d := range drives {
		if filterProvider != "" && !strings.EqualFold(d.provider, filterProvider) {
			continue
		}
		if filterName != "" && !strings.EqualFold(d.name, filterName) {
			continue
		}
		if d.curLoc != "" {
			wprintf(stdout, "%-14s %9s %13s %-13s %-50s %s\r\n",
				d.name, d.used, d.free, d.provider, d.root, d.curLoc)
		} else {
			wprintf(stdout, "%-14s %9s %13s %-13s %s\r\n",
				d.name, d.used, d.free, d.provider, d.root)
		}
	}
	wprint(stdout, "\r\n")
	return 0
}

func (s *cmdSession) psGetDisk(stdout io.Writer) int {
	fl := s.env.flavor
	diskGB := float64(fl.DiskSizeBytes) / float64(1<<30)
	wprintf(stdout, "\r\nNumber Friendly Name                            Serial Number                    "+
		"HealthStatus         OperationalStatus      Total Size Partition\r\n"+
		"                                                                                 "+
		"                                                      Style\r\n"+
		"------ -------------                            -------------                    "+
		"------------         -----------------      ---------- ----------\r\n"+
		"0      %-40s %-32s Healthy              Online                  %6.2f GB %s\r\n\r\n",
		fl.DiskModel, fl.DiskSerial, diskGB, fl.PartitionStyle)
	return 0
}

func (s *cmdSession) psGetPhysicalDisk(stdout io.Writer) int {
	fl := s.env.flavor
	diskGB := float64(fl.DiskSizeBytes) / float64(1<<30)
	wprintf(stdout, "\r\nNumber FriendlyName            SerialNumber    MediaType CanPool "+
		"OperationalStatus HealthStatus Usage            Size\r\n"+
		"------ ------------            ------------    --------- ------- "+
		"----------------- ------------ -----            ----\r\n"+
		"0      %-23s %-15s %-9s False   OK                Healthy      Auto-Select %6.2f GB\r\n\r\n",
		fl.DiskModel, fl.DiskSerial, fl.MediaType, diskGB)
	return 0
}

func (s *cmdSession) psGetPartition(args []string, stdout io.Writer) int {
	fl := s.env.flavor
	var filterDrive string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-driveletter") && i+1 < len(args) {
			filterDrive = strings.ToUpper(strings.TrimSuffix(args[i+1], ":"))
			i++
		}
	}
	cPartGB := float64(fl.CPartSizeBytes) / float64(1<<30)
	recOff := cOffsetBytes + fl.CPartSizeBytes
	wprintf(stdout, "\r\n\r\n   DiskPath: %s\r\n\r\n"+
		"PartitionNumber  DriveLetter Offset                                        Size Type\r\n"+
		"---------------  ----------- ------                                        ---- ----\r\n", fl.DiskPath)
	if filterDrive == "" {
		wprintf(stdout, "%-16d %-11s %-35d %14s %s\r\n", 1, "", efiOffsetBytes, "100 MB", "System")
	}
	if filterDrive == "" || filterDrive == "C" {
		wprintf(stdout, "%-16d %-11s %-35d %11.2f GB %s\r\n", 2, "C", cOffsetBytes, cPartGB, "Basic")
	}
	if filterDrive == "" {
		wprintf(stdout, "%-16d %-11s %-35d %14s %s\r\n", 3, "", recOff, "695 MB", "Recovery")
	}
	wprint(stdout, "\r\n")
	return 0
}

func (s *cmdSession) psGetVolume(args []string, stdout io.Writer) int {
	fl := s.env.flavor
	var filterDrive string
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		if low == "-driveletter" && i+1 < len(args) {
			filterDrive = strings.ToUpper(strings.TrimSuffix(args[i+1], ":"))
			i++
		} else if !strings.HasPrefix(low, "-") && filterDrive == "" {
			filterDrive = strings.ToUpper(strings.TrimSuffix(args[i], ":"))
		}
	}
	cFreeGB := float64(fl.CFreeBytes) / float64(1<<30)
	cPartGB := float64(fl.CPartSizeBytes) / float64(1<<30)
	wprint(stdout, "\r\nDriveLetter FriendlyName FileSystemType DriveType HealthStatus "+
		"OperationalStatus SizeRemaining      Size\r\n"+
		"----------- ------------ -------------- --------- ------------ "+
		"----------------- -------------      ----\r\n")
	if filterDrive == "" || filterDrive == "C" {
		wprintf(stdout, "%-11s %-12s %-14s %-9s %-12s %-17s %10.2f GB %6.2f GB\r\n",
			"C", "", "NTFS", "Fixed", "Healthy", "OK", cFreeGB, cPartGB)
	}
	if filterDrive == "" {
		wprintf(stdout, "%-11s %-12s %-14s %-9s %-12s %-17s %13s %9s\r\n",
			"", "SYSTEM", "FAT32", "Fixed", "Healthy", "OK", "68.00 MB", "100 MB")
		wprintf(stdout, "%-11s %-12s %-14s %-9s %-12s %-17s %13s %9s\r\n",
			"", "Recovery", "NTFS", "Fixed", "Healthy", "OK", "108.00 MB", "695 MB")
	}
	wprint(stdout, "\r\n")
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
