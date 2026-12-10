package windows11

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const winAccountsMetaKey = "win:accounts"

type winAccount struct {
	Name        string   `json:"name"`
	FullName    string   `json:"full_name"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	Active      bool     `json:"active"`
}

func (s *cmdSession) loadWinAccounts() []winAccount {
	if raw, ok := s.fsys.Meta(winAccountsMetaKey); ok && raw != "" {
		var out []winAccount
		if err := json.Unmarshal([]byte(raw), &out); err == nil && len(out) > 0 {
			return out
		}
	}
	var out []winAccount
	for _, u := range s.env.Users {
		grps := []string{u.Group}
		if strings.EqualFold(u.Name, "mreed") {
			grps = append(grps, "Remote Desktop Users")
		}
		out = append(out, winAccount{
			Name:        u.Name,
			FullName:    u.GECOS,
			Description: u.GECOS,
			Groups:      grps,
			Active:      !strings.EqualFold(u.Name, "Guest"),
		})
	}
	if s.env.flavor.isModern() {
		out = append(out,
			winAccount{Name: "DefaultAccount", Description: "System managed account", Groups: []string{"Users"}, Active: false},
			winAccount{Name: "WDAGUtilityAccount", Description: "Windows Defender Application Guard", Groups: []string{"Users"}, Active: false},
		)
	}
	return out
}

func (s *cmdSession) saveWinAccounts(accts []winAccount) {
	if raw, err := json.Marshal(accts); err == nil {
		s.fsys.SetMeta(winAccountsMetaKey, string(raw))
	}
}

func findWinAccount(accts []winAccount, name string) int {
	for i, a := range accts {
		if strings.EqualFold(a.Name, name) {
			return i
		}
	}
	return -1
}

func (s *cmdSession) currentUserToken() (sid string, groups []string, isAdmin bool) {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	switch {
	case strings.EqualFold(user, "SYSTEM"):
		return "S-1-5-18", []string{"Administrators"}, true
	case strings.EqualFold(user, pgAccount):
		return "S-1-5-20", []string{"NETWORK SERVICE"}, false
	case strings.EqualFold(user, iis.DefaultUser):
		return "S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415", []string{"IIS_IUSRS"}, false
	default:
	}
	accts := s.loadWinAccounts()
	idx := findWinAccount(accts, user)
	var rid int
	switch {
	case strings.EqualFold(user, "Administrator"):
		rid = 500
	case strings.EqualFold(user, "Guest"):
		rid = 501
	case idx >= 0:
		rid = 1000 + idx
	default:
		rid = 1500
	}
	if idx >= 0 {
		groups = accts[idx].Groups
	} else {
		usr, _ := s.env.LookupPersonaUser(user)
		if usr.Group != "" {
			groups = []string{usr.Group}
		} else {
			groups = []string{"Users"}
		}
	}
	isAdmin = hasGroupCI(groups, "Administrators")
	sid = fmt.Sprintf("S-1-5-21-3623811015-3361044348-30300820-%d", rid)
	return sid, groups, isAdmin
}

// ProvisionUser implements env.AccountProvisioner by creating a Windows profile
// directory tree and registering the authenticated user in win:accounts so
// net user, net localgroup, and Get-LocalUser reflect the dynamic account.
func (e *Env) ProvisionUser(fsys *vfs.FS, usr env.User) string {
	fl := e.flavor
	if fl.isDOS() {
		return fl.DefaultHome
	}
	name := strings.TrimSpace(usr.Name)
	if name == "" {
		return fl.userHome("Administrator")
	}
	home := fl.userHome(name)
	if fsys != nil {
		subDirs := []string{
			home,
			home + "/Desktop",
			home + "/" + fl.DocsDirName,
		}
		switch {
		case fl.isVintageNT():
			subDirs = []string{home, home + "/" + fl.DocsDirName, home + "/.ssh"}
			if fl.FSKind == "nt40" {
				subDirs = append(subDirs,
					home+"/Start Menu",
					home+"/Start Menu/Programs",
					home+"/Start Menu/Programs/Startup",
				)
			}
		case fl.UseXPApache:
			subDirs = append(subDirs,
				home+"/.ssh",
				home+"/Application Data",
				home+"/Local Settings",
				home+"/Local Settings/Application Data",
				home+"/Local Settings/Temp",
				home+"/Start Menu",
				home+"/Start Menu/Programs",
				home+"/Start Menu/Programs/Startup",
			)
		default:
			subDirs = append(subDirs,
				home+"/.ssh",
				home+"/Downloads",
				home+"/AppData",
				home+"/AppData/Local",
				home+"/AppData/Local/Temp",
				home+"/AppData/Roaming",
				home+"/AppData/Roaming/Microsoft",
				home+"/AppData/Roaming/Microsoft/Windows",
				home+"/AppData/Roaming/Microsoft/Windows/Start Menu",
				home+"/AppData/Roaming/Microsoft/Windows/Start Menu/Programs",
				home+"/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
			)
			if fl.HasPowerShell {
				subDirs = append(subDirs, home+"/"+fl.DocsDirName+"/WindowsPowerShell")
			}
		}
		for _, sub := range subDirs {
			if _, err := fsys.Stat(sub); err != nil {
				_ = fsys.Mkdir(sub, 0o750) //nolint:errcheck // best-effort profile dir
			}
			_ = fsys.Chown(sub, name, "Users") //nolint:errcheck // best-effort ownership
		}
		tmp := &cmdSession{env: e, fsys: fsys}
		accts := tmp.loadWinAccounts()
		if findWinAccount(accts, name) < 0 {
			grp := usr.Group
			if grp == "" {
				grp = "Users"
			}
			accts = append(accts, winAccount{
				Name:        name,
				FullName:    name,
				Description: "Local user account",
				Groups:      []string{grp},
				Active:      true,
			})
			tmp.saveWinAccounts(accts)
		}
	}
	return home
}

func (s *cmdSession) cmdNetUser(args []string, stdout, stderr io.Writer) int {
	var (
		positional []string
		doAdd      bool
		doDelete   bool
		fullName   string
		comment    string
		activeSet  bool
		activeVal  bool
	)
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case low == "/add":
			doAdd = true
		case low == "/delete" || low == "/del":
			doDelete = true
		case strings.HasPrefix(low, "/fullname:"):
			fullName = strings.Trim(a[len("/fullname:"):], `"`)
		case strings.HasPrefix(low, "/comment:"):
			comment = strings.Trim(a[len("/comment:"):], `"`)
		case low == "/active:yes":
			activeSet, activeVal = true, true
		case low == "/active:no":
			activeSet, activeVal = true, false
		case strings.HasPrefix(low, "/"):
			// Ignore other benign net user switches (/domain, /expires, etc.).
		default:
			positional = append(positional, a)
		}
	}

	accts := s.loadWinAccounts()
	switch {
	case doAdd:
		if len(positional) == 0 {
			wprint(stderr, "The syntax of this command is:\r\nNET USER [username [password | *] [options]] /ADD\r\n")
			return 2
		}
		name := positional[0]
		if findWinAccount(accts, name) >= 0 {
			wprint(stderr, "The account already exists.\r\n")
			return 2
		}
		active := true
		if activeSet {
			active = activeVal
		}
		accts = append(accts, winAccount{
			Name:        name,
			FullName:    fullName,
			Description: comment,
			Groups:      []string{"Users"},
			Active:      active,
		})
		s.saveWinAccounts(accts)
		if len(positional) >= 2 && positional[1] != "*" {
			s.fsys.NotifyPasswordChange(name, positional[1])
		}
		if mkErr := s.fsys.Mkdir(s.env.flavor.userHome(name), 0o755); mkErr != nil {
			_ = mkErr // directory may already exist
		}
		wprint(stdout, "The command completed successfully.\r\n")
		return 0

	case doDelete:
		if len(positional) == 0 {
			wprint(stderr, "The user name could not be found.\r\n")
			return 2
		}
		idx := findWinAccount(accts, positional[0])
		if idx < 0 {
			wprint(stderr, "The user name could not be found.\r\n")
			return 2
		}
		accts = slices.Delete(accts, idx, idx+1)
		s.saveWinAccounts(accts)
		wprint(stdout, "The command completed successfully.\r\n")
		return 0

	case len(positional) >= 2:
		if findWinAccount(accts, positional[0]) < 0 {
			wprint(stderr, "The user name could not be found.\r\n")
			return 2
		}
		if positional[1] != "*" {
			s.fsys.NotifyPasswordChange(positional[0], positional[1])
		}
		wprint(stdout, "The command completed successfully.\r\n")
		return 0

	case len(positional) == 1:
		idx := findWinAccount(accts, positional[0])
		if idx < 0 {
			wprint(stderr, "The user name could not be found.\r\n")
			return 2
		}
		a := accts[idx]
		if activeSet {
			a.Active = activeVal
			accts[idx] = a
			s.saveWinAccounts(accts)
			wprint(stdout, "The command completed successfully.\r\n")
			return 0
		}
		activeStr := "Yes"
		if !a.Active {
			activeStr = "No"
		}
		grpList := make([]string, len(a.Groups))
		for i, g := range a.Groups {
			grpList[i] = "*" + g
		}
		wprintf(stdout, "User name                    %s\r\n"+
			"Full Name                    %s\r\n"+
			"Comment                      %s\r\n"+
			"Account active               %s\r\n"+
			"Local Group Memberships      %s\r\n"+
			"Global Group memberships     *None\r\n"+
			"The command completed successfully.\r\n\r\n",
			a.Name, a.FullName, a.Description, activeStr, strings.Join(grpList, " "))
		return 0

	default:
		names := make([]string, len(accts))
		for i, a := range accts {
			names[i] = a.Name
		}
		slices.Sort(names)
		wprintf(stdout, "\r\nUser accounts for \\\\%s\r\n\r\n"+
			"-------------------------------------------------------------------------------\r\n", s.env.Config.Hostname)
		for i, name := range names {
			wprintf(stdout, "%-25s", name)
			if i%3 == 2 || i == len(names)-1 {
				wprint(stdout, "\r\n")
			}
		}
		wprint(stdout, "The command completed successfully.\r\n\r\n")
		return 0
	}
}

func (s *cmdSession) cmdNetLocalgroup(args []string, stdout, stderr io.Writer) int {
	var (
		positional []string
		doAdd      bool
		doDelete   bool
	)
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case low == "/add":
			doAdd = true
		case low == "/delete" || low == "/del":
			doDelete = true
		case strings.HasPrefix(low, "/"):
		default:
			positional = append(positional, strings.Trim(a, `"`))
		}
	}

	accts := s.loadWinAccounts()
	if (doAdd || doDelete) && len(positional) >= 2 {
		member := positional[len(positional)-1]
		grp := strings.Join(positional[:len(positional)-1], " ")
		idx := findWinAccount(accts, member)
		if idx < 0 {
			wprint(stderr, "There is no such global user or group: "+member+".\r\n")
			return 2
		}
		if doAdd {
			if !hasGroupCI(accts[idx].Groups, grp) {
				accts[idx].Groups = append(accts[idx].Groups, grp)
			}
		} else {
			accts[idx].Groups = slices.DeleteFunc(accts[idx].Groups, func(g string) bool {
				return strings.EqualFold(g, grp)
			})
		}
		s.saveWinAccounts(accts)
		wprint(stdout, "The command completed successfully.\r\n")
		return 0
	}

	if len(positional) >= 1 {
		grp := strings.Join(positional, " ")
		wprintf(stdout, "Alias name     %s\r\nMembers\r\n\r\n"+
			"-------------------------------------------------------------------------------\r\n", grp)
		for _, a := range accts {
			if hasGroupCI(a.Groups, grp) {
				wprintf(stdout, "%s\r\n", a.Name)
			}
		}
		wprint(stdout, "The command completed successfully.\r\n\r\n")
		return 0
	}

	if s.env.flavor.isVintageNT() {
		wprintf(stdout, "\r\nAliases for \\\\%s\r\n\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"*Account Operators\r\n*Administrators\r\n*Backup Operators\r\n*Guests\r\n"+
			"*Print Operators\r\n*Replicator\r\n*Server Operators\r\n*Users\r\n"+
			"The command completed successfully.\r\n\r\n", s.env.Config.Hostname)
		return 0
	}
	wprintf(stdout, "\r\nAliases for \\\\%s\r\n\r\n"+
		"-------------------------------------------------------------------------------\r\n"+
		"*Administrators\r\n*Guests\r\n*Remote Desktop Users\r\n*Users\r\n"+
		"The command completed successfully.\r\n\r\n", s.env.Config.Hostname)
	return 0
}

func hasGroupCI(groups []string, want string) bool {
	for _, g := range groups {
		if strings.EqualFold(g, want) {
			return true
		}
	}
	return false
}

// PowerShell LocalAccounts cmdlets backed by the same per-overlay win:accounts store.

func extractPSPassword(args []string, startIdx int) (pw string, nextIdx int) {
	if startIdx >= len(args) {
		return "", startIdx
	}
	first := args[startIdx]
	if !strings.HasPrefix(strings.ToLower(strings.TrimLeft(first, "(")), "convertto-securestring") {
		return strings.Trim(first, `"'`), startIdx
	}
	// Consume (ConvertTo-SecureString [-String] 'secret' -AsPlainText -Force)
	i := startIdx
	for i < len(args) {
		tok := args[i]
		trimmed := strings.TrimRight(tok, ")")
		if i > startIdx {
			low := strings.ToLower(trimmed)
			switch {
			case low == "-string" && i+1 < len(args):
				i++
				tok = args[i]
				pw = strings.Trim(strings.TrimRight(tok, ")"), `"'`)
			case !strings.HasPrefix(low, "-") && pw == "":
				pw = strings.Trim(trimmed, `"'`)
			default:
			}
		}
		if strings.HasSuffix(tok, ")") {
			return pw, i
		}
		i++
	}
	return pw, len(args) - 1
}

func (s *cmdSession) psNewLocalUser(args []string, stdout, stderr io.Writer) int {
	var name, fullName, desc, password string
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		switch low {
		case "-name":
			if i+1 < len(args) {
				i++
				name = strings.Trim(args[i], `"'`)
			}
		case "-fullname":
			if i+1 < len(args) {
				i++
				fullName = strings.Trim(args[i], `"'`)
			}
		case "-description":
			if i+1 < len(args) {
				i++
				desc = strings.Trim(args[i], `"'`)
			}
		case "-password":
			if i+1 < len(args) {
				password, i = extractPSPassword(args, i+1)
			}
		default:
			if !strings.HasPrefix(args[i], "-") && name == "" {
				name = strings.Trim(args[i], `"'`)
			}
		}
	}
	if name == "" {
		wprint(stderr, "New-LocalUser : Missing required parameter -Name.\r\n")
		return 1
	}
	accts := s.loadWinAccounts()
	if findWinAccount(accts, name) >= 0 {
		wprintf(stderr, "New-LocalUser : Account %s already exists.\r\n", name)
		return 1
	}
	accts = append(accts, winAccount{
		Name: name, FullName: fullName, Description: desc, Groups: []string{"Users"}, Active: true,
	})
	s.saveWinAccounts(accts)
	if password != "" {
		s.fsys.NotifyPasswordChange(name, password)
	}
	if mkErr := s.fsys.Mkdir(s.env.flavor.userHome(name), 0o755); mkErr != nil {
		_ = mkErr // directory may already exist
	}
	wprintf(stdout, "\r\nName       Enabled Description\r\n----       ------- -----------\r\n%-10s True    %s\r\n\r\n", name, desc)
	return 0
}

func (s *cmdSession) psSetLocalUser(args []string, stderr io.Writer) int {
	var name, fullName, desc, password string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-name":
			if i+1 < len(args) {
				i++
				name = strings.Trim(args[i], `"'`)
			}
		case "-fullname":
			if i+1 < len(args) {
				i++
				fullName = strings.Trim(args[i], `"'`)
			}
		case "-description":
			if i+1 < len(args) {
				i++
				desc = strings.Trim(args[i], `"'`)
			}
		case "-password":
			if i+1 < len(args) {
				password, i = extractPSPassword(args, i+1)
			}
		default:
			if !strings.HasPrefix(args[i], "-") && name == "" {
				name = strings.Trim(args[i], `"'`)
			}
		}
	}
	accts := s.loadWinAccounts()
	idx := findWinAccount(accts, name)
	if idx < 0 {
		wprintf(stderr, "Set-LocalUser : User %s was not found.\r\n", name)
		return 1
	}
	if fullName != "" {
		accts[idx].FullName = fullName
	}
	if desc != "" {
		accts[idx].Description = desc
	}
	s.saveWinAccounts(accts)
	if password != "" {
		s.fsys.NotifyPasswordChange(accts[idx].Name, password)
	}
	return 0
}

func (s *cmdSession) psGetLocalUser(args []string, stdout, stderr io.Writer) int {
	var want string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-name") && i+1 < len(args) {
			i++
			want = strings.Trim(args[i], `"'`)
		} else if !strings.HasPrefix(args[i], "-") && want == "" {
			want = strings.Trim(args[i], `"'`)
		}
	}
	accts := s.loadWinAccounts()
	wprint(stdout, "\r\nName                 Enabled Description\r\n----                 ------- -----------\r\n")
	found := false
	for _, a := range accts {
		if want != "" && !strings.EqualFold(a.Name, want) {
			continue
		}
		found = true
		en := "True "
		if !a.Active {
			en = "False"
		}
		wprintf(stdout, "%-20s %s   %s\r\n", a.Name, en, a.Description)
	}
	wprint(stdout, "\r\n")
	if want != "" && !found {
		wprintf(stderr, "Get-LocalUser : User %s was not found.\r\n", want)
		return 1
	}
	return 0
}

func (s *cmdSession) psRemoveLocalUser(args []string, stderr io.Writer) int {
	var name string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-name") && i+1 < len(args) {
			i++
			name = strings.Trim(args[i], `"'`)
		} else if !strings.HasPrefix(args[i], "-") && name == "" {
			name = strings.Trim(args[i], `"'`)
		}
	}
	accts := s.loadWinAccounts()
	idx := findWinAccount(accts, name)
	if idx < 0 {
		wprintf(stderr, "Remove-LocalUser : User %s was not found.\r\n", name)
		return 1
	}
	accts = slices.Delete(accts, idx, idx+1)
	s.saveWinAccounts(accts)
	return 0
}

func (s *cmdSession) psModifyLocalGroupMember(add bool, args []string, stderr io.Writer) int {
	var grp, member string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "-group":
			if i+1 < len(args) {
				i++
				grp = strings.Trim(args[i], `"'`)
			}
		case "-member":
			if i+1 < len(args) {
				i++
				member = strings.Trim(args[i], `"'`)
			}
		default:
		}
	}
	accts := s.loadWinAccounts()
	idx := findWinAccount(accts, member)
	if grp == "" || idx < 0 {
		wprint(stderr, "LocalGroupMember : Principal not found.\r\n")
		return 1
	}
	if add {
		if !hasGroupCI(accts[idx].Groups, grp) {
			accts[idx].Groups = append(accts[idx].Groups, grp)
		}
	} else {
		accts[idx].Groups = slices.DeleteFunc(accts[idx].Groups, func(g string) bool {
			return strings.EqualFold(g, grp)
		})
	}
	s.saveWinAccounts(accts)
	return 0
}

func (s *cmdSession) psGetLocalGroupMember(args []string, stdout io.Writer) int {
	var grp string
	for i := 0; i < len(args); i++ {
		if (strings.EqualFold(args[i], "-group") || strings.EqualFold(args[i], "-name")) && i+1 < len(args) {
			i++
			grp = strings.Trim(args[i], `"'`)
		} else if !strings.HasPrefix(args[i], "-") && grp == "" {
			grp = strings.Trim(args[i], `"'`)
		}
	}
	accts := s.loadWinAccounts()
	wprint(stdout, "\r\nObjectClass Name                           PrincipalSource\r\n"+
		"----------- ----                           ---------------\r\n")
	for _, a := range accts {
		if grp == "" || hasGroupCI(a.Groups, grp) {
			wprintf(stdout, "User        %-30s Local\r\n", s.env.Config.Hostname+`\`+a.Name)
		}
	}
	wprint(stdout, "\r\n")
	return 0
}
