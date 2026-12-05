package movabletype

import (
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// join appends elem to dir in the directory's own style.
func join(dir string, elem ...string) string {
	sep := "/"
	if strings.Contains(dir, `\`) {
		sep = `\`
	}
	return strings.TrimRight(dir, sep) + sep + strings.Join(elem, sep)
}

// Seed installs the Apache virtual host, the unfinished Movable Type tree,
// and, if Service is set, Apache's service into a persona's base tree,
// dated installed. The web server's account must already exist.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: webapp.RootGroup(nodes), MTime: installed}
	put := func(p string, mode fs.FileMode, content string) {
		f.File(webapp.VFSPath(p), f.Owner, f.Group, mode, content)
	}
	if !f.Exists(webapp.VFSPath(a.Httpd)) {
		magic := webapp.MagicELF
		if strings.HasSuffix(strings.ToLower(a.Httpd), ".exe") {
			magic = webapp.MagicPE
		}
		f.Synthetic(webapp.VFSPath(a.Httpd), f.Owner, f.Group, 0o755, magic, 744_160)
	}
	cgi := "#!" + a.Perl + "\n#\n# Movable Type (r) (C) Six Apart Ltd. All Rights Reserved.\n" +
		"# This code cannot be redistributed without permission from www.sixapart.com.\n" +
		"# For more information, consult your Movable Type license.\n#\n# $Id$\n\n" +
		"use strict;\nuse lib $ENV{MT_HOME} ? \"$ENV{MT_HOME}/lib\" : 'lib';\n"
	put(join(a.CGIDir, "mt.cgi"), 0o755, cgi+"use MT::Bootstrap App => 'MT::App::CMS';\n")
	put(join(a.CGIDir, "mt-wizard.cgi"), 0o755, cgi+"use MT::Bootstrap App => 'MT::App::Wizard';\n")
	put(join(a.CGIDir, "mt-xmlrpc.cgi"), 0o755, cgi+"use MT::Bootstrap App => 'MT::XMLRPCServer';\n")
	put(join(a.CGIDir, "mt-check.cgi"), 0o755, cgi+"use MT::Bootstrap App => 'MT::App::Wizard', Mode => 'check';\n")
	put(join(a.CGIDir, "mt-config.cgi-original"), 0o644, "## Movable Type Configuration File                   ##\n"+
		"## Rename this file to mt-config.cgi and edit the settings below. ##\n\nCGIPath        /cgi-bin/mt/\nStaticWebPath  /mt-static/\n"+
		"StaticFilePath "+a.StaticDir+"\n\n##### MYSQL #####\nObjectDriver DBI::mysql\nDatabase DATABASE_NAME\nDBUser DATABASE_USERNAME\n"+
		"DBPassword DATABASE_PASSWORD\nDBHost localhost\n\n##### SQLITE #####\n#ObjectDriver DBI::sqlite\n#Database /path/to/sqlite/database/file\n")
	put(join(a.CGIDir, "lib", "MT.pm"), 0o644, "# Movable Type (r) (C) Six Apart Ltd. All Rights Reserved.\n"+
		"package MT;\n\nuse strict;\nuse warnings;\n\n"+
		"our ( $VERSION, $SCHEMA_VERSION, $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION, $VERSION_ID );\nBEGIN {\n"+
		"    ( $VERSION, $SCHEMA_VERSION ) = ( '"+Version+"', '8.000005' );\n"+
		"    ( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION, $VERSION_ID ) = (\n"+
		"        'Movable Type', 'MT', '"+Version+"', '"+Version+"' );\n}\n\n1;\n")
	put(join(a.CGIDir, "lib", "MT", "App", "Wizard.pm"), 0o644, "package MT::App::Wizard;\n\nuse strict;\nuse base qw( MT::App );\n\n"+
		"sub init_core_registry {\n    my $app = shift;\n    $app->{__core_registry} = { applications => { wizard => { methods => {\n"+
		"        optional => \\&optional, test_mail => \\&test_mail, } } } };\n}\n\n1;\n")
	for name, s := range staticFiles {
		put(join(a.StaticDir, strings.Split(name, "/")...), 0o644, s.body)
	}
	f.Dir(webapp.VFSPath(join(a.StaticDir, "support")), a.User, a.Group, 0o755)
	put(join(a.DocRoot, "index.html"), 0o644, a.IndexHTML)

	conf := []string{
		"# Movable Type, set up " + installed.UTC().Format("2006-01-02"),
		"Listen " + strconv.Itoa(a.Port),
		"<VirtualHost *:" + strconv.Itoa(a.Port) + ">",
		"    ServerName " + a.Hostname,
		"    DocumentRoot \"" + a.DocRoot + "\"",
		"    ScriptAlias /cgi-bin/mt/ \"" + join(a.CGIDir, "") + "\"",
		"    Alias /mt-static/ \"" + join(a.StaticDir, "") + "\"",
		"    <Directory \"" + a.CGIDir + "\">",
		"        Options +ExecCGI",
		"        AddHandler cgi-script .cgi",
		"        Require all granted",
		"    </Directory>",
		"    <Directory \"" + a.StaticDir + "\">",
		"        Require all granted",
		"    </Directory>",
	}
	conf = append(conf, a.ExtraConf...)
	conf = append(conf, "</VirtualHost>", "")
	put(a.ConfFile, 0o644, strings.Join(conf, "\n"))

	if a.Service != "" {
		// httpd -k start detaches itself; systemd runs it in the foreground.
		args := a.HttpdArgs
		if a.Init == webapp.Systemd && !strings.Contains(args, "-DFOREGROUND") {
			args = strings.TrimSpace(strings.Replace(args, "-k start", "", 1) + " -DFOREGROUND")
		}
		webapp.Service{
			Name: a.Service, Description: "The Apache HTTP Server", User: "root", Group: a.RootGroup, Dir: "/",
			Exec: a.Httpd, Args: args, Match: a.Comm, Privileged: true, Init: a.Init,
		}.Write(&f)
	}
}
