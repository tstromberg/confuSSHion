package unicos

import (
	"encoding/binary"
	"strings"
)

func httpdConf(host string) string {
	return `##
## httpd.conf -- Apache HTTP server configuration file
##
ServerType standalone
ServerRoot "/usr/local/apache"
PidFile /usr/local/apache/logs/httpd.pid
ScoreBoardFile /usr/local/apache/logs/httpd.scoreboard
Timeout 300
KeepAlive Off
MinSpareServers 2
MaxSpareServers 5
StartServers 5
MaxClients 32
MaxRequestsPerChild 0

Port 80
User nobody
Group nogroup
ServerAdmin consult@` + host + `
ServerName ` + host + `
DocumentRoot "/usr/local/apache/htdocs"

<Directory />
    Options FollowSymLinks
    AllowOverride None
</Directory>

<Directory "/usr/local/apache/htdocs">
    Options Indexes FollowSymLinks
    AllowOverride None
    Order allow,deny
    Allow from all
</Directory>

UserDir public_html
DirectoryIndex index.html
AccessFileName .htaccess
<Files .htaccess>
    Order allow,deny
    Deny from all
</Files>

UseCanonicalName On
TypesConfig /usr/local/apache/conf/mime.types
DefaultType text/plain
HostnameLookups Off
ErrorLog /usr/local/apache/logs/error_log
LogLevel warn
LogFormat "%h %l %u %t \"%r\" %>s %b" common
CustomLog /usr/local/apache/logs/access_log common
ServerSignature On

Alias /icons/ "/usr/local/apache/icons/"
ScriptAlias /cgi-bin/ "/usr/local/apache/cgi-bin/"
<Directory "/usr/local/apache/cgi-bin">
    AllowOverride None
    Options None
    Order allow,deny
    Allow from all
</Directory>

# dk 12/99: the system monitor applet
AddType application/x-java-archive .jar

#<Location /server-status>
#    SetHandler server-status
#    Order deny,allow
#    Deny from all
#    Allow from .atmos.local
#</Location>
`
}

const apachectl = `#!/bin/sh
#
# Apache control script designed to allow an easy command line interface
# to controlling Apache.  Written by Marc Slemko, 1997/08/23
#
PIDFILE=/usr/local/apache/logs/httpd.pid
HTTPD=/usr/local/apache/bin/httpd
LYNX="lynx -dump"
STATUSURL="http://localhost/server-status"
ERROR=0
ARGV="$@"
if [ "x$ARGV" = "x" ] ; then
    ARGS="help"
fi
for ARG in $@ $ARGS
do
    if [ -f $PIDFILE ] ; then
	PID=` + "`cat $PIDFILE`" + `
	if [ "x$PID" != "x" ] && kill -0 $PID 2>/dev/null ; then
	    STATUS="httpd (pid $PID) running"
	    RUNNING=1
	else
	    STATUS="httpd (pid $PID?) not running"
	    RUNNING=0
	fi
    else
	STATUS="httpd (no pid file) not running"
	RUNNING=0
    fi
    case $ARG in
    start)
	if [ $RUNNING -eq 1 ]; then
	    echo "$0 $ARG: httpd (pid $PID) already running"
	    continue
	fi
	if $HTTPD ; then
	    echo "$0 $ARG: httpd started"
	else
	    echo "$0 $ARG: httpd could not be started"
	    ERROR=3
	fi
	;;
    configtest)
	$HTTPD -t
	ERROR=$?
	;;
    *)
	echo "usage: $0 (start|stop|restart|fullstatus|status|graceful|configtest|help)"
	ERROR=2
	;;
    esac
done
exit $ERROR
`

const mimeTypes = `# This is a comment. I love comments.
application/octet-stream	bin dms lha lzh exe class
application/postscript		ai eps ps
application/x-tar		tar
application/x-netcdf		nc cdf
image/gif			gif
image/jpeg			jpeg jpg jpe
text/html			html htm
text/plain			asc txt
`

const testCGI = `#!/bin/sh

# disable filename globbing
set -f

echo Content-type: text/plain
echo

echo CGI/1.0 test script report:
echo

echo argc is $#. argv is "$*".
echo

echo SERVER_SOFTWARE = $SERVER_SOFTWARE
echo SERVER_NAME = $SERVER_NAME
echo GATEWAY_INTERFACE = $GATEWAY_INTERFACE
echo SERVER_PROTOCOL = $SERVER_PROTOCOL
echo SERVER_PORT = $SERVER_PORT
echo REQUEST_METHOD = $REQUEST_METHOD
echo HTTP_ACCEPT = "$HTTP_ACCEPT"
echo PATH_INFO = "$PATH_INFO"
echo PATH_TRANSLATED = "$PATH_TRANSLATED"
echo SCRIPT_NAME = "$SCRIPT_NAME"
echo QUERY_STRING = "$QUERY_STRING"
echo REMOTE_HOST = $REMOTE_HOST
echo REMOTE_ADDR = $REMOTE_ADDR
echo REMOTE_USER = $REMOTE_USER
echo AUTH_TYPE = $AUTH_TYPE
echo CONTENT_TYPE = $CONTENT_TYPE
echo CONTENT_LENGTH = $CONTENT_LENGTH
`

const printenvCGI = `#!/usr/local/bin/perl
##
##  printenv -- demo CGI program which just prints its environment
##

print "Content-type: text/plain\n\n";
foreach $var (sort(keys(%ENV))) {
    $val = $ENV{$var};
    $val =~ s|\n|\\n|g;
    $val =~ s|"|\\"|g;
    print "${var}=\"${val}\"\n";
}
`

const qstatCGI = `#!/usr/local/bin/perl
#
# qstat.cgi - show NQS queue status on the web.  dk 4/2001
#
require "cgi-lib.pl";
&ReadParse(*in);

$q = $in{'q'};
$u = $in{'u'};
$args = "-a";
$args .= " $q" if ($q ne "");
$args .= " -u $u" if ($u ne "");

print &PrintHeader;
print "<HTML><HEAD><TITLE>NQS Status - sn9417</TITLE></HEAD>\n";
print "<BODY BGCOLOR=\"#FFFFFF\">\n<H2>NQS batch requests on sn9417</H2>\n";
print "<PRE>\n";
print ` + "`/usr/bin/qstat $args 2>&1`" + `;
print "</PRE>\n<HR>\n";
print "<I>", scalar(localtime), "</I>\n</BODY></HTML>\n";
`

const sysmonCGI = `#!/bin/sh
#
# sysmon.cgi - text feed for the CrayMon applet.  dk 12/99
#
echo "Content-type: text/plain"
echo ""
echo "HOST ` + "`hostname`" + `"
echo "SERIAL 9417"
echo "TIME ` + "`date '+%Y-%m-%d %H:%M:%S %Z'`" + `"
/usr/bin/sar -u 1 1 | awk 'NR>4 {print "CPUAVG", $2+$3}'
/usr/bin/qstat -a | awk '$9 ~ /^R/ {r++} $9 ~ /^[QWH]/ {q++} END {print "NQS", r+0, q+0}'
echo "END"
`

const acctreqCGI = `#!/usr/local/bin/perl
#
# acctreq.cgi - mail account requests to consult.  dk 1/2002
#
require "cgi-lib.pl";
&ReadParse(*in);

open(MAIL, "|/usr/lib/sendmail -t") || die "sendmail: $!";
print MAIL "To: consult\nSubject: J90 account request: $in{'login'}\n\n";
foreach $k (sort keys %in) {
    print MAIL "$k: $in{$k}\n";
}
close(MAIL);

print &PrintHeader;
print "<HTML><HEAD><TITLE>Account request received</TITLE></HEAD>\n";
print "<BODY BGCOLOR=\"#FFFFFF\">\n<H2>Thank you</H2>\n";
print "<P>Your request has been mailed to the consultants.\n</BODY></HTML>\n";
`

func indexHTML(host string) string {
	return `<HTML>
<HEAD>
<TITLE>Atmospheric Science Computing Facility - CRAY J916</TITLE>
</HEAD>
<BODY BGCOLOR="#FFFFFF">
<IMG SRC="/images/j90.gif" ALT="CRAY J916" ALIGN=RIGHT WIDTH=160 HEIGHT=200>
<H1>` + host + ` - CRAY J916/8-1024</H1>
<P>The department's CRAY J916 runs UNICOS 10.0.0.5 on eight vector
processors with 1 GB (128 Mwords) of central memory, 160 GB of disk, and a
StorageTek tape library behind DMF.  It is still the reference platform for
the CCM3 climate runs and the wing CFD validation suite.
<H3>Using the machine</H3>
<UL>
<LI><A HREF="/cgi-bin/qstat.cgi">NQS batch queue status</A>
<LI><A HREF="/sysmon/">Live system monitor</A> (Java applet)
<LI><A HREF="/queues.html">Queue limits and how to submit jobs</A>
<LI><A HREF="/dmf.html">Using the DMF tape archive</A>
<LI><A HREF="/accounts.html">Request an account</A>
</UL>
<P>Interactive access is by ssh or telnet to <TT>` + host + `</TT> from the
department network.  Please run anything longer than ten CPU minutes in
batch.
<HR>
<ADDRESS>consult@` + host + ` -- last updated 14 March 2003</ADDRESS>
</BODY>
</HTML>
`
}

const queuesHTML = `<HTML>
<HEAD><TITLE>NQS queues on the J916</TITLE></HEAD>
<BODY BGCOLOR="#FFFFFF">
<H1>NQS batch queues</H1>
<PRE>
Queue     Run limit  Max CPU time   Max memory   Notes
-------   ---------  ------------   ----------   ---------------------------
express       2         10 min        8 Mw       high priority, debugging
short         4          1 hour      16 Mw
medium        3          4 hours     32 Mw
long          2        120 hours     64 Mw       checkpointed nightly
weekend       1         60 hours    100 Mw       runs Fri 18:00 - Mon 06:00
</PRE>
<P>Submit with <TT>qsub</TT>; limits go on <TT>#QSUB</TT> lines at the top of the
script:
<PRE>
#QSUB -q medium
#QSUB -lT 3:00:00
#QSUB -lM 24Mw
#QSUB -eo
cd $HOME/run
./model.x < input.nml
</PRE>
<P>Check your requests with <TT>qstat -a</TT>, delete them with <TT>qdel</TT>.
</BODY>
</HTML>
`

const dmfHTML = `<HTML>
<HEAD><TITLE>DMF tape archive</TITLE></HEAD>
<BODY BGCOLOR="#FFFFFF">
<H1>The /dmf file system</H1>
<P>Files under <TT>/dmf</TT> are migrated to tape in the StorageTek 4400
library after 30 days without access.  A migrated file still shows in
<TT>ls</TT>; <TT>dmls -l</TT> shows its state (REG, DUL, OFL).
<UL>
<LI><TT>dmget file ...</TT> recalls files from tape (ask for many at once;
each tape mount takes about two minutes).
<LI><TT>dmput -r file ...</TT> migrates files now and frees the disk space.
</UL>
<P>Please do not <TT>grep -r</TT> or <TT>find -exec</TT> over /dmf: it recalls
everything.
</BODY>
</HTML>
`

const accountsHTML = `<HTML>
<HEAD><TITLE>Request a J916 account</TITLE></HEAD>
<BODY BGCOLOR="#FFFFFF">
<H1>Request an account on the J916</H1>
<P>Accounts are available to department faculty, staff, and students
working with them.  Your PI must confirm the CPU allocation.
<FORM METHOD=POST ACTION="/cgi-bin/acctreq.cgi">
<PRE>
Full name:          <INPUT NAME="name" SIZE=40>
E-mail address:     <INPUT NAME="email" SIZE=40>
Login name wanted:  <INPUT NAME="login" SIZE=8 MAXLENGTH=8>
Initial password:   <INPUT TYPE=password NAME="password" SIZE=8 MAXLENGTH=8>
Principal investigator: <INPUT NAME="pi" SIZE=30>
Project / account:  <INPUT NAME="acct" SIZE=20>
</PRE>
What will you run?<BR>
<TEXTAREA NAME="purpose" ROWS=6 COLS=60></TEXTAREA>
<P><INPUT TYPE=submit VALUE="Send request"> <INPUT TYPE=reset>
</FORM>
</BODY>
</HTML>
`

func sysmonHTML(host string) string {
	return `<HTML>
<HEAD><TITLE>` + host + ` System Monitor</TITLE></HEAD>
<BODY BGCOLOR="#000000" TEXT="#00FF00" LINK="#FFFF00" VLINK="#FFFF00">
<H2>CRAY J916 ` + host + ` - System Monitor</H2>
<APPLET CODE="CrayMon.class" ARCHIVE="craymon.jar" CODEBASE="/sysmon/" WIDTH=640 HEIGHT=400>
<PARAM NAME="host" VALUE="` + host + `">
<PARAM NAME="feed" VALUE="/cgi-bin/sysmon.cgi">
<PARAM NAME="interval" VALUE="15">
<PARAM NAME="cpus" VALUE="8">
Your browser does not run Java applets.  See the
<A HREF="/cgi-bin/qstat.cgi">text queue status</A> instead.
</APPLET>
<P>Needs a Java 1.1 browser (Netscape Communicator 4.06 or later, Internet
Explorer 4).  The display refreshes every 15 seconds.
</BODY>
</HTML>
`
}

// crayExecHeader returns the first eight words of a Cray a.out file of size
// bytes: the magic word (primary machine type CRAY Y-MP, which the J90
// shares, and the 0407 magic), then the text, data, bss, and symbol sizes
// in words, the entry parcel address, and the origin.
func crayExecHeader(size int64) []byte {
	words := uint64(size / 8) //nolint:gosec // program sizes are small and positive
	text := words * 6 / 10
	data := words * 3 / 10
	h := make([]byte, 64)
	binary.BigEndian.PutUint64(h[0:], 0x0000000000070107)
	binary.BigEndian.PutUint64(h[8:], text)
	binary.BigEndian.PutUint64(h[16:], data)
	binary.BigEndian.PutUint64(h[24:], words/16)
	binary.BigEndian.PutUint64(h[32:], words-text-data-8)
	binary.BigEndian.PutUint64(h[40:], 0o200)
	return h
}

// classFile returns a JDK 1.1 class file (version 45.3) of size bytes for
// class name extending super, with the start of its constant pool.
func classFile(name, super string, size int) []byte {
	b := []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x03, 0x00, 0x2d, 0x00, 0x00}
	utf := func(s string) {
		b = append(b, 0x01, byte(len(s)>>8), byte(len(s))) //nolint:gosec // class names are short
		b = append(b, s...)
	}
	b = append(b, 0x07, 0x00, 0x03, 0x07, 0x00, 0x04)
	utf(name)
	utf(super)
	for _, s := range []string{"<init>", "()V", "Code", "LineNumberTable", "SourceFile", strings.SplitN(name, "$", 2)[0] + ".java"} {
		utf(s)
	}
	binary.BigEndian.PutUint16(b[8:], 64)
	return append(b, make([]byte, max(0, size-len(b)))...)
}

// jarFile returns the applet's jar of size bytes, starting with the
// manifest's zip local file header as JDK 1.1's jar tool wrote it.
func jarFile(size int) []byte {
	const name = "META-INF/MANIFEST.MF"
	b := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x08, 0x00, 0x08, 0x00, 0x53, 0x84, 0x82, 0x27}
	b = append(b, make([]byte, 12)...)
	b = append(b, byte(len(name)), 0, 0, 0)
	b = append(b, name...)
	return append(b, make([]byte, max(0, size-len(b)))...)
}

// gifFile returns a GIF89a image of the given dimensions and size bytes.
func gifFile(w, h, size int) []byte {
	b := []byte("GIF89a")
	b = append(b, byte(w), byte(w>>8), byte(h), byte(h>>8), 0xf7, 0x00, 0x00) //nolint:gosec // little-endian 16-bit dimensions
	return append(b, make([]byte, max(0, size-len(b)))...)
}
