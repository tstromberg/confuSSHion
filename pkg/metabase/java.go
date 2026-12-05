package metabase

import (
	"context"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const javaUsage = `Usage: java [options] <mainclass> [args...]
           (to execute a class)
   or  java [options] -jar <jarfile> [args...]
           (to execute a jar file)
 where options include:

    -cp <class search path of directories and zip/jar files>
    -classpath <class search path of directories and zip/jar files>
    -version      print product version to the error stream and exit
    --version     print product version to the output stream and exit
    -X            print help on extra options to the error stream`

// JavaCommand returns the persona's java launcher, which reports the
// installed runtime and refuses to start a second Metabase on its ports.
func (a *App) JavaCommand() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		args := p.Args[1:]
		for i := 0; i < len(args); i++ {
			switch arg := args[i]; {
			case arg == "-version" || arg == "-showversion":
				p.Errorf("%s", a.JavaVersion)
				return 0
			case arg == "--version":
				p.Printf("%s\n", strings.Replace(a.JavaVersion, " version \"", " ", 1))
				return 0
			case arg == "-cp" || arg == "-classpath" || arg == "--class-path":
				i++
			case arg == "-jar":
				if i+1 >= len(args) {
					p.Errorf("Error: -jar requires jar file specification")
					return 1
				}
				return runJar(p, args[i+1], args[i+2:])
			case strings.HasPrefix(arg, "-"):
			default:
				p.Errorf("Error: Could not find or load main class %s\nCaused by: java.lang.ClassNotFoundException: %s", arg, arg)
				return 1
			}
		}
		p.Errorf("%s", javaUsage)
		return 1
	}
}

func runJar(p *shell.Proc, jar string, args []string) int {
	abs := p.Abs(jar)
	if _, err := p.Sh.FS.Stat(abs); err != nil {
		p.Errorf("Error: Unable to access jarfile %s", jar)
		return 1
	}
	if path.Base(abs) != "metabase.jar" {
		return 0
	}
	if len(args) > 0 && args[0] == "version" {
		p.Printf("Metabase %s (1bb88f5 release-x.46.x)\n", Version)
		return 0
	}
	p.Errorf("ERROR metabase.server :: Failed to start embedded Jetty webserver\n"+
		"java.io.IOException: Failed to bind to 0.0.0.0/0.0.0.0:%d\nCaused by: java.net.BindException: Address already in use", HTTPPort)
	return 1
}
