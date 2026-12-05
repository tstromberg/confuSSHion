package webapp

import (
	"context"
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

// JavaCommand returns a java launcher printing version (what java -version
// shows, without the trailing newline). runJar answers java -jar JAR ARGS.
func JavaCommand(version string, runJar func(p *shell.Proc, jar string, args []string) int) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		args := p.Args[1:]
		for i := 0; i < len(args); i++ {
			switch arg := args[i]; {
			case arg == "-version" || arg == "-showversion":
				p.Errorf("%s", version)
				return 0
			case arg == "--version":
				p.Printf("%s\n", strings.Replace(version, " version \"", " ", 1))
				return 0
			case arg == "-cp" || arg == "-classpath" || arg == "--class-path":
				i++
			case arg == "-jar":
				if i+1 >= len(args) {
					p.Errorf("Error: -jar requires jar file specification")
					return 1
				}
				jar := args[i+1]
				if _, err := p.Sh.FS.Stat(p.Abs(jar)); err != nil {
					p.Errorf("Error: Unable to access jarfile %s", jar)
					return 1
				}
				return runJar(p, jar, args[i+2:])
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

// AddressInUse is what a server JVM prints when its port is taken.
func AddressInUse(p *shell.Proc, port int) int {
	p.Errorf("java.net.BindException: Address already in use\n"+
		"\tat java.base/sun.nio.ch.Net.bind0(Native Method)\n\tat java.base/sun.nio.ch.Net.bind(Net.java:565)\n"+
		"Failed to bind to 0.0.0.0/0.0.0.0:%d", port)
	return 1
}
