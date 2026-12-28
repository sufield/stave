// What Steampipe lacks: its AWS extension brings its own Go runtime into
// this process, and the two runtimes confuse each other's preemption
// signals and can hang. GODEBUG=asyncpreemptoff=1 prevents that, but Go
// reads GODEBUG only when it starts and does not accept that setting in a
// //go:debug line, so the program restarts itself once with it set. The
// same restart removes every AWS_ variable, so neither Steampipe nor any
// program this one starts can pick up a real profile or key.
//
// The GODEBUG part can be deleted when Steampipe's extension runs without
// it, or when the extension no longer runs inside this process. The AWS_
// part stays as long as a library or program reads those variables.
package utils

import (
	"os"
	"slices"
	"strings"
	"syscall"
)

// cleanEnv is the caller's environment with every AWS_ variable replaced.
func (c Connection) cleanEnv() []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "AWS_") || strings.HasPrefix(kv, "STEAMPIPE_LOG_LEVEL=") || strings.HasPrefix(kv, "GODEBUG=")
	})
	env = append(env,
		"AWS_CA_BUNDLE="+c.CABundle,
		"AWS_SHARED_CREDENTIALS_FILE="+c.CredentialsFile,
		"AWS_CONFIG_FILE="+os.DevNull,
		"AWS_REGION="+c.Region,
		"AWS_S3_METADATA_DISABLED=true",
		"GODEBUG=asyncpreemptoff=1",
		"STEAMPIPE_LOG_LEVEL=OFF", // it logs a refused call many times; collect's error names it
	)
	slices.Sort(env)
	return env
}

// RestartClean starts this program again, in the same process, with the
// environment above, unless it already has it.
func RestartClean(c Connection) error {
	now := os.Environ()
	slices.Sort(now)
	if slices.Equal(now, c.cleanEnv()) {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, c.cleanEnv())
}
