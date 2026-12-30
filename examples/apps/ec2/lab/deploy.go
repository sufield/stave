package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"

	"github.com/sufield/stave/examples/apps/ec2/utils"
)

// RemoveAll removes the emulator, and with it whatever a lab left there.
const RemoveAll = "make clean"

var defaultKeys = regexp.MustCompile(`\[default\][^\[]*?aws_access_key_id\s*=\s*(\S+)\s+aws_secret_access_key\s*=\s*(\S+)`)

// LocalEmulator is the connection to the emulator s names, with the region and
// the number of retries that every AWS call uses. It refuses any
// endpoint that might be real AWS; no setting can turn that refusal off.
func LocalEmulator(s Settings, region string, retries int) (utils.Connection, error) {
	em := utils.Connection{
		Endpoint:        s.Endpoint,
		CredentialsFile: s.CredentialsFile,
		CABundle:        s.CABundle,
		Account:         s.Account,
		Region:          region,
		Retries:         retries,
	}
	u, err := url.Parse(em.Endpoint)
	if err != nil {
		return em, fmt.Errorf("endpoint: %w", err)
	}
	host := u.Hostname()
	// "emulator" is the Compose service name.
	local := host == "localhost" || host == "emulator" || net.ParseIP(host).IsLoopback()
	if u.Scheme != "https" || !local {
		return em, fmt.Errorf("refusing endpoint %q: only the AWS emulator is accepted, at https on loopback or its Compose service name", em.Endpoint)
	}
	b, err := os.ReadFile(em.CredentialsFile)
	if err != nil {
		return em, fmt.Errorf("%w (is the AWS emulator running?)", err)
	}
	keys := defaultKeys.FindSubmatch(b)
	if keys == nil {
		return em, fmt.Errorf("%s has no [default] keys", em.CredentialsFile)
	}
	em.KeyID, em.Secret = string(keys[1]), string(keys[2])
	return em, nil
}

// Deploy applies the lab's Terraform files on the emulator. When it fails it
// has already removed what it made; otherwise, also after an interrupt that
// came too late to stop it, the caller may call destroy; make clean also
// removes everything.
func Deploy(ctx context.Context, em utils.Connection, s Settings) (destroy func() error, err error) {
	dir, err := os.MkdirTemp("", "ec2-")
	if err != nil {
		return nil, err
	}
	destroy = func() error {
		fmt.Fprintln(os.Stderr, "Removing what the setup made, about 20 seconds...")
		defer os.RemoveAll(dir)
		// Not ctx: Ctrl-C must not stop this, or something would be left behind.
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), s.DestroyTimeout)
		defer stop()
		if err := terraform(ctx, em, s, dir, "destroy", "-auto-approve"); err != nil {
			return fmt.Errorf("the lab was not removed; to remove everything, run %s: %w", RemoveAll, err)
		}
		return nil
	}

	err = os.CopyFS(dir, os.DirFS(s.Scenario))
	if err == nil {
		err = terraform(ctx, em, s, dir, "init", "-lockfile=readonly")
	}
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir)) // nothing was created yet
	}
	// Not ctx: an interrupted apply can create a resource without saving it
	// in its state, and destroy would not find it. Ctrl-C waits for apply,
	// then destroys everything it made.
	notNeeded := context.AfterFunc(ctx, func() {
		fmt.Fprintln(os.Stderr, "First letting the setup finish, so that nothing is left behind. This takes up to 30 seconds...")
	})
	err = terraform(context.WithoutCancel(ctx), em, s, dir, "apply", "-auto-approve")
	notNeeded()
	if err != nil {
		return nil, errors.Join(err, destroy())
	}
	return destroy, nil
}

// terraform runs Terraform with the program's environment, which
// RestartClean already stripped of every AWS_ variable.
func terraform(ctx context.Context, em utils.Connection, s Settings, dir string, args ...string) error {
	// -input=false: never wait for keyboard input; nobody answers it.
	cmd := exec.CommandContext(ctx, "terraform", append(args, "-input=false", "-no-color")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
		"TF_VAR_endpoint="+em.Endpoint, "TF_VAR_region="+em.Region, "TF_VAR_account="+em.Account)
	// Its own process group, so a terminal Ctrl-C reaches only this program;
	// Terraform hears from us alone, and only when we choose to stop it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = s.TerraformWaitDelay
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, exec.ErrNotFound):
		return errors.New("terraform is not installed; use make demo")
	case ctx.Err() != nil:
		return fmt.Errorf("terraform %s stopped: %w", args[0], ctx.Err())
	}
	msg := out.String()
	if i := strings.Index(msg, "Error: "); i >= 0 {
		msg = msg[i:]
	}
	return fmt.Errorf("terraform %s: %s", args[0], strings.TrimSpace(msg))
}
