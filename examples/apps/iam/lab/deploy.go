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
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/sufield/stave/examples/apps/iam/utils"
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

// Deploy applies the lab's Terraform file on the emulator, through client
// for the IAM calls. When it fails it has already removed what it made;
// otherwise, also after an interrupt that came too late to stop it, the
// caller may call destroy; make clean also removes everything.
func Deploy(ctx context.Context, lab Lab, em utils.Connection, client *iam.Client, s Settings) (destroy func() error, err error) {
	me, err := client.GetUser(ctx, &iam.GetUserInput{}) // ask before creating anything there
	if err != nil {
		return nil, fmt.Errorf("the AWS emulator does not answer at %s: %w", em.Endpoint, err)
	}
	if arn := aws.ToString(me.User.Arn); !strings.HasPrefix(arn, "arn:aws:iam::"+em.Account+":") {
		return nil, fmt.Errorf("refusing: %s is not in the emulator's account %s", arn, em.Account)
	}

	dir, err := os.MkdirTemp("", "iam-")
	if err != nil {
		return nil, err
	}
	labFile := filepath.Join(dir, "lab.tf")
	destroy = func() error {
		defer os.RemoveAll(dir)
		// Without its file, Terraform destroys the lab from its state, even
		// if the file was edited into something that does not parse.
		if err := os.Remove(labFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Not ctx: Ctrl-C must not stop this, or the next lab would find leftovers.
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), s.DestroyTimeout)
		defer stop()
		if err := terraform(ctx, em, s, dir, "destroy", "-auto-approve"); err != nil {
			return fmt.Errorf("%s was not removed; to remove everything, run %s: %w", lab.Name, RemoveAll, err)
		}
		return nil
	}

	tf, err := os.ReadFile(filepath.Join(s.Scenarios, lab.Name+".tf"))
	if err == nil {
		err = errors.Join(os.CopyFS(dir, os.DirFS(filepath.Join(s.Scenarios, "setup"))), os.WriteFile(labFile, tf, 0o644))
	}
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
		fmt.Fprintln(os.Stderr, "First letting the setup finish, so that nothing is left behind...")
	})
	setup := context.WithoutCancel(ctx)
	err = terraform(setup, em, s, dir, "apply", "-auto-approve")
	notNeeded()
	if err == nil && lab.SecondVersion != "" {
		_, err = client.CreatePolicyVersion(setup, &iam.CreatePolicyVersionInput{
			PolicyArn:      aws.String("arn:aws:iam::" + em.Account + ":policy/" + lab.Name),
			PolicyDocument: aws.String(lab.SecondVersion),
		})
	}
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
		"TF_VAR_endpoint="+em.Endpoint, "TF_VAR_region="+em.Region, "TF_VAR_aws_assume_role_arn=arn:aws:iam::"+em.Account+":user/emulator")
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
