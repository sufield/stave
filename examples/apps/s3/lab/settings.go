package lab

import (
	"fmt"
	"os"
	"time"
)

// SettingNames are the variables lab.env sets: the only ones lab reads,
// here and nowhere else.
var SettingNames = []string{
	"S3_ENDPOINT",             // the emulator; LocalEmulator refuses anything else
	"S3_CREDENTIALS_FILE",     // the file the emulator writes its keys to
	"S3_CA_BUNDLE",            // the emulator's CA certificate
	"S3_ACCOUNT",              // the emulator's account, the only one accepted
	"S3_OUT",                  // the two result databases, before.db and after.db
	"S3_SCENARIO",             // the lab's Terraform files
	"S3_DESTROY_TIMEOUT",      // how long destroying the lab may take
	"S3_TERRAFORM_WAIT_DELAY", // how long Terraform may take to stop after an interrupt
}

// Settings is lab.env, read once at startup.
type Settings struct {
	Endpoint, CredentialsFile, CABundle, Account string
	Out, Scenario                                string
	DestroyTimeout, TerraformWaitDelay           time.Duration
}

// ReadSettings reads lab.env's variables. Go has no defaults: a missing or
// empty one is an error that names it.
func ReadSettings() (Settings, error) {
	for _, name := range SettingNames {
		if os.Getenv(name) == "" {
			return Settings{}, fmt.Errorf("%s is not set; it belongs in lab/lab.env (make demo loads it)", name)
		}
	}
	s := Settings{
		Endpoint:        os.Getenv("S3_ENDPOINT"),
		CredentialsFile: os.Getenv("S3_CREDENTIALS_FILE"),
		CABundle:        os.Getenv("S3_CA_BUNDLE"),
		Account:         os.Getenv("S3_ACCOUNT"),
		Out:             os.Getenv("S3_OUT"),
		Scenario:        os.Getenv("S3_SCENARIO"),
	}
	var err error
	if s.DestroyTimeout, err = duration("S3_DESTROY_TIMEOUT"); err != nil {
		return s, err
	}
	s.TerraformWaitDelay, err = duration("S3_TERRAFORM_WAIT_DELAY")
	return s, err
}

// duration reads a setting such as 3m.
func duration(name string) (time.Duration, error) {
	d, err := time.ParseDuration(os.Getenv(name))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s is %q, want a duration such as 3m", name, os.Getenv(name))
	}
	return d, nil
}
