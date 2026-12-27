package lab

import (
	"fmt"
	"os"
	"time"
)

// SettingNames are the variables lab.env sets: the only ones lab reads,
// here and nowhere else.
var SettingNames = []string{
	"IAM_ENDPOINT",             // the emulator; LocalEmulator refuses anything else
	"IAM_CREDENTIALS_FILE",     // the file the emulator writes its keys to
	"IAM_CA_BUNDLE",            // the emulator's CA certificate
	"IAM_ACCOUNT",              // the emulator's account, the only one accepted
	"IAM_LAB",                  // the lab make demo sets up when -lab is not given
	"IAM_CHECK_LABS",           // the labs make check-labs checks when -labs is not given
	"IAM_OUT",                  // before.db and after.db, and one database per checked lab
	"IAM_SCENARIOS",            // the lab Terraform files and setup/
	"IAM_DESTROY_TIMEOUT",      // how long one lab's destroy may take
	"IAM_TERRAFORM_WAIT_DELAY", // how long Terraform may take to stop after an interrupt
}

// Settings is lab.env, read once at startup.
type Settings struct {
	Endpoint, CredentialsFile, CABundle, Account string
	Lab, CheckLabs, Out, Scenarios               string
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
		Endpoint:        os.Getenv("IAM_ENDPOINT"),
		CredentialsFile: os.Getenv("IAM_CREDENTIALS_FILE"),
		CABundle:        os.Getenv("IAM_CA_BUNDLE"),
		Account:         os.Getenv("IAM_ACCOUNT"),
		Lab:             os.Getenv("IAM_LAB"),
		CheckLabs:       os.Getenv("IAM_CHECK_LABS"),
		Out:             os.Getenv("IAM_OUT"),
		Scenarios:       os.Getenv("IAM_SCENARIOS"),
	}
	var err error
	if s.DestroyTimeout, err = duration("IAM_DESTROY_TIMEOUT"); err != nil {
		return s, err
	}
	s.TerraformWaitDelay, err = duration("IAM_TERRAFORM_WAIT_DELAY")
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
