package utils

import (
	"fmt"
	"os"
	"strconv"
)

// SettingNames are the variables pipeline.env sets: the only ones utils
// reads, here and nowhere else.
var SettingNames = []string{
	"IAM_CONTROL_PREFIX",    // picks the controls from Stave's built-in catalog
	"IAM_REGION",            // the one region collected
	"IAM_MAX_RETRIES",       // attempts per AWS call
	"IAM_EXTENSION",         // Steampipe's AWS extension
	"IAM_STEAMPIPE_VERSION", // the extension's release, recorded with each snapshot
}

// Settings is pipeline.env, read once at startup.
type Settings struct {
	ControlPrefix string
	Steampipe     Steampipe
	Region        string
	Retries       int
}

// ReadSettings reads pipeline.env's variables. Go has no defaults: a
// missing or empty one is an error that names it.
func ReadSettings() (Settings, error) {
	for _, name := range SettingNames {
		if os.Getenv(name) == "" {
			return Settings{}, fmt.Errorf("%s is not set; it belongs in pipeline.env (make run and make demo load it)", name)
		}
	}
	retries, err := strconv.Atoi(os.Getenv("IAM_MAX_RETRIES"))
	if err != nil || retries < 1 {
		return Settings{}, fmt.Errorf("IAM_MAX_RETRIES is %q, want a whole number of at least 1", os.Getenv("IAM_MAX_RETRIES"))
	}
	s := Settings{
		ControlPrefix: os.Getenv("IAM_CONTROL_PREFIX"),
		Steampipe:     Steampipe{Extension: os.Getenv("IAM_EXTENSION"), Version: os.Getenv("IAM_STEAMPIPE_VERSION")},
		Region:        os.Getenv("IAM_REGION"),
		Retries:       retries,
	}
	if err := CheckExtension(s.Steampipe.Extension); err != nil {
		return s, fmt.Errorf("IAM_EXTENSION: %w", err)
	}
	return s, nil
}
