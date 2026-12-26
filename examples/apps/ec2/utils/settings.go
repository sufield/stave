package utils

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// SettingNames are the variables pipeline.env sets: the only ones utils
// reads, here and nowhere else.
var SettingNames = []string{
	"EC2_CONTROL_PREFIX",    // picks the controls from Stave's built-in catalog
	"EC2_CONTROLS",          // the ones this app collects the data for, separated by commas
	"EC2_REGION",            // the one region collected
	"EC2_MAX_RETRIES",       // attempts per AWS call
	"EC2_EXTENSION",         // Steampipe's AWS extension
	"EC2_STEAMPIPE_VERSION", // the extension's release, recorded with each snapshot
}

// Settings is pipeline.env, read once at startup.
type Settings struct {
	ControlPrefix string
	Controls      []string
	Steampipe     Steampipe
	Region        string
	Retries       int
}

// ReadSettings reads pipeline.env's variables. Go has no defaults: a
// missing or empty one is an error that names it.
func ReadSettings() (Settings, error) {
	for _, name := range SettingNames {
		if os.Getenv(name) == "" {
			return Settings{}, fmt.Errorf("%s is not set; it belongs in pipeline.env (make demo loads it)", name)
		}
	}
	retries, err := strconv.Atoi(os.Getenv("EC2_MAX_RETRIES"))
	if err != nil || retries < 1 {
		return Settings{}, fmt.Errorf("EC2_MAX_RETRIES is %q, want a whole number of at least 1", os.Getenv("EC2_MAX_RETRIES"))
	}
	s := Settings{
		ControlPrefix: os.Getenv("EC2_CONTROL_PREFIX"),
		Controls:      strings.Split(os.Getenv("EC2_CONTROLS"), ","),
		Steampipe:     Steampipe{Extension: os.Getenv("EC2_EXTENSION"), Version: os.Getenv("EC2_STEAMPIPE_VERSION")},
		Region:        os.Getenv("EC2_REGION"),
		Retries:       retries,
	}
	if err := CheckExtension(s.Steampipe.Extension); err != nil {
		return s, fmt.Errorf("EC2_EXTENSION: %w", err)
	}
	return s, nil
}
