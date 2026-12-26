package utils

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestEnvDropsTheCallersAWS(t *testing.T) {
	t.Setenv("AWS_PROFILE", "production")
	t.Setenv("AWS_ACCESS_KEY_ID", "real")
	env := Connection{CABundle: "ca.pem", CredentialsFile: "keys"}.cleanEnv()
	for _, kv := range env {
		if strings.HasPrefix(kv, "AWS_PROFILE=") || strings.HasPrefix(kv, "AWS_ACCESS_KEY_ID=") {
			t.Errorf("%s reached this program", kv)
		}
	}
	if !slices.Contains(env, "AWS_CONFIG_FILE="+os.DevNull) {
		t.Error("the user's AWS config file is still readable")
	}
}
