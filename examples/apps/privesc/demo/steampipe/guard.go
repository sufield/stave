// Package steampipe captures IAM from the AWS Emulator into a SQLite file
// through the Steampipe AWS extension. Demo only: it refuses real AWS.
package steampipe

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// EmulatorAccount is the account ID the AWS Emulator reports.
const EmulatorAccount = "000000000000"

// EmulatorCaller is the principal the emulator's generated keys act as
// (sts get-caller-identity); snapshots record it as collected_by.
const EmulatorCaller = "arn:aws:iam::" + EmulatorAccount + ":user/emulator"

// CheckEndpoint accepts only an https endpoint on a loopback address, where
// the workshop's emulator listens. Anything else could reach real AWS.
func CheckEndpoint(raw string) error {
	if raw == "" {
		return errors.New("no endpoint: the demo talks only to the AWS Emulator")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("endpoint %q: %w", raw, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("endpoint %q: the emulator serves https", raw)
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("endpoint %q is not on loopback: refusing, it may be real AWS", raw)
}

// ReadKeys reads aws_access_key_id and aws_secret_access_key from the
// [default] section of the emulator's credentials file.
func ReadKeys(path string) (id, secret string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section != "default" {
			continue
		}
		switch strings.TrimSpace(k) {
		case "aws_access_key_id":
			id = strings.TrimSpace(v)
		case "aws_secret_access_key":
			secret = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	if id == "" || secret == "" {
		return "", "", fmt.Errorf("%s: no [default] keys", path)
	}
	return id, secret, nil
}
