package sanitize

import (
	"net/netip"
	"regexp"
	"strings"
)

// Property values can name resources outside the snapshot (a log
// target bucket, a KMS key ARN, a replication destination), carry IP
// addresses or emails, or hold a person's display name. The name
// redactor only knows the snapshot's own asset names, so these
// patterns are tokenized as well. Values controls evaluate on are
// kept: the unspecified addresses (0.0.0.0, ::), CIDR prefix lengths,
// "*" wildcards, and the ARN partition/service/region/resource-type.

var (
	// arn:<partition>:<service>:<region>:<account>:<resource>
	valueARNRe = regexp.MustCompile(`arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9*]*:[^\s"'<>,;]+`)
	// IPv4 with optional /prefix.
	valueIPv4Re = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?\b`)
	// IPv6 candidates (validated with netip) with optional /prefix.
	valueIPv6Re  = regexp.MustCompile(`([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(/\d{1,3})?`)
	valueEmailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	valueAcctRe  = regexp.MustCompile(`(^|[^0-9])(\d{12})([^0-9]|$)`)
)

// referenceKeys hold plain resource names or personal names whose
// values are tokenized whole.
var referenceKeys = map[string]struct{}{
	"target_bucket":      {},
	"destination_bucket": {},
	"log_bucket":         {},
	"bucket":             {},
	"display_name":       {},
	"owner_display_name": {},
	"owner_display":      {},
}

const tokenPrefix = "SANITIZED_"

func (r nameRedactor) redactPatterns(v string) string {
	if v == "" || strings.HasPrefix(v, tokenPrefix) {
		return v
	}
	v = valueARNRe.ReplaceAllStringFunc(v, r.redactARN)
	v = valueEmailRe.ReplaceAllStringFunc(v, r.token)
	v = valueIPv4Re.ReplaceAllStringFunc(v, r.redactIP)
	v = valueIPv6Re.ReplaceAllStringFunc(v, r.redactIP)
	return valueAcctRe.ReplaceAllStringFunc(v, func(m string) string {
		sub := valueAcctRe.FindStringSubmatch(m)
		return sub[1] + r.token(sub[2]) + sub[3]
	})
}

// redactARN keeps partition, service, region and the resource type,
// and tokenizes the account and every resource name segment.
// Wildcards stay so policy semantics ("arn:aws:s3:::*") survive.
func (r nameRedactor) redactARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 {
		return r.token(arn)
	}
	if acct := parts[4]; acct != "" && acct != "*" {
		parts[4] = r.token(acct)
	}
	parts[5] = r.redactARNResource(parts[2], parts[5])
	return strings.Join(parts, ":")
}

func (r nameRedactor) redactARNResource(service, res string) string {
	sep := ""
	switch {
	case service == "s3":
		// arn:aws:s3:::bucket/key — no resource type prefix.
	case strings.Contains(res, "/"):
		sep = "/"
	case strings.Contains(res, ":"):
		sep = ":"
	}
	if sep == "" {
		segs := strings.Split(res, "/")
		for i, seg := range segs {
			segs[i] = r.tokenUnlessWildcard(seg)
		}
		return strings.Join(segs, "/")
	}
	typ, rest, _ := strings.Cut(res, sep)
	segs := strings.Split(rest, "/")
	for i, seg := range segs {
		segs[i] = r.tokenUnlessWildcard(seg)
	}
	return typ + sep + strings.Join(segs, "/")
}

func (r nameRedactor) tokenUnlessWildcard(seg string) string {
	if seg == "" || strings.Contains(seg, "*") || strings.HasPrefix(seg, tokenPrefix) {
		return seg
	}
	return r.token(seg)
}

// redactIP tokenizes an IP address and keeps any /prefix length. The
// unspecified addresses (0.0.0.0 and ::, i.e. "anywhere" in a CIDR)
// are kept because exposure controls match on them.
func (r nameRedactor) redactIP(m string) string {
	addr, prefix, _ := strings.Cut(m, "/")
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.IsUnspecified() {
		return m
	}
	if prefix != "" {
		prefix = "/" + prefix
	}
	return r.token(addr) + prefix
}
