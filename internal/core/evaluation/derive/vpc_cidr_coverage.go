package derive

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/predicate"
)

func subnetType() string        { return VPCCIDRTypes.Subnet }
func securityGroupType() string { return VPCCIDRTypes.SecurityGroup }
func networkACLType() string    { return VPCCIDRTypes.NetworkACL }

// EnrichVPCCIDRCoverage checks whether security group ingress rules and
// NACL allow rules cover all subnet CIDRs in their VPC. It sets derived
// booleans that standard control predicates can evaluate. The asset types
// it matches are configured via VPCCIDRTypes (set by the provider at startup).
//
// Derived fields on security group assets:
//   - network.security_group.cidr_coverage.covers_all_vpc_subnets (bool)
//   - network.security_group.cidr_coverage.uncovered_subnet_count (float64)
//   - network.security_group.cidr_coverage.has_cidr_rules (bool)
//
// Derived fields on network ACL assets:
//   - network.nacl.cidr_coverage.covers_all_associated_subnets (bool)
//   - network.nacl.cidr_coverage.uncovered_subnet_count (float64)
//   - network.nacl.cidr_coverage.has_cidr_rules (bool)
//
// Both also get cidr_coverage.unread instead of the coverage when something
// that could change the answer is missing or malformed: what it was.
func EnrichVPCCIDRCoverage(snapshots []asset.Snapshot) []asset.Snapshot {
	out := make([]asset.Snapshot, len(snapshots))
	for i, snap := range snapshots {
		out[i] = enrichSnapshotCIDRCoverage(snap)
	}
	return out
}

func enrichSnapshotCIDRCoverage(snap asset.Snapshot) asset.Snapshot {
	subnets := collectSubnets(snap)

	enriched := snap
	enriched.Assets = make([]asset.Asset, len(snap.Assets))
	copy(enriched.Assets, snap.Assets)

	for i := range enriched.Assets {
		a := &enriched.Assets[i]
		switch {
		case a.IsType(securityGroupType()):
			enriched.Assets[i] = enrichSGCoverage(*a, subnets)
		case a.IsType(networkACLType()):
			enriched.Assets[i] = enrichNACLCoverage(*a, subnets)
		}
	}
	return enriched
}

// subnet is one subnet of the snapshot. cidr is invalid when unread, the name
// of the field, isn't empty.
type subnet struct {
	id, vpcID, unread string
	cidr              netip.Prefix
}

// notACIDR follows the name of a field that is there but malformed.
const notACIDR = " (not a CIDR)"

func collectSubnets(snap asset.Snapshot) []subnet {
	var out []subnet
	for _, a := range snap.Assets {
		if !a.IsType(subnetType()) {
			continue
		}
		net, _ := a.Properties["network"].(map[string]any)
		id, _ := net["subnet_id"].(string)
		vpcID, _ := net["vpc_id"].(string)
		s := subnet{id: cmp.Or(id, string(a.ID)), vpcID: vpcID}
		block, _ := net["cidr_block"].(string)
		var err error
		if s.cidr, err = netip.ParsePrefix(block); err != nil {
			s.unread = "network.cidr_block"
			if net["cidr_block"] != nil {
				s.unread += notACIDR
			}
		}
		out = append(out, s)
	}
	return out
}

func enrichSGCoverage(a asset.Asset, subnets []subnet) asset.Asset {
	net, _ := a.Properties["network"].(map[string]any)
	vpcID, _ := net["vpc_id"].(string)
	sg, _ := net["security_group"].(map[string]any)
	if vpcID == "" || sg == nil {
		return a
	}
	rules, ok := readRules(sg, "security_group", "ingress_rules", readSGRule)
	if !ok {
		return a
	}
	var unread []string
	var inVPC []netip.Prefix
	for _, s := range subnets {
		switch {
		case s.vpcID == vpcID && s.unread == "":
			inVPC = append(inVPC, s.cidr)
		case s.vpcID == vpcID:
			unread = append(unread, unreadOf(s.unread, s.id))
		case s.vpcID == "" && (s.unread != "" || !anyCIDRContains(rules.allowed, s.cidr)):
			// It may be in this VPC.
			unread = append(unread, unreadOf("network.vpc_id", s.id))
		}
	}
	if len(inVPC) == 0 && len(unread) == 0 && len(rules.unread) == 0 {
		return a
	}
	return withCoverage(a, "security_group", "covers_all_vpc_subnets", rules, inVPC, unread)
}

func enrichNACLCoverage(a asset.Asset, subnets []subnet) asset.Asset {
	net, _ := a.Properties["network"].(map[string]any)
	nacl, _ := net["nacl"].(map[string]any)
	if nacl == nil {
		return a
	}
	ids, _ := nacl["associated_subnet_ids"].([]any)
	if len(ids) == 0 {
		return a
	}
	rules, ok := readRules(nacl, "nacl", "inbound_rules", readNACLRule)
	if !ok {
		return a
	}
	var unread []string
	var associated []netip.Prefix
	for i, raw := range ids {
		id, _ := raw.(string)
		if id == "" {
			unread = append(unread, fmt.Sprintf("network.nacl.associated_subnet_ids[%d]", i))
			continue
		}
		s := subnet{unread: "network.cidr_block"}
		if at := slices.IndexFunc(subnets, func(s subnet) bool { return s.id == id }); at >= 0 {
			s = subnets[at]
		}
		if s.unread != "" {
			unread = append(unread, unreadOf(s.unread, id))
			continue
		}
		associated = append(associated, s.cidr)
	}
	return withCoverage(a, "nacl", "covers_all_associated_subnets", rules, associated, unread)
}

// unreadOf names a field of another asset than the one that is checked.
func unreadOf(field, assetID string) string { return field + predicate.OfAsset + assetID }

// withCoverage adds cidr_coverage to network.<group>. A subnet is uncovered only
// when no rule covers it and no unread rule could; one such subnet decides,
// whatever else couldn't be read. Without one, anything unread leaves the
// coverage out, and the field "unread" says what it was.
func withCoverage(a asset.Asset, group, covers string, rules ruleSet, subnets []netip.Prefix, unread []string) asset.Asset {
	uncovered := 0
	listsNeeded := false
	for _, s := range subnets {
		switch {
		case anyCIDRContains(rules.allowed, s):
		case slices.ContainsFunc(rules.unread, func(r unreadRule) bool { return r.couldCover(s) }):
		case len(rules.allowed) > 0 && len(rules.prefixLists) > 0:
			listsNeeded = true
		default:
			uncovered++
		}
	}
	all := make([]string, 0, len(rules.unread)+len(unread))
	for _, r := range rules.unread {
		all = append(all, r.path)
	}
	if listsNeeded {
		all = append(all, rules.prefixLists...)
	}
	all = append(all, unread...)
	if len(rules.allowed) == 0 && len(all) == 0 {
		return a // no internal CIDR rules
	}
	coverage := map[string]any{}
	if len(rules.allowed) > 0 {
		coverage["has_cidr_rules"] = true
	}
	if len(all) > 0 && (uncovered == 0 || len(rules.allowed) == 0) {
		coverage["unread"] = toAnySlice(all)
	} else {
		coverage[covers] = uncovered == 0
		coverage["uncovered_subnet_count"] = float64(uncovered)
	}
	a.Properties = cloneStringAnyMap(a.Properties)
	childMap(childMap(a.Properties, "network"), group)["cidr_coverage"] = coverage
	return a
}

// ruleSet is what the rules of one asset say about internal CIDRs.
type ruleSet struct {
	allowed     []netip.Prefix
	unread      []unreadRule
	prefixLists []string // paths of prefix lists: a snapshot doesn't say what is in them
}

// unreadRule is a rule that couldn't be read. only, when known, are the CIDRs
// that it would allow; nil means any.
type unreadRule struct {
	path string
	only []netip.Prefix
}

func (r unreadRule) couldCover(s netip.Prefix) bool {
	return r.only == nil || anyCIDRContains(r.only, s)
}

// ruleRead is one rule: its CIDRs, and the field that couldn't be read. maybe
// means that the CIDRs count only if that field says so.
type ruleRead struct {
	cidrs  []any
	unread string
	maybe  bool
}

// readRules reads the rules at from[key]. ok is false when there are none, or
// when only the collector's own coverage is there.
func readRules(from map[string]any, group, key string, read func(rule map[string]any) ruleRead) (set ruleSet, ok bool) {
	path := "network." + group + "." + key
	rules, isList := from[key].([]any)
	if !isList {
		_, collected := from["cidr_coverage"]
		set.unread = []unreadRule{{path: path}}
		return set, !collected
	}
	for i, r := range rules {
		at := fmt.Sprintf("%s[%d]", path, i)
		rule, isRule := r.(map[string]any)
		if !isRule {
			set.unread = append(set.unread, unreadRule{path: at})
			continue
		}
		got := read(rule)
		internal, malformed := internalCIDRs(got.cidrs)
		u := unreadRule{path: at + "." + got.unread}
		switch {
		case malformed:
			u.path = at + "." + cidrField(rule) + notACIDR
		case got.maybe && got.cidrs != nil:
			u.only = append([]netip.Prefix{}, internal...)
		}
		if got.unread != "" || malformed {
			set.unread = append(set.unread, u)
		}
		if !got.maybe {
			set.allowed = append(set.allowed, internal...)
		}
		if lists, _ := rule["prefix_list_ids"].([]any); len(lists) > 0 {
			set.prefixLists = append(set.prefixLists, at+".prefix_list_ids")
		}
	}
	return set, len(rules) > 0
}

// internalCIDRs returns the internal ones among cidrs, and whether one of them
// isn't a CIDR.
func internalCIDRs(cidrs []any) (internal []netip.Prefix, malformed bool) {
	for _, c := range cidrs {
		s, _ := c.(string)
		if s == "0.0.0.0/0" || s == "::/0" {
			continue
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			malformed = true
			continue
		}
		if isInternalCIDR(pfx) {
			internal = append(internal, pfx)
		}
	}
	return internal, malformed
}

// cidrField is the field that holds the CIDRs of the rule.
func cidrField(rule map[string]any) string {
	if _, ok := rule["cidr_block"]; ok {
		return "cidr_block"
	}
	return "cidr_blocks"
}

// readSGRule reads an ingress rule. A rule can name another source than CIDRs;
// one that names none couldn't be read.
func readSGRule(rule map[string]any) ruleRead {
	if cidrs, ok := rule["cidr_blocks"].([]any); ok {
		return ruleRead{cidrs: cidrs}
	}
	for _, other := range []string{"ipv6_cidr_blocks", "prefix_list_ids", "security_groups", "self", "source", "source_security_group_id"} {
		if rule[other] != nil {
			return ruleRead{}
		}
	}
	return ruleRead{unread: "cidr_blocks"}
}

// readNACLRule reads an allow rule. A deny rule allows nothing.
func readNACLRule(rule map[string]any) ruleRead {
	action, _ := rule["action"].(string)
	var cidrs []any
	if rule["cidr_block"] != nil {
		cidrs = []any{rule["cidr_block"]}
	}
	switch {
	case strings.EqualFold(action, "deny"):
		return ruleRead{}
	case !strings.EqualFold(action, "allow"):
		return ruleRead{cidrs: cidrs, unread: "action", maybe: true}
	case cidrs != nil || rule["ipv6_cidr_block"] != nil:
		return ruleRead{cidrs: cidrs}
	}
	return ruleRead{unread: "cidr_block"}
}

// anyCIDRContains reports whether any CIDR in the list fully contains
// the target prefix.
func anyCIDRContains(cidrs []netip.Prefix, target netip.Prefix) bool {
	for _, c := range cidrs {
		if prefixContains(c, target) {
			return true
		}
	}
	return false
}

// prefixContains reports whether supernet fully contains subnet.
// A /16 contains a /24 within it, but not vice versa.
func prefixContains(supernet, subnet netip.Prefix) bool {
	if supernet.Bits() > subnet.Bits() {
		return false
	}
	return supernet.Contains(subnet.Addr()) &&
		supernet.Contains(lastAddr(subnet))
}

// lastAddr returns the last (broadcast) address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	addr := p.Addr()
	raw := addr.As16()
	bits := p.Bits()
	if addr.Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		byteIdx := i / 8
		if byteIdx < len(raw) {
			raw[byteIdx] |= 1 << (7 - (i % 8))
		}
	}
	result := netip.AddrFrom16(raw)
	if addr.Is4() {
		return result.Unmap()
	}
	return result
}

var rfc1918 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func isInternalCIDR(p netip.Prefix) bool {
	for _, r := range rfc1918 {
		if prefixContains(r, p) {
			return true
		}
	}
	return false
}
