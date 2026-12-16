package main

// Real-World Pattern 3 case study from "Exploiting AWS IAM
// permissions for total cloud compromise: a real world
// example" (Security Shenanigans, October 2020).
//
// The writeup proves the iam:PassRole + ec2:RunInstances
// compound is *necessary but not sufficient*. The successful
// escalation also required:
//
//   1. A discoverable admin-equivalent role (iam:ListRoles
//      or iam:GetRole on the target).
//   2. That role trusting ec2.amazonaws.com.
//   3. A security group with egress to the attacker (for the
//      reverse-shell user-data to reach back).
//   4. A subnet in the same VPC as the security group.
//   5. An AMI the attacker can launch (ec2:DescribeImages).
//
// Tools that report "Confirmed — privilege escalation
// possible" on PassRole + RunInstances alone — Rhino's own
// aws_escalate.py among them — produce false positives
// whenever the network configuration disallows reverse-shell
// callback. The Bybit / Safe{WALLET} extension shows the dual
// false-negative on the prefix-wildcard side; this extension
// shows the false-positive side: a script reports "exploitable"
// but the compound is UNSAT.
//
// The query encodes the full conjunction: sat iff every
// constraint is independently satisfied; unsat iff any one
// fails.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sufield/stave/examples/lib/smtemit"
)

type securityGroup struct {
	groupID   string
	name      string
	vpcID     string
	hasEgress bool
}

type subnet struct {
	subnetID string
	vpcID    string
}

type realWorldFixture struct {
	allow          []statement
	deny           []statement
	adminRoles     []adminRole
	securityGroups []securityGroup
	subnets        []subnet
}

func runRealWorldProof(d *smtemit.Doc, snapshotsDir, label string) bool {
	f, err := loadRealWorldFixture(snapshotsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] load: %v\n", label, err)
		return false
	}

	d.Echo("")
	d.Echo("====================================================================")
	d.Echo("== %s", label)
	d.Echo("====================================================================")
	d.Echo("  policy statements: %d allow, %d deny", len(f.allow), len(f.deny))
	d.Echo("  admin roles:       %d", len(f.adminRoles))
	for _, r := range f.adminRoles {
		d.Echo("    - %s   trusts=%v   admin=%v", r.arn, r.trustedServices, r.isAdmin)
	}
	d.Echo("  security groups:   %d", len(f.securityGroups))
	for _, sg := range f.securityGroups {
		d.Echo("    - %s (%s)   vpc=%s   egress=%v", sg.groupID, sg.name, sg.vpcID, sg.hasEgress)
	}
	d.Echo("  subnets:           %d", len(f.subnets))
	for _, s := range f.subnets {
		d.Echo("    - %s   vpc=%s", s.subnetID, s.vpcID)
	}

	writeCompound(d, "Default SG only (no egress)", "with default security group (no egress)",
		compoundFor(f, "sg-f73b339e", true))
	writeCompound(d, "Hadoop SG (full egress)", "with hadoop security group (egress allowed)",
		compoundFor(f, "sg-42csce3f", true))
	// Without discovery: same compound with the hadoop SG, so the
	// SG and subnet clauses pass, but pretend the user has neither
	// ListRoles nor GetRole. Shows the false positive an
	// action-list checker produces when it ignores the
	// discoverability constraint.
	writeCompound(d, "Without iam:ListRoles (no role discovery)",
		"PassRole on Resource:* is useless without knowing which role to pass — script checkers miss this",
		compoundFor(f, "sg-42csce3f", false))
	return true
}

// compound holds the six clauses of the full conjunction:
//
//	passrole ∧ run_instances ∧ can_discover_role ∧
//	role_is_admin ∧ role_trusts_ec2 ∧
//	exists_egress_sg(sgID) ∧ exists_valid_subnet
//
// Each clause is a constant Bool derived from the fixture.
type compound struct {
	passrole, runInstances, canDiscover, roleAdminTrustsEC2, hasEgressSG, hasValidSubnet bool
	target                                                                               string
}

// compoundFor derives the clauses for the security group sgID.
// discovery=false strips role discovery from the query's view.
func compoundFor(f realWorldFixture, sgID string, discovery bool) compound {
	fx := fixture{allow: f.allow, deny: f.deny}
	c := compound{
		passrole:     actionEffectivelyAllowed("iam:PassRole", fx),
		runInstances: actionEffectivelyAllowed("ec2:RunInstances", fx),
		// Discovery: ListRoles OR GetRole.
		canDiscover: discovery && (actionEffectivelyAllowed("iam:ListRoles", fx) || actionEffectivelyAllowed("iam:GetRole", fx)),
		target:      "(no target)",
	}

	// Target role exists, is admin, trusts ec2.
	for _, r := range f.adminRoles {
		if r.isAdmin && slices.Contains(r.trustedServices, "ec2.amazonaws.com") {
			c.roleAdminTrustsEC2 = true
			c.target = r.arn
			break
		}
	}

	// Egress SG named by sgID exists and has egress.
	var sg *securityGroup
	for i := range f.securityGroups {
		if f.securityGroups[i].groupID == sgID {
			sg = &f.securityGroups[i]
			break
		}
	}
	c.hasEgressSG = sg != nil && sg.hasEgress && actionEffectivelyAllowed("ec2:DescribeSecurityGroups", fx)

	// Valid subnet in same VPC as SG.
	if sg != nil && actionEffectivelyAllowed("ec2:DescribeSubnets", fx) {
		for _, s := range f.subnets {
			if s.vpcID == sg.vpcID {
				c.hasValidSubnet = true
				break
			}
		}
	}
	c.target += " via sg=" + sgID
	return c
}

func writeCompound(d *smtemit.Doc, title, note string, c compound) {
	clauses := []struct {
		name  string
		value bool
	}{
		{"passrole", c.passrole},
		{"run_instances", c.runInstances},
		{"can_discover_role", c.canDiscover},
		{"admin_role_trusts_ec2", c.roleAdminTrustsEC2},
		{"egress_sg", c.hasEgressSG},
		{"valid_subnet", c.hasValidSubnet},
	}
	decls := make([]string, 0, len(clauses))
	asserts := make([]string, 0, 2*len(clauses))
	d.Echo("")
	d.Echo("--- %s ---", title)
	for _, cl := range clauses {
		decls = append(decls, smtemit.BoolDecl(cl.name))
		asserts = append(asserts, smtemit.Eq(cl.name, smtemit.Bool(cl.value)), cl.name)
		d.Echo("  %-22s %v", cl.name+":", cl.value)
	}
	d.Echo("  target:  PassRole→%s", c.target)
	d.Echo("  note:    %s", note)
	d.Check("  verdict", "full compound satisfied", "a clause above is false, so the escalation fails", decls, asserts...)
}

func loadRealWorldFixture(snapshotsDir string) (realWorldFixture, error) {
	var f realWorldFixture
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		return f, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name())
	}
	slices.Sort(names)

	seen := map[string]struct{}{}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(snapshotsDir, name))
		if err != nil {
			return f, err
		}
		var snap struct {
			Assets []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Properties struct {
					Identity struct {
						TrustedServices   []string `json:"trusted_services"`
						IsAdminEquivalent bool     `json:"is_admin_equivalent"`
						Policies          struct {
							AttachedPolicies []struct {
								Name       string      `json:"name"`
								Statements []statement `json:"statements"`
							} `json:"attached_policies"`
						} `json:"policies"`
					} `json:"identity"`
					SecurityGroup struct {
						GroupID     string `json:"group_id"`
						GroupName   string `json:"group_name"`
						VPCID       string `json:"vpc_id"`
						EgressRules []struct {
							Protocol string `json:"protocol"`
						} `json:"egress_rules"`
					} `json:"security_group"`
					Subnet struct {
						SubnetID string `json:"subnet_id"`
						VPCID    string `json:"vpc_id"`
					} `json:"subnet"`
				} `json:"properties"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return f, err
		}

		for _, a := range snap.Assets {
			if _, ok := seen[a.ID]; ok {
				continue
			}
			seen[a.ID] = struct{}{}
			switch a.Type {
			case "aws_iam_user":
				if a.ID != userARN {
					continue
				}
				for _, p := range a.Properties.Identity.Policies.AttachedPolicies {
					for _, st := range p.Statements {
						switch strings.ToUpper(st.Effect) {
						case "ALLOW":
							f.allow = append(f.allow, st)
						case "DENY":
							f.deny = append(f.deny, st)
						}
					}
				}
			case "aws_iam_role":
				f.adminRoles = append(f.adminRoles, adminRole{
					arn:             a.ID,
					trustedServices: a.Properties.Identity.TrustedServices,
					isAdmin:         a.Properties.Identity.IsAdminEquivalent,
				})
			case "aws_ec2_security_group":
				f.securityGroups = append(f.securityGroups, securityGroup{
					groupID:   a.Properties.SecurityGroup.GroupID,
					name:      a.Properties.SecurityGroup.GroupName,
					vpcID:     a.Properties.SecurityGroup.VPCID,
					hasEgress: len(a.Properties.SecurityGroup.EgressRules) > 0,
				})
			case "aws_ec2_subnet":
				f.subnets = append(f.subnets, subnet{
					subnetID: a.Properties.Subnet.SubnetID,
					vpcID:    a.Properties.Subnet.VPCID,
				})
			}
		}
	}
	return f, nil
}
