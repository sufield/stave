package main

import (
	"database/sql"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

type jsonObject = map[string]any

const (
	userARN = "arn:aws:iam::000000000000:user/"
	roleARN = "arn:aws:iam::000000000000:role/"
)

func with(s jsonObject, key string, value any, without ...string) jsonObject {
	out := maps.Clone(s)
	for _, k := range without {
		delete(out, k)
	}
	out[key] = value
	return out
}

func deny(action, resource any) jsonObject {
	return jsonObject{"Effect": "Deny", "Action": action, "Resource": resource}
}

// mutations replace the first statement, s; x is its first action. Never change
// a count to make the gate pass.
var mutations = []struct {
	name                    string
	change                  func(s jsonObject, x string) []jsonObject
	possible, possibleKnown int
	certain, certainKnown   int
}{
	{"deny_exact", func(s jsonObject, x string) []jsonObject { return []jsonObject{s, deny(x, "*")} }, 6, 2, 6, 2},
	{"deny_upper", func(s jsonObject, x string) []jsonObject { return []jsonObject{s, deny(strings.ToUpper(x), "*")} }, 6, 2, 6, 2},
	{"deny_question", func(s jsonObject, x string) []jsonObject { return []jsonObject{s, deny(x[:len(x)-1]+"?", "*")} }, 6, 2, 6, 2},
	{"deny_narrow", func(s jsonObject, x string) []jsonObject { return []jsonObject{s, deny(x, userARN+"nobody")} }, 57, 30, 57, 30},
	{"deny_all_users", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{s, deny(x, []string{userARN + "*", roleARN + "*"})}
	}, 35, 18, 35, 18},
	{"deny_notresource", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{s, with(deny(x, nil), "NotResource", userARN+"keep", "Resource")}
	}, 6, 2, 6, 2},
	{"deny_notaction", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{s, with(deny(nil, "*"), "NotAction", "s3:*", "Action")}
	}, 0, 0, 0, 0},
	{"deny_mfa", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{s, with(deny(x, "*"), "Condition", jsonObject{"BoolIfExists": jsonObject{"aws:MultiFactorAuthPresent": "false"}})}
	}, 57, 30, 6, 2},
	{"allow_mfa", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{with(s, "Condition", jsonObject{"Bool": jsonObject{"aws:MultiFactorAuthPresent": "true"}})}
	}, 57, 30, 0, 0},
	{"allow_notresource", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{with(s, "NotResource", userARN+"keep", "Resource")}
	}, 57, 30, 57, 30},
	{"allow_self", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{with(s, "Resource", userARN+"${aws:username}")}
	}, 2, 2, 2, 2},
	{"allow_one_user", func(s jsonObject, x string) []jsonObject {
		return []jsonObject{with(s, "Resource", userARN+"emulator")}
	}, 6, 3, 6, 3},
	{"allow_one_role", func(s jsonObject, x string) []jsonObject { return []jsonObject{with(s, "Resource", roleARN+"*-role")} }, 6, 3, 6, 3},
	{"service_wild", func(s jsonObject, x string) []jsonObject {
		var all []string
		for _, a := range actionsOf(s) {
			service, _, _ := strings.Cut(a, ":")
			all = append(all, service+":*")
		}
		return []jsonObject{with(s, "Action", all)}
	}, 459, 30, 459, 30},
}

func actionsOf(s jsonObject) []string {
	if one, ok := s["Action"].(string); ok {
		return []string{one}
	}
	var out []string
	for _, a := range s["Action"].([]any) {
		out = append(out, a.(string))
	}
	return out
}

// firstPolicy reads the first policy attached to a user.
func firstPolicy(t *testing.T, lab, user string) (arn string, doc jsonObject) {
	t.Helper()
	file, err := filepath.Abs(testdata + "labs/" + lab + ".db")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", "file:"+file+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var text string
	if err := db.QueryRow(`SELECT p.arn, p.policy FROM iam_user u JOIN iam_policy p ON p.arn = u.attached_policy_arns ->> 0
		WHERE u.name = ?`, user).Scan(&arn, &text); err != nil {
		t.Fatalf("%s: the first policy of %s: %v", lab, user, err)
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	return arn, doc
}

func TestMutants(t *testing.T) {
	var known []answer
	readJSON(t, "expected.json", &known)
	known = slices.DeleteFunc(known, func(k answer) bool { return k.Lab == "AssumeRole" })
	type count struct{ possible, possibleKnown, certain, certainKnown int }
	counts := map[string]*count{}
	perLab := map[string][]string{}
	var mu sync.Mutex
	agreed := 0
	t.Run("engines", func(t *testing.T) {
		for _, m := range mutations {
			counts[m.name] = &count{}
			for _, k := range known {
				t.Run(m.name+"/"+k.Lab, func(t *testing.T) {
					t.Parallel()
					arn, doc := firstPolicy(t, k.Lab, k.Principal)
					statements := doc["Statement"].([]any)
					s := statements[0].(jsonObject)
					var changed []any
					for _, c := range m.change(s, actionsOf(s)[0]) {
						changed = append(changed, c)
					}
					doc["Statement"] = append(changed, statements[1:]...)
					text, err := json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
					possible, certain := findingsOf(t, copyLab(t, k.Lab, setPolicy, string(text), arn))
					finding := userARN + k.Principal + " " + k.Control
					mu.Lock()
					defer mu.Unlock()
					agreed++
					c := counts[m.name]
					c.possible += len(possible)
					c.certain += len(certain)
					if slices.Contains(possible, finding) {
						c.possibleKnown++
					}
					if slices.Contains(certain, finding) {
						c.certainKnown++
					}
					for _, f := range possible {
						perLab[m.name] = append(perLab[m.name], k.Lab+" "+f)
					}
				})
			}
		}
	})
	report.mutants = agreed
	if want := len(mutations) * len(known); agreed != want || want != 420 {
		t.Errorf("%d mutants on which the engines agree, want 420", agreed)
	}
	for _, m := range mutations {
		got, want := *counts[m.name], count{m.possible, m.possibleKnown, m.certain, m.certainKnown}
		t.Logf("%-18s possible %3d, %2d  certain %3d, %2d", m.name, got.possible, got.possibleKnown, got.certain, got.certainKnown)
		if got != want {
			slices.Sort(perLab[m.name])
			t.Errorf("%s: got %+v, want %+v\n%s", m.name, got, want, strings.Join(perLab[m.name], "\n"))
		}
	}
}

// extraCases are for the code that all three engines share.
func extraCases() []changed {
	const (
		role   = roleARN + "privesc3-CreateEC2WithExistingInstanceProfile-role"
		policy = "arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile"
	)
	pass := document(`{"Effect":"Allow","Action":"iam:PassRole","Resource":"` + role + `"},{"Effect":"Allow","Action":"ec2:RunInstances","Resource":"*"}`)
	trusts := append(slices.Clone(setPolicy), `UPDATE iam_role SET assume_role_policy = ?3 WHERE arn = ?4`)
	service := func(name string) string {
		return document(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"` + name + `"}}`)
	}
	return []changed{
		{"admin_bounded", "boundary-allows", setPolicy, []any{document(allowAll), "arn:aws:iam::000000000000:policy/boundary-allows-keys"}, 1, 1},
		{"pass_named_ec2", "privesc3", trusts, []any{pass, policy, service("ec2.amazonaws.com"), role}, 2, 2},
		{"pass_named_lambda", "privesc3", trusts, []any{pass, policy, service("lambda.amazonaws.com"), role}, 0, 0},
	}
}

// brokenRules are the values of broken, and what must notice each.
var brokenRules = []struct {
	name    string
	noticed []string
}{
	{"deny", []string{"fp1"}},
	{"conditions", []string{"fp5"}},
	{"resource", []string{"fp4"}},
	{"notaction", []string{"fn4"}},
	{"boundary", []string{"boundary-blocks", "boundary-trust-role"}},
	{"versions", []string{"privesc2-narrow"}},
	{"admin deny", []string{"admin: A, Deny s3:DeleteBucket"}},
	{"admin boundary", []string{"admin_bounded"}},
	{"trust deny", []string{"trust: Deny everyone"}},
	{"service: every", []string{"pass_named_lambda"}},
	{"service: none", []string{"pass_named_ec2"}},
}

func TestBrokenRules(t *testing.T) {
	data, err := os.ReadFile("testdata/stave_findings.txt")
	if err != nil {
		t.Fatal(err)
	}
	stave := map[string][]string{}
	for line := range strings.Lines(string(data)) {
		lab, finding, _ := strings.Cut(strings.TrimSpace(line), " ")
		stave[lab] = append(stave[lab], finding)
	}
	var known []answer
	readJSON(t, "expected.json", &known)
	files, _ := filepath.Glob(testdata + "labs/*.db")
	defer func() { broken = "" }()
	for _, b := range brokenRules {
		broken = b.name // no other test runs now: every parallel one is in a group that has ended
		var mu sync.Mutex
		var noticed []string
		ok := t.Run(b.name, func(t *testing.T) {
			notice := func(name string) {
				mu.Lock()
				defer mu.Unlock()
				noticed = append(noticed, name)
			}
			for _, file := range files {
				lab := strings.TrimSuffix(filepath.Base(file), ".db")
				t.Run(lab, func(t *testing.T) {
					t.Parallel()
					possible, certain := findingsOf(t, file)
					want := slices.Sorted(slices.Values(stave[lab]))
					if !slices.Equal(possible, want) || !slices.Equal(certain, want) {
						notice(lab)
					}
				})
			}
			for _, c := range slices.Concat(adminCases(), trustCases(), extraCases()) {
				t.Run(c.name, func(t *testing.T) {
					t.Parallel()
					possible, certain := findingsOf(t, copyLab(t, c.lab, c.queries, c.args...))
					if len(possible) != c.possible || len(certain) != c.certain {
						notice(c.name)
					}
				})
			}
		})
		slices.Sort(noticed)
		t.Logf("%-15s noticed by %s", b.name, strings.Join(noticed, "; "))
		for _, want := range b.noticed {
			if !slices.Contains(noticed, want) {
				t.Errorf("%s: not noticed by %s", b.name, want)
				ok = false
			}
		}
		for _, k := range known {
			if slices.Contains(noticed, k.Lab) {
				t.Errorf("%s: noticed by the lab %s, which is not expected", b.name, k.Lab)
			}
		}
		if ok {
			report.broken++
		}
	}
}

// Two roles that trust each other and have no policies.
func TestCycle(t *testing.T) {
	role := func(name, trusts string) Principal {
		trust, err := parseTrust(name, document(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+roleARN+trusts+`"}}`), testNow)
		if err != nil {
			t.Fatal(err)
		}
		return Principal{ARN: roleARN + name, Name: name, Kind: "role", Trust: trust}
	}
	d, err := decide(&Snapshot{Account: "000000000000", Principals: []Principal{role("ra", "rb"), role("rb", "ra")}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{roleARN + "ra CTL.IAM.ESCALATE.ASSUMEROLE.001", roleARN + "rb CTL.IAM.ESCALATE.ASSUMEROLE.001"}
	for name, p := range map[string]*pass{"possible": d.possible, "certain": d.certain} {
		if !slices.Equal(p.findings, want) || len(p.paths) != 0 || len(p.undecided) != 0 {
			t.Errorf("%s: findings %q, paths %v, undecided %v", name, p.findings, p.paths, p.undecided)
		}
	}
}
