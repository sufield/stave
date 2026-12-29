package main

import (
	_ "embed"
	json "encoding/json/v2"
	"fmt"
	"strings"
)

//go:embed encoding/questions.json
var questionsJSON []byte

// Question is one way to use a control: it is open if every action is allowed
// on one of the targets.
type Question struct {
	Control string   `json:"control"`
	Actions []string `json:"actions"`
	Target  string   `json:"target"`
	Service string   `json:"service"` // for service_role: who must be able to use the role
}

var questions = readQuestions()

func readQuestions() []Question {
	var qs []Question
	if err := json.Unmarshal(questionsJSON, &qs, json.RejectUnknownMembers(true)); err != nil {
		panic(fmt.Sprintf("encoding/questions.json: %v", err))
	}
	for _, q := range qs {
		for i, a := range q.Actions {
			q.Actions[i] = strings.ToLower(a)
		}
	}
	return qs
}

const madeUpName = "zz-stave-probe-zz"

func isMadeUp(target string) bool { return strings.HasSuffix(target, madeUpName) }

func (s *Snapshot) madeUp(kind string) string {
	return "arn:aws:iam::" + s.Account + ":" + kind + "/" + madeUpName
}

// probe is the made-up resource that an action other than iam: is checked on.
func (s *Snapshot) probe(action string) string {
	service, _, _ := strings.Cut(action, ":")
	if service == "ssm" || service == "ec2-instance-connect" {
		service = "ec2" // both act on instances
	}
	return "arn:aws:" + service + ":us-east-1:" + s.Account + ":" + madeUpName
}

// onTarget: an iam: action is checked on the target, any other on its probe.
func onTarget(action string) bool { return strings.HasPrefix(action, "iam:") }

// targets lists what the question's actions could be used on. ASSUMEROLE is
// not here: its targets come from trust policies, see trustedAs.
func (s *Snapshot) targets(p Principal, q Question, certain bool) []string {
	var out []string
	switch q.Target {
	case "own_user":
		if p.Kind == "user" {
			out = append(out, p.ARN)
		}
	case "own_group":
		out = append(out, p.Groups...)
	case "own_policy":
		out = append(out, p.Policies...)
	case "own_policy_versions":
		for _, arn := range p.Policies {
			if s.Switchable[arn] {
				out = append(out, arn)
			}
		}
	case "role", "service_role":
		for _, r := range s.Principals {
			if r.Kind == "role" && (q.Target == "role" || r.admits(q.Service, certain)) {
				out = append(out, r.ARN)
			}
		}
		out = append(out, s.madeUp("role"))
	case "group":
		if p.Kind == "user" {
			out = append(append(out, s.Groups...), s.madeUp("group"))
		}
	case "service_resource":
		out = append(out, s.probe(q.Actions[0]))
	case "other_user":
		for _, u := range s.Principals {
			if u.Kind == "user" && u.ARN != p.ARN {
				out = append(out, u.ARN)
			}
		}
		out = append(out, s.madeUp("user"))
	default:
		panic("encoding/questions.json: unknown target kind " + q.Target)
	}
	return out
}
