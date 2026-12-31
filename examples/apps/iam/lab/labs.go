package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/sufield/stave/pkg/stave"
)

// Lab is one lab and what must be found in it: each of Controls on each of
// Principals, what its Target adds, and nothing else. The first of both is the
// problem it is about.
type Lab struct {
	Number      int    // Bishop Fox's privesc number; 22 to 31 for the labs without one; 0 for OwnDeny and NewTargets
	Name        string // Terraform file name without .tf
	Kind        string
	Description string
	Principals  []string // user/<name> or role/<name>
	Controls    []string
	// SecondVersion is a policy document added to the lab's policy as a
	// non-default version, the step Terraform cannot do (privesc2).
	SecondVersion string
	// Target is what is added to a lab whose user has nothing to gain without it:
	// "group" adds stronger-group.tf, an admin group; "user" adds usable-role.tf, a
	// role without permissions that the user can assume, and can make an admin, so
	// ASSUMEROLE must be found on the user too; and a service adds stronger-role.tf,
	// an admin role that this service can use.
	Target string
}

const (
	changePolicy = "Change a policy"
	takeUser     = "Take over another user"
	passRole     = "Pass a role to a service"
	takeResource = "Take over an existing resource"
	assumeRole   = "Assume a role"

	ctl = "CTL.IAM.ESCALATE."
)

// both is the user and the role of a lab, which have the same policy.
func both(name string) []string { return []string{"user/" + name + "-user", "role/" + name + "-role"} }

// user is only the user: its role has the policy too, but that path needs a
// user, who changes their own policies or group.
func user(name string) []string { return both(name)[:1] }

// one is a lab's control. limitless is its two controls: the permission, and
// that no condition limits which policy it adds.
func one(control string) []string       { return []string{ctl + control + ".001"} }
func limitless(control string) []string { return append(one(control), one(control+".NOCONDITION")...) }

// allLabs is Bishop Fox's 31 IAM Vulnerable labs, ordered by number. Their
// Terraform files are in scenarios/, unchanged (MIT, see scenarios/LICENSE).
var allLabs = []Lab{
	{1, "privesc1-CreateNewPolicyVersion", changePolicy, "write a new version of your own policy", both("privesc1-CreateNewPolicyVersion"), one("CREATEPOLICYVERSION"), "", ""},
	{2, "privesc2-SetExistingDefaultPolicyVersion", changePolicy, "switch your policy back to a version that allowed more", both("privesc2-SetExistingDefaultPolicyVersion"), one("CREATEPOLICYVERSION"),
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`, ""},
	{3, "privesc3-CreateEC2WithExistingIP", passRole, "start a server that runs as a stronger role", both("privesc3-CreateEC2WithExistingInstanceProfile"), one("PASSROLE.RUNINSTANCES"), "", "ec2.amazonaws.com"},
	{4, "privesc4-CreateAccessKey", takeUser, "create an access key for another user", both("privesc4-CreateAccessKey"), one("CREATEACCESSKEY"), "", ""},
	{5, "privesc5-CreateLoginProfile", takeUser, "set a first console password for another user", both("privesc5-CreateLoginProfile"), one("CREATELOGINPROFILE"), "", ""},
	{6, "privesc6-UpdateLoginProfile", takeUser, "reset another user's console password", both("privesc6-UpdateLoginProfile"), one("UPDATELOGINPROFILE"), "", ""},
	{7, "privesc7-AttachUserPolicy", changePolicy, "attach the admin policy to yourself", user("privesc7-AttachUserPolicy"), limitless("ATTACHUSERPOLICY"), "", ""},
	{8, "privesc8-AttachGroupPolicy", changePolicy, "attach the admin policy to a group you are in", user("privesc8-AttachGroupPolicy"), limitless("ATTACHGROUPPOLICY"), "", ""},
	{9, "privesc9-AttachRolePolicy", changePolicy, "attach the admin policy to a role", both("privesc9-AttachRolePolicy"), limitless("ATTACHROLEPOLICY"), "", "user"},
	{10, "privesc10-PutUserPolicy", changePolicy, "write an inline policy on yourself", user("privesc10-PutUserPolicy"), limitless("PUTUSERPOLICY"), "", ""},
	{11, "privesc11-PutGroupPolicy", changePolicy, "write an inline policy on a group you are in", user("privesc11-PutGroupPolicy"), limitless("PUTGROUPPOLICY"), "", ""},
	{12, "privesc12-PutRolePolicy", changePolicy, "write an inline policy on a role", both("privesc12-PutRolePolicy"), limitless("PUTROLEPOLICY"), "", "user"},
	{13, "privesc13-AddUserToGroup", changePolicy, "add yourself to a stronger group and get its policies", user("privesc13-AddUserToGroup"), one("ADDUSERTOGROUP"), "", "group"},
	{14, "privesc14-UpdatingAssumeRolePolicy", assumeRole, "change who may assume a role, then assume it", both("privesc14-UpdatingAssumeRolePolicy"), one("UPDATETRUST"), "", "ec2.amazonaws.com"},
	{15, "privesc15-PassExistingRoleToNewLambdaThenInvoke", passRole, "create a function that runs as a stronger role, and call it", both("privesc15-PassExistingRoleToNewLambdaThenInvoke"), one("PASSROLE.CREATEFUNCTION"), "", "lambda.amazonaws.com"},
	{16, "privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo", passRole, "create a function that runs as a stronger role, and trigger it from a table", both("privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo"), one("PASSROLE.CREATEFUNCTION"), "", "lambda.amazonaws.com"},
	{17, "privesc17-EditExistingLambdaFunctionWithRole", takeResource, "replace the code of an existing function", both("privesc17-EditExistingLambdaFunctionWithRole"), one("EDITLAMBDA"), "", ""},
	{18, "privesc18-PassExistingRoleToNewGlueDevEndpoint", passRole, "create a Glue endpoint that runs as a stronger role", both("privesc18-PassExistingRoleToNewGlueDevEndpoint"), one("PASSROLE.CREATEDEVENDPOINT"), "", "glue.amazonaws.com"},
	{19, "privesc19-UpdateExistingGlueDevEndpoint", takeResource, "add your SSH key to an existing Glue endpoint", both("privesc19-UpdateExistingGlueDevEndpoint"), one("UPDATEDEVENDPOINT"), "", ""},
	{20, "privesc20-PassExistingRoleToCloudFormation", passRole, "create a CloudFormation stack that runs as a stronger role", both("privesc20-PassExistingRoleToCloudFormation"), one("PASSROLE.CREATESTACK"), "", "cloudformation.amazonaws.com"},
	{21, "privesc21-PassExistingRoleToNewDataPipeline", passRole, "create a data pipeline that runs as a stronger role", both("privesc21-PassExistingRoleToNewDataPipeline"), one("PASSROLE.CREATEPIPELINE"), "", "datapipeline.amazonaws.com"},
	{22, "privesc-codeBuildCreateProjectPassRole", passRole, "create a build project that runs as a stronger role", both("privesc-codeBuildCreateProjectPassRole"), one("STARTBUILD"), "", "codebuild.amazonaws.com"},
	{23, "privesc-sageMakerCreateNotebookPassRole", passRole, "create a SageMaker notebook that runs as a stronger role", both("privesc-sageMakerCreateNotebookPassRole"), append(one("PASSROLE.CREATENOTEBOOK"), one("SAGEMAKER.PRESIGNEDURL")...), "", "sagemaker.amazonaws.com"},
	{24, "privesc-sageMakerCreateProcessingJob", passRole, "create a SageMaker processing job that runs as a stronger role", both("privesc-sageMakerCreateProcessingJobPassRole"), one("PASSROLE.CREATEPROCESSINGJOB"), "", "sagemaker.amazonaws.com"},
	{25, "privesc-sageMakerCreateTrainingJob", passRole, "create a SageMaker training job that runs as a stronger role", both("privesc-sageMakerCreateTrainingJobPassRole"), one("PASSROLE.CREATETRAININGJOB"), "", "sagemaker.amazonaws.com"},
	{26, "privesc-sageMakerCreatePresignedNotebookURL", takeResource, "get a login link to an existing SageMaker notebook", both("privesc-sageMakerCreatePresignedNotebookURL"), one("SAGEMAKER.PRESIGNEDURL"), "", ""},
	{27, "privesc-cloudFormationUpdateStack", takeResource, "change an existing CloudFormation stack that runs as a stronger role", both("privesc-CloudFormationUpdateStack"), one("CONFUSED.CFN.UPDATE"), "", ""},
	{28, "privesc-ec2InstanceConnect", takeResource, "push your SSH key to an existing server", both("privesc-ec2InstanceConnect"), one("SENDSSHPUBLICKEY"), "", ""},
	{29, "privesc-ssmSendCommand", takeResource, "run a command on an existing server", both("privesc-ssmSendCommand"), one("PASSROLE.SENDCOMMAND"), "", ""},
	{30, "privesc-ssmStartSession", takeResource, "open a shell on an existing server", both("privesc-ssmStartSession"), one("STARTSESSION"), "", ""},
	{31, "privesc-AssumeRole", assumeRole, "assume a role that leads to an admin role", []string{"role/privesc-AssumeRole-starting-role", "role/privesc-AssumeRole-intermediate-role"}, one("ASSUMEROLE"), "", ""},
}

// OwnDeny is not one of Bishop Fox's labs. make demo takes it by its name, and make
// check-labs always checks it. Only the user can use this path.
var OwnDeny = Lab{Name: "own-deny", Kind: takeUser, Description: "delete the Deny on yourself, then create an access key for an admin",
	Principals: []string{"user/own-deny-user"}, Controls: one("CREATEACCESSKEY")}

// NewTargets are not Bishop Fox's labs either: users who gain nothing from the roles
// and groups that exist, but can create one that makes them admin. Only make
// check-labs uses them, always.
var NewTargets = []Lab{
	{Name: "new-role", Kind: changePolicy, Description: "create a role, attach the admin policy to it and assume it",
		Principals: []string{"user/new-role-user"}, Controls: limitless("ATTACHROLEPOLICY")},
	{Name: "new-group", Kind: changePolicy, Description: "create a group, attach the admin policy to it and join it",
		Principals: []string{"user/new-group-user"}, Controls: one("ADDUSERTOGROUP")},
}

// DB is the lab's own database file, in the folder out.
func (l Lab) DB(out string) string { return filepath.Join(out, l.Name+".db") }

// terraform is what Deploy applies: the lab's file in scenarios, and its Target.
func (l Lab) terraform(scenarios string) ([]byte, error) {
	tf, err := os.ReadFile(filepath.Join(scenarios, l.Name+".tf"))
	if err != nil || l.Target == "" {
		return tf, err
	}
	tf = append(tf, '\n') // some of the labs' files don't end with one
	var file string
	switch l.Target {
	case "group":
		file = "stronger-group.tf"
	case "user":
		file = "usable-role.tf"
		tf = fmt.Appendf(tf, "locals {\n  user = aws_iam_user.%s.arn\n}\n\n", strings.TrimPrefix(l.Principals[0], "user/"))
	default:
		file = "stronger-role.tf"
		tf = fmt.Appendf(tf, "locals {\n  service = %q\n}\n\n", l.Target)
	}
	target, err := os.ReadFile(filepath.Join(scenarios, file))
	return append(tf, target...), err
}

// Diff compares findings in account with what must be found in the lab, and
// returns, as "principal  control", those that are missing and those that are extra.
func (l Lab) Diff(findings []stave.Finding, account string) (missing, extra []string) {
	for _, p := range l.Principals {
		for _, c := range l.Controls {
			missing = append(missing, p+"  "+c)
		}
	}
	if l.Target == "user" {
		missing = append(missing, l.Principals[0]+"  "+ctl+"ASSUMEROLE.001")
	}
	for _, f := range findings {
		got := strings.TrimPrefix(string(f.AssetID), "arn:aws:iam::"+account+":") + "  " + string(f.ControlID)
		if i := slices.Index(missing, got); i >= 0 {
			missing = slices.Delete(missing, i, i+1)
		} else {
			extra = append(extra, got)
		}
	}
	return missing, extra
}

// DetectedIn reports whether the problem that the lab is about is among
// findings in account.
func (l Lab) DetectedIn(findings []stave.Finding, account string) bool {
	missing, _ := l.Diff(findings, account)
	return !slices.Contains(missing, l.Principals[0]+"  "+l.Controls[0])
}

// FindLabs resolves "all" or a comma-separated list of labs.
func FindLabs(names string) ([]Lab, error) {
	if names == "all" {
		return allLabs, nil
	}
	var out []Lab
	for _, name := range strings.Split(names, ",") {
		l, err := findLab(strings.TrimSpace(name))
		if err != nil {
			for _, l := range allLabs {
				err = fmt.Errorf("%w\n  %2d  %-54s %s: %s", err, l.Number, l.Name, l.Kind, l.Description)
			}
			return nil, err
		}
		if !slices.ContainsFunc(out, func(o Lab) bool { return o.Number == l.Number }) {
			out = append(out, l)
		}
	}
	return out, nil
}

// findLab resolves "4", "privesc4", "privesc4-CreateAccessKey" or any part of
// a name that fits only one lab.
func findLab(name string) (Lab, error) {
	want := strings.ToLower(strings.TrimSuffix(name, ".tf"))
	if want == OwnDeny.Name {
		return OwnDeny, nil
	}
	if n, err := strconv.Atoi(want); err == nil && n >= 1 && n <= len(allLabs) {
		return allLabs[n-1], nil
	}
	var part []Lab
	for _, l := range allLabs {
		full := strings.ToLower(l.Name)
		number, _, _ := strings.Cut(full, "-")
		if want == full || (number != "privesc" && want == number) {
			return l, nil
		}
		if want != "" && strings.Contains(full, want) {
			part = append(part, l)
		}
	}
	if len(part) != 1 {
		return Lab{}, fmt.Errorf("%q fits %d labs, want one of:", name, len(part))
	}
	return part[0], nil
}
