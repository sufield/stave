package lab

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/sufield/stave/pkg/stave"
)

// Lab is one lab and the finding that proves it was detected.
type Lab struct {
	Number      int    // Bishop Fox's privesc number; 22 to 31 for the labs without one
	Name        string // Terraform file name without .tf
	Kind        string
	Description string
	Principal   string // user/<name> or role/<name>
	Control     string
	// SecondVersion is a policy document added to the lab's policy as a
	// non-default version, the step Terraform cannot do (privesc2).
	SecondVersion string
}

const (
	changePolicy = "Change a policy"
	takeUser     = "Take over another user"
	passRole     = "Pass a role to a service"
	takeResource = "Take over an existing resource"
	assumeRole   = "Assume a role"

	ctl = "CTL.IAM.ESCALATE."
)

// allLabs is Bishop Fox's 31 IAM Vulnerable labs, ordered by number. Their
// Terraform files are in scenarios/, unchanged (MIT, see scenarios/LICENSE).
var allLabs = []Lab{
	{1, "privesc1-CreateNewPolicyVersion", changePolicy, "write a new version of your own policy", "user/privesc1-CreateNewPolicyVersion-user", ctl + "CREATEPOLICYVERSION.001", ""},
	{2, "privesc2-SetExistingDefaultPolicyVersion", changePolicy, "switch your policy back to a version that allowed more", "user/privesc2-SetExistingDefaultPolicyVersion-user", ctl + "CREATEPOLICYVERSION.001",
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`},
	{3, "privesc3-CreateEC2WithExistingIP", passRole, "start a server that runs as a stronger role", "user/privesc3-CreateEC2WithExistingInstanceProfile-user", ctl + "PASSROLE.RUNINSTANCES.001", ""},
	{4, "privesc4-CreateAccessKey", takeUser, "create an access key for another user", "user/privesc4-CreateAccessKey-user", ctl + "CREATEACCESSKEY.001", ""},
	{5, "privesc5-CreateLoginProfile", takeUser, "set a first console password for another user", "user/privesc5-CreateLoginProfile-user", ctl + "CREATELOGINPROFILE.001", ""},
	{6, "privesc6-UpdateLoginProfile", takeUser, "reset another user's console password", "user/privesc6-UpdateLoginProfile-user", ctl + "UPDATELOGINPROFILE.001", ""},
	{7, "privesc7-AttachUserPolicy", changePolicy, "attach the admin policy to yourself", "user/privesc7-AttachUserPolicy-user", ctl + "ATTACHUSERPOLICY.001", ""},
	{8, "privesc8-AttachGroupPolicy", changePolicy, "attach the admin policy to a group you are in", "user/privesc8-AttachGroupPolicy-user", ctl + "ATTACHGROUPPOLICY.001", ""},
	{9, "privesc9-AttachRolePolicy", changePolicy, "attach the admin policy to a role", "user/privesc9-AttachRolePolicy-user", ctl + "ATTACHROLEPOLICY.001", ""},
	{10, "privesc10-PutUserPolicy", changePolicy, "write an inline policy on yourself", "user/privesc10-PutUserPolicy-user", ctl + "PUTUSERPOLICY.001", ""},
	{11, "privesc11-PutGroupPolicy", changePolicy, "write an inline policy on a group you are in", "user/privesc11-PutGroupPolicy-user", ctl + "PUTGROUPPOLICY.001", ""},
	{12, "privesc12-PutRolePolicy", changePolicy, "write an inline policy on a role", "user/privesc12-PutRolePolicy-user", ctl + "PUTROLEPOLICY.001", ""},
	{13, "privesc13-AddUserToGroup", changePolicy, "add yourself to a stronger group and get its policies", "user/privesc13-AddUserToGroup-user", ctl + "ADDUSERTOGROUP.001", ""},
	{14, "privesc14-UpdatingAssumeRolePolicy", assumeRole, "change who may assume a role, then assume it", "user/privesc14-UpdatingAssumeRolePolicy-user", ctl + "UPDATETRUST.001", ""},
	{15, "privesc15-PassExistingRoleToNewLambdaThenInvoke", passRole, "create a function that runs as a stronger role, and call it", "user/privesc15-PassExistingRoleToNewLambdaThenInvoke-user", ctl + "PASSROLE.CREATEFUNCTION.001", ""},
	{16, "privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo", passRole, "create a function that runs as a stronger role, and trigger it from a table", "user/privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo-user", ctl + "PASSROLE.CREATEFUNCTION.001", ""},
	{17, "privesc17-EditExistingLambdaFunctionWithRole", takeResource, "replace the code of an existing function", "user/privesc17-EditExistingLambdaFunctionWithRole-user", ctl + "EDITLAMBDA.001", ""},
	{18, "privesc18-PassExistingRoleToNewGlueDevEndpoint", passRole, "create a Glue endpoint that runs as a stronger role", "user/privesc18-PassExistingRoleToNewGlueDevEndpoint-user", ctl + "PASSROLE.CREATEDEVENDPOINT.001", ""},
	{19, "privesc19-UpdateExistingGlueDevEndpoint", takeResource, "add your SSH key to an existing Glue endpoint", "user/privesc19-UpdateExistingGlueDevEndpoint-user", ctl + "UPDATEDEVENDPOINT.001", ""},
	{20, "privesc20-PassExistingRoleToCloudFormation", passRole, "create a CloudFormation stack that runs as a stronger role", "user/privesc20-PassExistingRoleToCloudFormation-user", ctl + "PASSROLE.CREATESTACK.001", ""},
	{21, "privesc21-PassExistingRoleToNewDataPipeline", passRole, "create a data pipeline that runs as a stronger role", "user/privesc21-PassExistingRoleToNewDataPipeline-user", ctl + "PASSROLE.CREATEPIPELINE.001", ""},
	{22, "privesc-codeBuildCreateProjectPassRole", passRole, "create a build project that runs as a stronger role", "user/privesc-codeBuildCreateProjectPassRole-user", ctl + "STARTBUILD.001", ""},
	{23, "privesc-sageMakerCreateNotebookPassRole", passRole, "create a SageMaker notebook that runs as a stronger role", "user/privesc-sageMakerCreateNotebookPassRole-user", ctl + "PASSROLE.CREATENOTEBOOK.001", ""},
	{24, "privesc-sageMakerCreateProcessingJob", passRole, "create a SageMaker processing job that runs as a stronger role", "user/privesc-sageMakerCreateProcessingJobPassRole-user", ctl + "PASSROLE.CREATEPROCESSINGJOB.001", ""},
	{25, "privesc-sageMakerCreateTrainingJob", passRole, "create a SageMaker training job that runs as a stronger role", "user/privesc-sageMakerCreateTrainingJobPassRole-user", ctl + "PASSROLE.CREATETRAININGJOB.001", ""},
	{26, "privesc-sageMakerCreatePresignedNotebookURL", takeResource, "get a login link to an existing SageMaker notebook", "user/privesc-sageMakerCreatePresignedNotebookURL-user", ctl + "SAGEMAKER.PRESIGNEDURL.001", ""},
	{27, "privesc-cloudFormationUpdateStack", takeResource, "change an existing CloudFormation stack that runs as a stronger role", "user/privesc-CloudFormationUpdateStack-user", ctl + "CONFUSED.CFN.UPDATE.001", ""},
	{28, "privesc-ec2InstanceConnect", takeResource, "push your SSH key to an existing server", "user/privesc-ec2InstanceConnect-user", ctl + "SENDSSHPUBLICKEY.001", ""},
	{29, "privesc-ssmSendCommand", takeResource, "run a command on an existing server", "user/privesc-ssmSendCommand-user", ctl + "PASSROLE.SENDCOMMAND.001", ""},
	{30, "privesc-ssmStartSession", takeResource, "open a shell on an existing server", "user/privesc-ssmStartSession-user", ctl + "STARTSESSION.001", ""},
	{31, "privesc-AssumeRole", assumeRole, "assume a role that leads to an admin role", "role/privesc-AssumeRole-starting-role", ctl + "ASSUMEROLE.001", ""},
}

// DB is the lab's own database file, in the folder out.
func (l Lab) DB(out string) string { return filepath.Join(out, l.Name+".db") }

func (l Lab) principalARN(account string) string {
	return "arn:aws:iam::" + account + ":" + l.Principal
}

// DetectedIn reports whether the lab's expected finding, for its principal
// in account, is among findings.
func (l Lab) DetectedIn(findings []stave.Finding, account string) bool {
	return slices.ContainsFunc(findings, func(f stave.Finding) bool {
		return string(f.AssetID) == l.principalARN(account) && string(f.ControlID) == l.Control
	})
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
		if !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out, nil
}

// findLab resolves "4", "privesc4", "privesc4-CreateAccessKey" or any part of
// a name that fits only one lab.
func findLab(name string) (Lab, error) {
	want := strings.ToLower(strings.TrimSuffix(name, ".tf"))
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
