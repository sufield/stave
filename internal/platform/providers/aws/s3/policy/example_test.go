package policy_test

import (
	"fmt"

	"github.com/sufield/stave/internal/platform/providers/aws/s3/policy"
)

func ExampleParse() {
	doc, err := policy.Parse(`{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": "*",
			"Action": "s3:GetObject",
			"Resource": "arn:aws:s3:::my-bucket/*"
		}]
	}`)
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	assessment := doc.Assess()
	fmt.Println("allows_public_read:", assessment.AllowsPublicRead)
	// Output: allows_public_read: true
}
