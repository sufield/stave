module github.com/sufield/stave/examples/apps/privesc

go 1.27.5

replace github.com/sufield/stave => ../../..

replace github.com/sufield/evidence => ../evidence

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/credentials v1.22.3
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.3
	github.com/mattn/go-sqlite3 v1.14.55
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/sufield/evidence v0.0.0-00010101000000-000000000000
	github.com/sufield/stave v0.0.0-00010101000000-000000000000
	github.com/sufield/transform v0.0.0-20261224191408-d5846aa4cf49
)

require (
	cel.dev/expr v0.25.1 // indirect
	github.com/antlr4-go/antlr/v4 v4.13.1 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/smithy-go v1.32.0 // indirect
	github.com/google/cel-go v0.31.0 // indirect
	github.com/kr/text v0.2.0 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/exp v0.0.0-20240823005443-9b4947da3948 // indirect
	golang.org/x/mod v0.32.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.34.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20240826202546-f6391c0de4c7 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20240903143218-8af14fe29dc1 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
