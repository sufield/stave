# All three programs with Steampipe, Terraform, its AWS provider and the AWS CLI, so
# running the lab downloads nothing. Run it through lab/compose.yaml (make
# demo). Its build context is examples/apps/s3.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS steampipe
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
# The release and checksums come from pipeline.env.
COPY pipeline.env /
COPY scripts/install-steampipe.sh /scripts/
RUN /scripts/install-steampipe.sh /opt/steampipe

FROM hashicorp/terraform:1.17.3@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f AS terraform
WORKDIR /init
COPY lab/scenario/provider.tf lab/scenario/.terraform.lock.hcl ./
RUN terraform init -input=false -lockfile=readonly

FROM amazon/aws-cli:2.44.8@sha256:907b541299a1205cec6fb80ac7c4aec3c7bff7159b1cf5e2241a03fe253e60a1 AS aws

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -o /out/ . ./verify ./lab/check

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=steampipe /opt/steampipe /opt/steampipe
COPY --from=terraform /bin/terraform /usr/local/bin/terraform
# Terraform looks for providers here before the internet.
COPY --from=terraform /init/.terraform/providers /usr/local/share/terraform/plugins
COPY --from=aws /usr/local/aws-cli /usr/local/aws-cli
RUN ln -s /usr/local/aws-cli/v2/current/bin/aws /usr/local/bin/aws
COPY --from=build /out/ /usr/local/bin/
WORKDIR /work
ENTRYPOINT ["s3"]
