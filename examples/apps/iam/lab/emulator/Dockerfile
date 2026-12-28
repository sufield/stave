# The AWS emulator, built from Amazon's package: AWS publishes no image, and
# serves only the latest release, so it cannot be pinned by URL. ADD makes every
# build ask AWS whether the file changed, and downloads it only then. A RUN with
# curl would keep the first release forever: Docker only looks at its text.
# To refuse any other version: --build-arg EMULATOR_VERSION=1.0.1421
FROM scratch AS package-amd64
ADD https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-x86_64.rpm /emulator.rpm

FROM scratch AS package-arm64
ADD https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-aarch64.rpm /emulator.rpm

# Only the stage of this processor type is built.
FROM package-$TARGETARCH AS package

FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65
ARG EMULATOR_VERSION=
RUN --mount=from=package,target=/package rpm -i /package/emulator.rpm \
    && got=$(rpm -q --qf '%{VERSION}' aws-emulator) \
    && { [ -z "$EMULATOR_VERSION" ] || [ "$got" = "$EMULATOR_VERSION" ]; } \
    && mkdir -p /home/emulator/.aws/emulator && chown -R 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator
ENTRYPOINT ["aws-emulator", "-b", "0.0.0.0", "-t", "off"]
