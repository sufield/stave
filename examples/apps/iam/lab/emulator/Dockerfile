# The AWS emulator, built from Amazon's package: AWS publishes no image.
# AWS serves only the latest release, so it cannot be pinned by URL. The
# version you get is printed by the build; CI keeps it in the build cache.
# To refuse any other version: --build-arg EMULATOR_VERSION=1.0.1388
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65
ARG EMULATOR_VERSION=
RUN curl -fsSL --retry 3 -o /tmp/emulator.rpm \
      "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$(uname -m).rpm" \
    && rpm -i /tmp/emulator.rpm && rm /tmp/emulator.rpm \
    && got=$(rpm -q --qf '%{VERSION}' aws-emulator) && echo "aws-emulator $got" \
    && { [ -z "$EMULATOR_VERSION" ] || [ "$got" = "$EMULATOR_VERSION" ]; } \
    && mkdir -p /home/emulator/.aws/emulator && chown -R 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator
ENTRYPOINT ["aws-emulator", "-b", "0.0.0.0", "-t", "off"]
