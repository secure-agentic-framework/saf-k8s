ARG GO_BUILDER_IMAGE=docker.io/library/golang@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59

FROM --platform=$BUILDPLATFORM ${GO_BUILDER_IMAGE} AS build
ARG TARGETARCH
WORKDIR /src
COPY workload/go.mod workload/main.go ./
ARG BUILD_VARIANT=baseline
ARG WIF_PROJECT_NUMBER
ARG WIF_POOL
ARG WIF_PROVIDER=attestation-verifier
ARG FIXTURE_BUCKET=
ARG FIXTURE_OBJECT=fixture.marker
ARG FIXTURE_SHA256
ARG RESOURCE_MODE=gcs
ARG KMS_KEY_NAME
RUN test -n "${WIF_PROJECT_NUMBER}" && test -n "${WIF_POOL}" && test -n "${FIXTURE_SHA256}" && \
    if [ "${RESOURCE_MODE}" = "gcs" ]; then test -n "${FIXTURE_BUCKET}" && test -n "${FIXTURE_OBJECT}"; \
    elif [ "${RESOURCE_MODE}" = "kms" ]; then test -n "${KMS_KEY_NAME}"; \
    else exit 1; fi
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.buildVariant=${BUILD_VARIANT} -X main.wifProjectNumber=${WIF_PROJECT_NUMBER} -X main.wifPool=${WIF_POOL} -X main.wifProvider=${WIF_PROVIDER} -X main.fixtureBucket=${FIXTURE_BUCKET} -X main.fixtureObject=${FIXTURE_OBJECT} -X main.fixtureSHA256=${FIXTURE_SHA256} -X main.resourceMode=${RESOURCE_MODE} -X main.kmsKeyName=${KMS_KEY_NAME}" -o /out/cpu-reference .

FROM nvcr.io/nvidia/k8s/cuda-sample:vectoradd-cuda12.5.0-ubuntu22.04@sha256:86c8ab90b657bc74098f068e670d2635799f1fd3695a0dd55fd696d8f9e3d64b
COPY --from=build /out/cpu-reference /usr/local/bin/cpu-reference
COPY h100/gpu-reference.sh /usr/local/bin/gpu-reference
ENV LD_LIBRARY_PATH=/usr/local/nvidia/lib64:/usr/local/cuda/lib64
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/usr/local/bin/gpu-reference"]
LABEL "tee.launch_policy.nonroot_container"="nonrootonly"
LABEL "tee.launch_policy.log_redirect"="always"
LABEL "tee.launch_policy.allow_env_override"="MODE,CPU_ROUNDS,EXPECT_ACCESS,NEGATIVE_CASE,KMS_CIPHERTEXT_B64,CHALLENGE_NONCE,CHALLENGE_AUDIENCE"
