# The harness: everything needed to build the corpus and run Route D.
# The ConfigVerdict engine itself needs none of this -- it is standard library
# only -- so a published adjudication can be replayed without this image.
FROM python:3.11-slim

ARG HELM_VERSION=3.16.3
ARG KUBECTL_VERSION=1.31.3
ARG TERRAFORM_VERSION=1.9.8

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl unzip git jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz" \
      | tar -xz -C /tmp && mv /tmp/linux-amd64/helm /usr/local/bin/helm

RUN curl -fsSLo /usr/local/bin/kubectl \
      "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
    && chmod +x /usr/local/bin/kubectl

# Terraform is only needed for the secondary generality track.
RUN curl -fsSL -o /tmp/tf.zip \
      "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
    && unzip -q /tmp/tf.zip -d /usr/local/bin && rm /tmp/tf.zip

# PyYAML lets the engine read `helm template` output directly; without it the
# harness must pipe through `yq -o=json`. checkov is the scanner under study.
RUN pip install --no-cache-dir checkov pyyaml

WORKDIR /work
COPY . /work

ENV TV_CASES=/work/data/cases \
    TV_READY_TIMEOUT=120s

CMD ["python3", "-m", "tv", "adjudicate", "tests/fixtures/k8s_cases.jsonl"]
