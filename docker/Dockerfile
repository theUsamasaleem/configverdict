# The L1-L5 stack: everything needed to build the corpus and run Route B.
# The TerraVerdict engine itself needs none of this -- it is pure stdlib -- so
# the oracle can be replayed on the released artifact without this image.
FROM python:3.11-slim

ARG TERRAFORM_VERSION=1.9.8

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl unzip git jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/tf.zip \
      "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
    && unzip -q /tmp/tf.zip -d /usr/local/bin && rm /tmp/tf.zip

RUN pip install --no-cache-dir checkov awscli-local awscli

WORKDIR /work
COPY . /work

ENV LOCALSTACK_ENDPOINT=http://localstack:4566 \
    AWS_ACCESS_KEY_ID=test \
    AWS_SECRET_ACCESS_KEY=test \
    AWS_DEFAULT_REGION=us-east-1

CMD ["python3", "-m", "tv", "adjudicate", "tests/fixtures/cases.jsonl"]
