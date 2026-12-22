# syntax=docker/dockerfile:1
# Máy trạm đánh giá: mọi công cụ quét chạy từ đây, không cần cài gì lên Windows.
# Phiên bản được GHIM; binary tải về được kiểm tra checksum (bài học supply-chain).
ARG TRIVY_VERSION=0.77.0
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy

FROM ubuntu:24.04
ARG KUBECTL_VERSION=v1.36.8
ARG KUBESCAPE_VERSION=4.0.23
ARG KUBE_LINTER_VERSION=v0.8.3
ARG POLARIS_VERSION=10.2.9
ARG TESTSSL_VERSION=v3.2.5

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash-completion bsdextrautils ca-certificates curl dnsutils git jq less \
      netcat-openbsd nmap openssh-client openssl procps python3 python3-yaml vim-tiny \
 && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

RUN set -eux; cd /tmp; \
    curl -fsSL --retry 5 -O "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"; \
    echo "$(curl -fsSL https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl.sha256)  kubectl" | sha256sum -c -; \
    install -m 0755 kubectl /usr/local/bin/kubectl; rm kubectl

RUN set -eux; cd /tmp; \
    base="https://github.com/kubescape/kubescape/releases/download/v${KUBESCAPE_VERSION}"; \
    f="kubescape_${KUBESCAPE_VERSION}_linux_amd64.tar.gz"; \
    curl -fsSL --retry 5 -O "$base/$f"; curl -fsSL --retry 5 -o sums "$base/checksums.sha256"; \
    grep " $f\$" sums | sha256sum -c -; \
    tar xzf "$f" kubescape; install -m 0755 kubescape /usr/local/bin/kubescape; rm -f kubescape "$f" sums

RUN set -eux; cd /tmp; \
    base="https://github.com/FairwindsOps/polaris/releases/download/v${POLARIS_VERSION}"; \
    f="polaris_${POLARIS_VERSION}_linux_amd64.tar.gz"; \
    curl -fsSL --retry 5 -O "$base/$f"; curl -fsSL --retry 5 -o sums "$base/checksums.txt"; \
    grep " $f\$" sums | sha256sum -c -; \
    tar xzf "$f" polaris; install -m 0755 polaris /usr/local/bin/polaris; rm -f polaris "$f" sums

# kube-linter không phát hành file checksum (phát hành chữ ký cosign) - ghim phiên bản
RUN set -eux; \
    curl -fsSL --retry 5 "https://github.com/stackrox/kube-linter/releases/download/${KUBE_LINTER_VERSION}/kube-linter-linux.tar.gz" \
    | tar xz -C /usr/local/bin kube-linter

RUN git clone --depth 1 --branch "${TESTSSL_VERSION}" https://github.com/testssl/testssl.sh /opt/testssl \
 && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# Shell học tập: nạp sẵn hàm nssh / kc (scripts/toolbox/lib.sh) và kubectl mặc định trỏ cụm "default"
RUN printf '%s\n' \
      'source <(kubectl completion bash); alias k=kubectl' \
      'export KUBECONFIG=/kube/internal/default.yaml' \
      '[ -f /lab/lib.sh ] && . /lab/lib.sh' \
      'PS1="[toolbox \w]\$ "' >> /root/.bashrc
WORKDIR /reports
