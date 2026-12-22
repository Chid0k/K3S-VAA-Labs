# syntax=docker/dockerfile:1
# Node K3s giả lập một máy chủ Ubuntu thật: systemd + sshd + k3s + kube-bench + lynis.
# Nhờ đó có thể audit bằng Nessus (SSH credentialed), kube-bench và Lynis như trên máy thật.
ARG KUBE_BENCH_VERSION=v0.17.0
FROM aquasec/kube-bench:${KUBE_BENCH_VERSION} AS kubebench

FROM ubuntu:24.04
ARG K3S_VERSION=v1.36.8+k3s1
ARG ETCD_VERSION=v3.6.10

ENV container=docker DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo ca-certificates curl jq \
      iproute2 iptables kmod procps psmisc lsof net-tools iputils-ping \
      conntrack ethtool socat less vim-tiny lynis \
 && rm -rf /var/lib/apt/lists/*

# K3s: tải binary chính thức và BẮT BUỘC kiểm tra SHA-256 (supply-chain)
RUN set -eux; \
    base="https://github.com/k3s-io/k3s/releases/download/$(echo "$K3S_VERSION" | sed 's/+/%2B/')"; \
    cd /tmp; \
    curl -fsSL --retry 5 -o k3s "$base/k3s"; \
    curl -fsSL --retry 5 -o sums "$base/sha256sum-amd64.txt"; \
    grep -E '  k3s$' sums | sha256sum -c -; \
    install -m 0755 k3s /usr/local/bin/k3s; \
    for c in kubectl crictl ctr; do ln -s k3s /usr/local/bin/$c; done; \
    rm -f k3s sums

# etcdctl: dùng cho bài kiểm tra datastore embedded etcd (CIS mục 2)
RUN set -eux; \
    cd /tmp; \
    f="etcd-${ETCD_VERSION}-linux-amd64"; \
    url="https://github.com/etcd-io/etcd/releases/download/${ETCD_VERSION}"; \
    curl -fsSL --retry 5 -O "$url/$f.tar.gz"; \
    curl -fsSL --retry 5 -o sums "$url/SHA256SUMS"; \
    grep " $f.tar.gz" sums | sha256sum -c -; \
    tar xzf "$f.tar.gz"; \
    install -m 0755 "$f/etcdctl" /usr/local/bin/etcdctl; \
    rm -rf "$f" "$f.tar.gz" sums

COPY --from=kubebench /usr/local/bin/kube-bench /usr/local/bin/kube-bench
COPY --from=kubebench /opt/kube-bench/cfg /etc/kube-bench/cfg

COPY rootfs/ /

RUN set -eux; \
    sed -i 's/\r$//' /usr/local/sbin/lab-init /usr/local/sbin/lab-post /etc/systemd/system/*.service; \
    chmod 0755 /usr/local/sbin/lab-init /usr/local/sbin/lab-post; \
    useradd -m -s /bin/bash auditor; \
    rm -f /etc/ssh/ssh_host_*; \
    echo 'K3S_LAB_NODE=1' > /etc/lab-release; \
    for u in systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
             systemd-udev-trigger.service systemd-modules-load.service sys-kernel-debug.mount \
             sys-kernel-tracing.mount getty@.service getty.target console-getty.service \
             systemd-logind.service systemd-resolved.service systemd-timesyncd.service \
             apt-daily.timer apt-daily-upgrade.timer motd-news.timer e2scrub_all.timer; do \
      ln -sf /dev/null /etc/systemd/system/$u; \
    done; \
    systemctl enable lab-init.service lab-post.service k3s.service k3s-agent.service ssh.service; \
    systemctl disable ssh.socket || true

VOLUME ["/var/lib/rancher/k3s", "/var/lib/kubelet"]
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
