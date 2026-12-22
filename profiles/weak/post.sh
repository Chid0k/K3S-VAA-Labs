# Quyền file lỏng lẻo (cố ý) -> vi phạm CIS 1.1.x / 4.1.x
if [ -e /etc/lab/role-server ]; then
  d=/var/lib/rancher/k3s/server
  chmod 644 $d/cred/admin.kubeconfig $d/cred/controller.kubeconfig $d/cred/scheduler.kubeconfig
  chmod 644 $d/tls/*.key
  # bản sao lưu token "để quên" ở /tmp
  cp $d/token /var/backups/k3s-token.bak && chmod 644 /var/backups/k3s-token.bak
  chown auditor:auditor $d/tls/server-ca.crt
fi
a=/var/lib/rancher/k3s/agent
chmod 644 $a/kubelet.kubeconfig $a/kubeproxy.kubeconfig
chmod 666 $a/client-ca.crt
