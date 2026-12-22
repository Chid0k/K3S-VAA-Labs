# CIS 1.1.20: chứng chỉ 600. CIS 4.1.x: kubeconfig và CA 600.
if [ -e /etc/lab/role-server ]; then
  chmod -R go-rwx /var/lib/rancher/k3s/server/tls
  find /var/lib/rancher/k3s/server/tls -name '*.crt' -exec chmod 600 {} +
  chmod 600 /var/lib/rancher/k3s/server/cred/*.kubeconfig
fi
a=/var/lib/rancher/k3s/agent
chmod 600 $a/*.crt $a/*.kubeconfig
