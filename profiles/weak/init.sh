# Tài khoản yếu (cố ý) để Nessus / Lynis phát hiện. Chỉ tồn tại trong mạng lab.
echo 'root:toor' | chpasswd
id admin >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo admin
echo 'admin:admin123' | chpasswd
