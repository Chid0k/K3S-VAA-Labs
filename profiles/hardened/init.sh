echo 'CANH BAO: He thong chi danh cho nguoi dung duoc uy quyen. Moi hoat dong deu duoc ghi lai.' > /etc/issue.net
cp /etc/issue.net /etc/issue
passwd -l root >/dev/null
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/; s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/; s/^UMASK.*/UMASK 027/' /etc/login.defs
chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.monthly /etc/cron.weekly 2>/dev/null || true
