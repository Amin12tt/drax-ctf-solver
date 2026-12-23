# Read-only survey of a Linux server (POSIX sh). Changes nothing, installs nothing, uses no sudo.
# Use only on a machine you are authorised to examine.
# On the machine:  sh survey.sh > survey.txt
# Over SSH:        ssh USER@HOST sh < survey.sh > survey.txt
# Process arguments and cron lines can contain passwords: check the saved file before submitting it.
PATH=$PATH:/usr/sbin:/sbin; export LC_ALL=C
h(){ printf '\n### %s\n' "$1"; }
c(){ command -v "$1" >/dev/null 2>&1; }
h identity; id; hostname; uname -a; grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release
h clock; date -u; date; c timedatectl && timedatectl 2>&1 | grep -E 'zone|synchronized'
h 'accounts with a login shell; UID 0'; awk -F: '$3==0||$7!~/(nologin|false|sync|shutdown|halt)$/{print $1,"uid="$3,$6,$7}' /etc/passwd
h 'sudo group'; getent group sudo wheel adm
h 'recent logins'; if c last; then last -a 2>/dev/null | head -15; elif c who; then who -a; fi
h 'listening sockets (names only for own processes)'; ss -tulpn
h 'established connections'; ss -tnp state established
h addresses; ip -br addr; ip route
h dns; grep -v '^#' /etc/resolv.conf; grep -vE '^#|^$' /etc/hosts
h 'top processes by CPU'; ps -eo user,pid,ppid,lstart,pcpu,pmem,args --sort=-pcpu | cut -c1-200 | head -20
h 'processes from temporary folders or deleted programs (own processes unless root)'
for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue
 case $e in /tmp/*|/var/tmp/*|/dev/shm/*|*' (deleted)') echo "${p#/proc/} $e | $(tr '\0' ' ' <"$p/cmdline" | cut -c1-150)";; esac; done
h 'failed services'; c systemctl && systemctl --failed --no-pager --no-legend
h 'running services'; c systemctl && systemctl list-units --type=service --state=running --no-pager --no-legend
h 'timers and cron'; c systemctl && systemctl list-timers --all --no-pager --no-legend; ls -la /etc/cron.d /etc/cron.daily 2>/dev/null
grep -vE '^#|^$' /etc/crontab /etc/cron.d/* 2>/dev/null; crontab -l 2>/dev/null
h 'units and programs changed in the last 7 days'; find /etc/systemd/system /usr/local/bin /usr/local/sbin -type f -mtime -7 -exec ls -la {} + 2>/dev/null | head -40
h '/etc files changed in the last 2 days'; find /etc -xdev -type f -mtime -2 -exec ls -la {} + 2>/dev/null | head -40
h 'temporary folders'; ls -laR /tmp /var/tmp /dev/shm 2>/dev/null | head -60
h 'web folder'; ls -la /var/www /var/www/html /srv 2>/dev/null; find /var/www /srv -xdev -type f \( -name '*.bak' -o -name '*.old' -o -name '*.sql' -o -name '*~' -o -name '.env' -o -name '*.zip' \) 2>/dev/null | head -30
h 'world-writable files in /etc, web and program folders'; find /etc /var/www /srv /opt /usr/local -xdev -type f -perm -0002 2>/dev/null | head -30
h 'setuid programs'; find /usr /opt /home /tmp /var/tmp -xdev -type f -perm -4000 2>/dev/null | head -50
h 'ssh settings'; grep -hEi '^[[:space:]]*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups|MaxAuthTries|ListenAddress)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
ls -la "$HOME/.ssh" 2>/dev/null; [ -r "$HOME/.ssh/authorized_keys" ] && ssh-keygen -lf "$HOME/.ssh/authorized_keys"
h firewall; if c nft; then nft list ruleset 2>&1 | head -60; elif c iptables; then iptables -S 2>&1 | head -40; fi
h storage; df -h; df -i | head -20
h memory; free -h; uptime
h 'readable logs'; ls -la /var/log /var/log/apache2 /var/log/nginx 2>/dev/null | head -60
h end; echo 'Permission errors above mean that section is incomplete, not that nothing is there.'
