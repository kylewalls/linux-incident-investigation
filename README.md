# Linux Incident Investigation and Server Hardening

Investigating an SSH brute-force attack from a server's authentication log, then hardening an Ubuntu server so the same attack fails.

Final project for the Linux module of the [Tech Two Forty](https://techtwoforty.com/) Cloud Security and DevSecOps course. Everything ran in an Ubuntu virtual machine in VirtualBox.

## Summary

| | |
|---|---|
| **What happened** | An automated attack made 115 failed SSH login attempts. 102 of them came from one address, which then logged in with a password on the `admin` account. |
| **Impact** | One minute after getting in, the attacker used `sudo` to read `/etc/shadow`, the file that holds every password hash on the system. Every password on that server must be treated as stolen. |
| **Root cause** | SSH accepted password logins, so the account could be brute-forced. |
| **Fix** | Key-only SSH with root login disabled, a default-deny firewall, least-privilege permissions and full patching. A password login attempt is now refused without a password prompt. |

## Timeline

| Time | Event |
|---|---|
| 08:15 | `alice` logs in with an SSH key. Normal activity. |
| 11:10 – 12:44 | 102 failed password attempts from `203.0.113.47`, against `root` first, then `admin`. |
| **12:45** | **Accepted password for `admin` from `203.0.113.47`. The attacker is in.** |
| **12:46** | **`sudo cat /etc/shadow`: every password hash on the system is read.** |
| 12:51 | `alice` logs in again, unaware. |

## The investigation

I worked through the 126-line `auth.log` with standard command-line tools, narrowing it down one question at a time.

**1. How much of this is failed logins?**
```bash
grep -c "Failed password" auth.log
# 115 (out of 126 lines). Nobody mistypes a password 115 times, so this is automated.
```

**2. Who is doing it?**
```bash
grep "Failed password" auth.log | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn
#   102 203.0.113.47
#     9 192.0.2.146
#     4 10.0.0.9
```
This pipeline finds the failures, extracts the addresses, then counts them and sorts by frequency. One address is responsible for almost all of them. The 4 failures from the internal address `10.0.0.9` are low enough to be a mistyped password, but worth confirming with the user.

**3. Did they get in?**
```bash
grep "203.0.113.47" auth.log | grep "Accepted"
# Jun 26 12:45:09 t240-web sshd[6980]: Accepted password for admin from 203.0.113.47 port 41931 ssh2
```

**4. What did they do once inside?**
```bash
grep "sudo" auth.log
# Jun 26 12:46:02 t240-web sshd[1471]: sudo: admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
```
This turned the finding from a break-in into credential theft.

## Hardening the server

The evidence pointed straight at the fix: the attacker got in with a password, so password logins had to go.

**SSH: keys only, no root login**
```bash
printf 'PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n' \
  | sudo tee /etc/ssh/sshd_config.d/hardening.conf
sudo sshd -t                  # validate the config before restarting
sudo systemctl restart ssh
```

**Firewall: deny everything incoming except SSH**
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp         # allow SSH *before* enabling, to avoid a lockout
sudo ufw enable
```

**Least privilege**
- Created an `engineers` group and a shared folder at `/srv/shared` with `2770` permissions. The setgid bit means new files automatically belong to the team group, and nobody outside the group can even list the folder.
- Locked a private key down to `600` (owner read and write only).

**Patching**
- Brought every out-of-date package up to date, confirmed with `apt list --upgradable` returning an empty list.

## Verification

```bash
ssh alice@localhost
# Permission denied (publickey).  No password prompt at all.

sudo ufw status verbose
# Default: deny (incoming), allow (outgoing)
# 22/tcp ALLOW IN
```

The same attack now fails at two separate layers. The firewall decides who can connect, and SSH refuses passwords from anyone who does.

<!-- Add screenshots here: the uniq -c output, the Accepted password line, Permission denied (publickey), and ufw status. -->

## Files

- [`incident-report.txt`](incident-report.txt): the full incident report. Its evidence sections were generated directly from command output, so the log lines are captured exactly as the tools produced them.

<!-- TODO (Kyle): add a "What I learned" section in your own words. -->

## Skills demonstrated

Log analysis · Incident response · SSH hardening · Firewall configuration (ufw) · Linux permissions and least privilege · Patch management · Incident reporting
