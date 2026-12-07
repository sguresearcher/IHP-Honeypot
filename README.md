# Honeypot Installer v2.3 - User Guide

This guide covers the prerequisites, installation process, and post-installation steps for the Honeypot Installer v2.3 (TLS Edition).

## Requirements

Before running the script, ensure you have the following:
1. A Linux system (Ubuntu/Debian) : Ubuntu 24.04.4 LTS
2. IP VPS Public and access to internet for fetching latest updates and packages
3. Minimum Requirement : 1 CPU Core, 1GB RAM and 15GB Storage
4. VPS Recommended: 2 CPU Core, 2GB RAM and 30GB Storage

## Description

The `installation-script-2.3.sh` and `id_installation-script-2.3.sh`(indonesian language)  script automates the deployment of a comprehensive honeypot system. It is designed to be idempotent, meaning it can be run multiple times safely without causing unintended side effects.

**Key Features:**
- **Single-Phase Install:** No intermediate reboot required; designed to be idempotent and safe to re-run.
- **Honeypots Included:** Cowrie, Dionaea, RDPy, Elasticpot, Honeytrap, Conpot.
- **Data Shipping & Resilient Buffering:** Fluent Bit ships logs via filesystem chunks with dynamic disk buffer limits (`storage.total_limit_size` in `[OUTPUT]`, oldest chunks dropped automatically when capped) plus `logrotate` (`100M x 5`) on raw honeypot logs and global Docker `json-file` log rotation (`20m x 3`).
- **NATS Integration & Zero-Downtime JWT Rotation:** Configures a NATS Leaf Node (`tls://` mandatory, strict CA verification, directory mount `/opt/nats-leaf/creds:/creds:ro`) alongside `tenant_jwt_agent.py` (`nats-jwt-agent.service`) for automatic zero-downtime JWT rotation without manual SSH access (with automatic Account ID pinning from active `.creds` and stuck-ACK recovery).
- **Monitoring:** Installs and configures Zabbix Agent 2.
- **Automated Watchdog & Disk Guard:** Systemd timer checks every 10 minutes; restarts inactive honeypots (>3h), keeps `nats-jwt-agent.service` running, and enforces a Disk Guard (`85%` high-watermark → `75%` target, cleaning oldest data first).

---

## Pre-Installation Requirements

Before running the script, ensure you have the following ready:

1. **User Privileges:** You must run the script as a regular user with `sudo` privileges. **Do NOT run the script as the `root` user.**
2. **NATS Hub Information:**
   - The IP address(es) of your NATS Hub (default: `103.19.110.151`).
   - The port number for the NATS Hub (default: `4222`).
3. **NATS Credentials:** Provide your tenant `.creds` via one of three options:
   - `[1]` Paste `.creds` contents inline,
   - `[2]` Provide path to an existing `.creds` file, or
   - `[3]` Download from a One-Time HTTPS URL (`https://103.19.110.151:8443/<token>`) with optional SHA-256 verification.
4. **TLS Configuration (Mandatory):**
   - TLS (`tls://`) is required with strict CA verification. Have your NATS Hub CA Certificate (`ca.pem`) ready to paste inline or pass as a file path (reused automatically if `/opt/nats-leaf/certs/ca.pem` already exists).
5. **Zabbix Information:** Decide on a Zabbix Hostname for this virtual machine.
6. **Firewall:** **CRITICAL:** The script will change the SSH port to **`22888`**. Ensure your firewall (e.g., UFW, cloud provider security groups) allows incoming TCP traffic on port `22888` before you start, otherwise you will lose access to the server.

---

## Installation (Single-Phase)

1. Execute the script (English or Indonesian edition):
   ```bash
   ./installation-script-2.3.sh
   # or:
   ./id_installation-script-2.3.sh
   ```
2. Accept the terms and conditions by typing `y`.
3. Provide the required configuration inputs when prompted:
   - **NATS Hub IPs & Port:** Press Enter for defaults (`103.19.110.151:4222`).
   - **NATS JWT Credentials:** Reuse existing `/opt/nats-leaf/creds/leafnode.creds` if detected, or choose `[1]` inline paste (end with `EOF`), `[2]` file path, or `[3]` One-Time HTTPS URL (`:8443`).
   - **TLS Configuration (Mandatory):** Reuse existing `/opt/nats-leaf/certs/ca.pem` if detected, or choose `[1]` inline paste (end with `EOF`) or `[2]` file path.
   - **Zabbix Hostname:** Enter the hostname for this VM.
4. Wait for the single-phase setup to complete. It automatically handles:
   - System preparation (`apt` update/upgrade, `python3`, `logrotate`, file limits, sysctl, 1GB swap).
   - Docker installation, `/etc/docker/daemon.json` global log rotation (`20m x 3`), and scoped Registry HTTPS CA (`certs/registry-ca.crt` → `/etc/docker/certs.d/103.19.110.148:5000/ca.crt`, cleaning any legacy `insecure-registries`).
   - SSH port change to `22888` (active session preserved).
   - Pulling images, creating volumes, and starting all 6 honeypot containers.
   - Configuring & starting `nats-leaf` (`tls://`, directory-mounted `/opt/nats-leaf/creds:/creds:ro`) and `nats-jwt-agent.service` (`tenant_jwt_agent.py`).
   - Configuring & starting `fluent-bit-hp` with dynamic disk buffer cap (`~40%` of free disk, clamped `1G`–`10G`).
   - Installing Zabbix Agent 2, `/etc/logrotate.d/honeypot-logs`, and `honeypot-watchdog.timer`.

---

## Post-Installation

Once installation completes, review the printed status summary.

1. **Verify Services:**
   Check the output of `=== Running Containers ===`. You should see all 8 containers listed as `Up`:
   - `cowrie-hp`
   - `dionaea-hp`
   - `rdpy-hp`
   - `elasticpot-hp`
   - `honeytrap-hp`
   - `conpot-hp`
   - `nats-leaf`
   - `fluent-bit-hp`

2. **Verify NATS Connection & Auto-Rotation Agent:**
   ```bash
   sudo docker logs nats-leaf
   systemctl status nats-jwt-agent.service
   ```

3. **Verify Log Shipping & Disk Protection:**
   ```bash
   sudo docker logs fluent-bit-hp
   cat /etc/docker/daemon.json
   cat /etc/logrotate.d/honeypot-logs
   ```

4. **Verify Zabbix Agent:**
   Ensure the Zabbix Agent is running and active:
   ```bash
   systemctl status zabbix-agent2
   ```

5. **Verify Honeypot Watchdog & Disk Guard:**
   Check the watchdog status, disk usage threshold, and timer:
   ```bash
   # View formatted honeypot activity, disk usage & JWT agent status
   sudo honeypot-watchdog --status

   # Check systemd timer status (runs every 10 min)
   systemctl status honeypot-watchdog.timer

   # View watchdog logs
   tail -f /var/log/honeypot-watchdog.log
   ```

6. **Subsequent Logins:**
   Remember that your SSH port is now `22888`. All future SSH connections must specify this port:
   ```bash
   ssh -p 22888 your_user@your_server_ip
   ```

7. **Idempotency & Cache Safety:**
   If a container stops or configuration needs to be refreshed, you can safely re-run `./installation-script-2.3.sh`. Non-secret Hub/TLS/Zabbix settings are cached in `/var/honeypot_env.cache` (private NKey credentials are **not** cached there, and existing rotated credentials at `/opt/nats-leaf/creds/leafnode.creds` are always preserved unless replaced explicitly).

# Honeypot Port Mapping

Service exposure across deployed honeypot sensors.

| No | Honeypot Name | Port | Transport |
|---:|---------------|------|-----------|
| 01 | Cowrie | 22/tcp | TCP |
| 02 | Cowrie | 23/tcp | TCP |
| 03 | Dionaea | 21 | TCP |
| 04 | Dionaea | 42 | TCP |
| 05 | Dionaea | 69/udp | UDP |
| 06 | Dionaea | 80 | TCP |
| 07 | Dionaea | 135 | TCP |
| 08 | Dionaea | 443 | TCP |
| 09 | Dionaea | 445 | TCP |
| 10 | Dionaea | 1433 | TCP |
| 11 | Dionaea | 1723 | TCP |
| 12 | Dionaea | 1883 | TCP |
| 13 | Dionaea | 3306 | TCP |
| 14 | Dionaea | 5060 | TCP |
| 15 | Dionaea | 5060/udp | UDP |
| 16 | Dionaea | 5061 | TCP |
| 17 | Dionaea | 11211 | TCP |
| 18 | RDPY | 3389 | TCP |
| 19 | Honeytrap | 2222 | TCP |
| 20 | Honeytrap | 8545 | TCP |
| 21 | Honeytrap | 5900 | TCP |
| 22 | Honeytrap | 25 | TCP |
| 23 | Honeytrap | 5037 | TCP |
| 24 | Honeytrap | 631 | TCP |
| 25 | Honeytrap | 389 | TCP |
| 26 | Honeytrap | 6379 | TCP |
| 27 | Conpot | 8000:8800 | TCP |
| 28 | Conpot | 10201 | TCP |
| 29 | Conpot | 5020 | TCP |
| 30 | Conpot | 16100/udp | UDP |
| 31 | Conpot | 47808/udp | UDP |
| 32 | Conpot | 6230/udp | UDP |
| 33 | Conpot | 2121 | TCP |
| 34 | Conpot | 6969/udp | UDP |
| 35 | Conpot | 44818 | TCP |
| 36 | Elasticpot | 9200/tcp | TCP |

_36 entries · TCP / UDP services_