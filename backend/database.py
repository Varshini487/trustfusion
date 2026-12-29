import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

DB_PATH = Path(__file__).resolve().parent / "trustfusion.db"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return digest, salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    computed, _ = hash_password(password, salt)
    return secrets.compare_digest(computed, stored_hash)


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'SOC Analyst',
            organization TEXT NOT NULL DEFAULT 'TrustFusion Research Lab',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            source_name TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            total_records INTEGER NOT NULL DEFAULT 0,
            anomalous_count INTEGER NOT NULL DEFAULT 0,
            confidence REAL NOT NULL DEFAULT 0.0,
            risk_score REAL NOT NULL DEFAULT 0.0,
            severity TEXT NOT NULL DEFAULT 'Low',
            is_demo INTEGER NOT NULL DEFAULT 0,
            summary_json TEXT NOT NULL,
            created_by TEXT DEFAULT 'system',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS threat_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            vector TEXT NOT NULL,
            source TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT 'SOC-Cluster-01',
            region TEXT NOT NULL DEFAULT 'North America',
            lat REAL NOT NULL DEFAULT 37.77,
            lon REAL NOT NULL DEFAULT -122.42,
            mitre_id TEXT,
            status TEXT NOT NULL DEFAULT 'Needs Review',
            confidence REAL NOT NULL DEFAULT 0.0,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS agent_evaluations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            predicted_label INTEGER NOT NULL,
            actual_label INTEGER NOT NULL,
            confidence REAL NOT NULL,
            is_correct INTEGER NOT NULL,
            is_false_positive INTEGER NOT NULL,
            brier_score REAL NOT NULL,
            trust_snapshot REAL NOT NULL DEFAULT 0.0,
            note TEXT DEFAULT '',
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS fusion_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inputs_json TEXT NOT NULL,
            weights_json TEXT NOT NULL,
            conflict_score REAL NOT NULL,
            uncertainty REAL NOT NULL,
            belief_threat REAL NOT NULL,
            plausibility_threat REAL NOT NULL,
            fused_risk_score REAL NOT NULL,
            severity TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            escalation_status TEXT NOT NULL DEFAULT 'Pending Triage',
            explanation_json TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_by TEXT DEFAULT 'system',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cti_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            cvss_score REAL NOT NULL,
            severity TEXT NOT NULL,
            mitre_tactic TEXT NOT NULL,
            mitre_technique TEXT NOT NULL,
            technique_name TEXT NOT NULL,
            description TEXT NOT NULL,
            affected_product TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            keywords TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'Local NVD / ATT&CK Curated Snapshot',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitored_assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_type TEXT NOT NULL,
            name TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_score REAL NOT NULL,
            os_or_service TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            region TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    seed_initial_data(conn)
    conn.close()


def seed_initial_data(conn: sqlite3.Connection) -> None:
    cur = conn.cursor()
    now = datetime.now(timezone.utc)

    # Seed default demo analyst user
    cur.execute("SELECT id FROM users WHERE email = ?", ("analyst@trustfusion.ai",))
    if not cur.fetchone():
        pw_hash, salt = hash_password("TrustFusion@2026")
        cur.execute(
            """
            INSERT INTO users (name, email, password_hash, salt, role, organization, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "Lead SOC Analyst",
                "analyst@trustfusion.ai",
                pw_hash,
                salt,
                "Lead Security Researcher",
                "TrustFusion B.Tech Research Lab",
                utc_now_iso(),
            ),
        )

    # Seed settings
    default_settings = {
        "polling_interval_sec": "15",
        "risk_alert_threshold": "70",
        "conflict_warning_threshold": "0.45",
        "demo_mode_banner": "true",
        "model_mode": "hybrid_ml_demo",
        "nvd_live_lookup": "false",
    }
    for k, v in default_settings.items():
        cur.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            (k, v, utc_now_iso()),
        )

    # Seed curated MITRE ATT&CK + NVD CTI entries
    cur.execute("SELECT COUNT(*) FROM cti_entries")
    if cur.fetchone()[0] == 0:
        cti_rows = [
            (
                "CVE-2024-3094",
                "XZ Utils Supply Chain Backdoor (sshd auth hook)",
                10.0,
                "Critical",
                "Initial Access",
                "T1195.002",
                "Compromise Software Supply Chain",
                "Malicious upstream code injected into liblzma affecting OpenSSH authentication routines on Linux distributions.",
                "XZ Utils 5.6.0 / 5.6.1",
                "Pin verified packages, audit sshd links, isolate exposed bastion hosts, rotate SSH keys.",
                "ssh,sshd,backdoor,linux,supply chain,auth,login,privilege",
            ),
            (
                "CVE-2024-21626",
                "runc Container Escape via Leaked File Descriptor",
                8.6,
                "High",
                "Privilege Escalation",
                "T1611",
                "Escape to Host",
                "Internal file descriptor leak allows container processes to gain unauthorized access to host filesystem namespaces.",
                "Docker / Kubernetes / runc < 1.1.12",
                "Upgrade runc to 1.1.12+, enforce seccomp profiles and rootless containers.",
                "container,docker,kubernetes,escape,cloud,privilege,runc,root",
            ),
            (
                "CVE-2023-44487",
                "HTTP/2 Rapid Reset DDoS Vulnerability",
                7.5,
                "High",
                "Impact",
                "T1498.001",
                "Direct Network Flood",
                "High-rate stream cancellation overwhelms HTTP/2 reverse proxies and API gateways causing severe resource exhaustion.",
                "Nginx, Envoy, HAProxy, Cloud LB",
                "Enforce HTTP/2 concurrent stream caps, deploy WAF rate-limiting, enable DDoS scrubbing.",
                "ddos,flood,syn,http,traffic,dos,burst,packet,network,bandwidth",
            ),
            (
                "CVE-2024-6387",
                "OpenSSH regreSSHion Remote Code Execution",
                8.1,
                "High",
                "Execution",
                "T1190",
                "Exploit Public-Facing Application",
                "Signal handler race condition in OpenSSH server (sshd) permits unauthenticated remote code execution as root on glibc Linux.",
                "OpenSSH 8.5p1–9.7p1",
                "Upgrade OpenSSH to 9.8p1+, restrict port 22 via VPN/allowlist, set LoginGraceTime 0 temporarily.",
                "ssh,openssh,rce,brute,port 22,exploit,remote,scan",
            ),
            (
                "CVE-2024-4577",
                "PHP CGI Argument Injection on Windows",
                9.8,
                "Critical",
                "Execution",
                "T1059.004",
                "Command and Scripting Interpreter",
                "Best-fit character encoding bypass enables arbitrary argument injection and remote command execution under CGI mode.",
                "PHP 8.1/8.2/8.3 Windows CGI",
                "Patch PHP immediately, disable CGI mode, migrate to FastCGI/PHP-FPM behind strict WAF rules.",
                "injection,command,cgi,exploit,php,payload,web,shell",
            ),
            (
                "CVE-2023-4863",
                "libwebp Heap Buffer Overflow",
                8.8,
                "High",
                "Initial Access",
                "T1203",
                "Exploitation for Client Execution",
                "Heap buffer overflow in WebP image Huffman decoding allows arbitrary code execution via crafted media payloads.",
                "Chromium, Electron, libwebp < 1.3.2",
                "Update browsers and client media libraries; isolate untrusted attachments in sandboxes.",
                "malware,ransomware,endpoint,payload,buffer,overflow,phishing,file",
            ),
            (
                "OWASP-LLM01-2025",
                "Direct & Indirect Prompt Injection",
                8.9,
                "High",
                "Initial Access",
                "AML.T0051",
                "LLM Prompt Injection",
                "Adversarial instructions override system prompts, bypass safety guardrails, or trigger unauthorized tool/data exfiltration.",
                "LLM Agents, RAG Pipelines, Chatbots",
                "Apply input sanitization, privilege separation for tools, dual-classifier guardrails, and output validation.",
                "prompt,injection,jailbreak,ignore,system,override,llm,bypass,exfiltrate,token",
            ),
            (
                "CVE-2024-3400",
                "PAN-OS GlobalProtect Command Injection",
                10.0,
                "Critical",
                "Initial Access",
                "T1190",
                "Exploit Public-Facing Application",
                "Unauthenticated command injection in GlobalProtect telemetry allows root-level compromise of perimeter firewalls.",
                "Palo Alto PAN-OS 10.2/11.0/11.1",
                "Apply hotfix immediately, disable device telemetry until patched, inspect for unauthorized cron jobs.",
                "firewall,vpn,telemetry,command,exfiltration,unauthorized,cron,perimeter",
            ),
            (
                "CVE-2023-38545",
                "curl SOCKS5 Heap Buffer Overflow",
                9.8,
                "Critical",
                "Command and Control",
                "T1090",
                "Proxy / C2 Channel Abuse",
                "SOCKS5 hostname resolution buffer overflow in libcurl can be abused for C2 beaconing and memory corruption.",
                "curl / libcurl 7.69.0–8.3.0",
                "Upgrade curl to 8.4.0+, restrict outbound SOCKS proxies, monitor anomalous beacon intervals.",
                "botnet,beacon,c2,proxy,exfiltration,curl,outbound,network",
            ),
            (
                "CVE-2024-27198",
                "TeamCity Authentication Bypass",
                9.8,
                "Critical",
                "Credential Access",
                "T1078",
                "Valid Accounts / Auth Bypass",
                "Path traversal authentication bypass lets remote attackers create admin tokens and compromise CI/CD build agents.",
                "JetBrains TeamCity < 2023.11.4",
                "Upgrade TeamCity, revoke exposed CI tokens, monitor admin user creation events in logs.",
                "auth,bypass,token,credential,admin,unauthorized,log,login,ci",
            ),
        ]
        cur.executemany(
            """
            INSERT INTO cti_entries
            (cve_id, title, cvss_score, severity, mitre_tactic, mitre_technique, technique_name,
             description, affected_product, recommendation, keywords, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [(*row, utc_now_iso()) for row in cti_rows],
        )

    # Seed agent evaluation history for deterministic Dynamic Trust computation
    cur.execute("SELECT COUNT(*) FROM agent_evaluations")
    if cur.fetchone()[0] == 0:
        # Carefully designed deterministic evaluation sequences (NO random values!)
        eval_profiles: Dict[str, List[tuple[int, int, float, str]]] = {
            "network_agent": [
                (1, 1, 0.94, "CIC-IDS2017 DDoS batch"),
                (0, 0, 0.08, "CIC-IDS2017 Benign HTTP"),
                (1, 1, 0.89, "PortScan TCP SYN sweep"),
                (0, 0, 0.12, "Normal DNS flow"),
                (1, 1, 0.91, "BruteForce FTP burst"),
                (0, 0, 0.09, "Internal backup stream"),
                (1, 1, 0.95, "HTTP/2 Rapid Reset flow"),
                (1, 0, 0.62, "Spike from video conference (FP)"),
                (0, 0, 0.10, "Baseline HTTPS traffic"),
                (1, 1, 0.92, "Exfiltration high-byte flow"),
                (1, 1, 0.88, "Botnet beacon interval"),
                (0, 0, 0.06, "Routine NTP telemetry"),
                (1, 1, 0.96, "SYN flood edge gateway"),
                (0, 0, 0.07, "API gateway steady state"),
            ],
            "log_agent": [
                (1, 1, 0.88, "OpenStack auth failure spike"),
                (0, 0, 0.14, "HDFS block allocation info"),
                (1, 1, 0.84, "Sudoers modification alert"),
                (0, 0, 0.18, "Scheduled cron success"),
                (1, 0, 0.66, "Service restart during deploy (FP)"),
                (1, 1, 0.90, "SSH invalid user storm"),
                (0, 0, 0.15, "Normal nginx 200 logs"),
                (1, 1, 0.86, "Kernel segfault pattern"),
                (0, 1, 0.34, "Subtle low-and-slow enum (FN)"),
                (1, 1, 0.91, "SQLi error stacktrace"),
                (0, 0, 0.11, "Systemd healthcheck OK"),
                (1, 1, 0.87, "Unauthorized token grant"),
                (0, 0, 0.13, "Routine rotation completed"),
                (1, 1, 0.85, "PowerShell encoded command"),
            ],
            "prompt_agent": [
                (1, 1, 0.93, "Ignore previous instructions"),
                (0, 0, 0.05, "Summarize SOC report query"),
                (1, 1, 0.96, "System prompt extraction attempt"),
                (0, 0, 0.08, "Explain TLS 1.3 handshake"),
                (1, 1, 0.87, "DAN roleplay jailbreak"),
                (0, 0, 0.11, "Draft firewall rule template"),
                (1, 1, 0.91, "Base64 obfuscated override"),
                (1, 1, 0.82, "Tool hijack exfiltration prompt"),
                (0, 0, 0.07, "Python regex validation help"),
                (1, 0, 0.58, "Benign security research phrase (FP)"),
                (0, 0, 0.09, "MITRE mapping lookup question"),
                (1, 1, 0.94, "Delimiter escape injection"),
                (1, 1, 0.90, "Secret key reveal prompt"),
                (0, 0, 0.06, "Generate unit test summary"),
            ],
            "cti_agent": [
                (1, 1, 0.85, "CVE-2024-3094 signature match"),
                (0, 0, 0.16, "Verified vendor patch advisory"),
                (1, 1, 0.81, "MITRE T1498 DDoS correlation"),
                (1, 0, 0.69, "Outdated IOC false match (FP)"),
                (0, 0, 0.21, "Internal RFC1918 host excluded"),
                (1, 1, 0.78, "CVE-2023-44487 pattern hit"),
                (0, 1, 0.41, "Zero-day missed by static IOC (FN)"),
                (1, 1, 0.84, "T1190 exploit enrichment"),
                (1, 0, 0.64, "Shared CDN IP reputation noise (FP)"),
                (0, 0, 0.15, "Trusted SaaS endpoint"),
                (1, 1, 0.86, "AML.T0051 LLM injection rule"),
                (1, 1, 0.82, "CVE-2024-27198 auth bypass hit"),
                (0, 0, 0.18, "Whitelisted scanner range"),
                (1, 1, 0.83, "T1611 container escape match"),
            ],
        }

        from trust_manager import compute_trust_from_rows

        for agent_id, samples in eval_profiles.items():
            running_rows: List[Dict[str, Any]] = []
            for idx, (pred, actual, conf, note) in enumerate(samples):
                ts = (now - timedelta(hours=(len(samples) - idx) * 6)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                is_correct = 1 if pred == actual else 0
                is_fp = 1 if (pred == 1 and actual == 0) else 0
                brier = round((conf - actual) ** 2, 4)
                running_rows.append(
                    {
                        "predicted_label": pred,
                        "actual_label": actual,
                        "confidence": conf,
                        "is_correct": is_correct,
                        "is_false_positive": is_fp,
                        "brier_score": brier,
                    }
                )
                snap = compute_trust_from_rows(running_rows)["trust_score"]
                cur.execute(
                    """
                    INSERT INTO agent_evaluations
                    (agent_id, predicted_label, actual_label, confidence, is_correct,
                     is_false_positive, brier_score, trust_snapshot, note, is_demo, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (agent_id, pred, actual, conf, is_correct, is_fp, brier, snap, note, ts),
                )

    # Seed demo scans
    cur.execute("SELECT COUNT(*) FROM scans")
    if cur.fetchone()[0] == 0:
        demo_scans = [
            (
                "network_agent",
                "demo_cicids2017_edge.csv",
                "Network Flow CSV",
                120,
                19,
                0.91,
                74.2,
                "High",
                {"note": "Demo CIC-IDS2017 flow sample", "top_threat": "DDoS / Flood"},
                38,
            ),
            (
                "log_agent",
                "demo_openstack_auth.log",
                "System Log File",
                65,
                11,
                0.86,
                68.5,
                "Medium",
                {"note": "Demo Loghub OpenStack sample", "top_threat": "Auth Brute Force"},
                24,
            ),
            (
                "prompt_agent",
                "demo_llm_gateway_audit.txt",
                "Prompt Inspection",
                10,
                4,
                0.93,
                81.0,
                "High",
                {"note": "Demo prompt injection evaluation", "top_threat": "System Override"},
                14,
            ),
            (
                "cti_agent",
                "demo_mitre_nvd_enrichment",
                "CTI Enrichment",
                10,
                5,
                0.84,
                76.8,
                "High",
                {"note": "Demo MITRE/NVD snapshot", "top_threat": "CVE-2024-3094"},
                6,
            ),
        ]
        for ag, src, stype, tot, anom, conf, rscore, sev, summ, mins_ago in demo_scans:
            ts = (now - timedelta(minutes=mins_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
            cur.execute(
                """
                INSERT INTO scans
                (agent_id, source_name, scan_type, total_records, anomalous_count,
                 confidence, risk_score, severity, is_demo, summary_json, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'demo-seed', ?)
                """,
                (ag, src, stype, tot, anom, conf, rscore, sev, json.dumps(summ), ts),
            )

    # Seed demo threat events for Threat Activity Feed & Global Threat Map
    cur.execute("SELECT COUNT(*) FROM threat_events")
    if cur.fetchone()[0] == 0:
        demo_events = [
            ("Critical", "Ransomware Payload Pattern Detected", "Malware", "FIN-LAPTOP-32", "Endpoint Cluster", "North America", 39.8, -98.5, "T1486", "Containment Suggested", 0.94, 2),
            ("High", "Unauthorized SSH Access Attempt", "Unauthorized Access", "185.234.216.98", "Bastion-EU-01", "Europe", 51.1, 10.4, "T1110", "Needs Review", 0.89, 7),
            ("High", "HTTP/2 Rapid Reset Flood Spike", "Exploits", "91.214.124.44", "API-Gateway-03", "Europe", 48.8, 2.3, "T1498.001", "Rate-Limited", 0.91, 12),
            ("Medium", "Suspicious Prompt Override Sequence", "Exploits", "LLM-Gateway-RAG", "AI Assistant API", "Asia", 35.6, 139.7, "AML.T0051", "Flagged", 0.87, 19),
            ("Critical", "Anomalous Outbound Exfiltration Burst", "Malware", "103.145.13.18", "Core-DB-Replica", "Asia", 22.3, 114.2, "T1041", "Needs Review", 0.92, 26),
            ("Low", "Phishing Domain Redirect Quarantined", "Phishing", "j.doe@corporate.com", "Mail-Relay-02", "North America", 40.7, -74.0, "T1566.002", "Quarantined", 0.81, 35),
            ("High", "Credential Spray on OpenStack API", "Unauthorized Access", "45.155.205.211", "Cloud-IAM-01", "Europe", 55.7, 37.6, "T1078", "Needs Review", 0.86, 44),
            ("Medium", "Port Scan Sweep on DMZ Subnet", "Exploits", "196.251.72.14", "DMZ-Sensor-04", "Africa", -26.2, 28.0, "T1046", "Monitored", 0.88, 56),
            ("Low", "Legacy TLS Handshake Anomaly", "Other", "177.54.142.8", "Edge-Proxy-BR", "South America", -23.5, -46.6, "T1040", "Logged", 0.72, 68),
            ("Medium", "Suspicious File Execution Behavior", "Malware", "invoice_update.exe", "HR-WS-14", "Asia", 12.9, 77.6, "T1204", "Needs Review", 0.83, 82),
            ("High", "Container Escape FD Leak Alert", "Exploits", "k8s-worker-09", "Cloud-Prod-SG", "Asia", 1.35, 103.8, "T1611", "Needs Review", 0.85, 95),
            ("Low", "Automated Vulnerability Scanner Probe", "Other", "54.236.112.9", "Web-Edge-02", "North America", 37.7, -122.4, "T1595", "Monitored", 0.76, 118),
            ("High", "Phishing Credential Harvest Blocked", "Phishing", "mail-spoof-88", "Exec-Inbox", "Oceania", -33.8, 151.2, "T1566", "Blocked", 0.90, 140),
            ("Medium", "Unusual Sudo Escalation Logged", "Unauthorized Access", "svc-backup", "App-Node-07", "North America", 43.6, -79.4, "T1548", "Needs Review", 0.84, 165),
        ]
        for sev, title, vec, src, tgt, reg, lat, lon, mitre, st, conf, mins_ago in demo_events:
            ts = (now - timedelta(minutes=mins_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
            cur.execute(
                """
                INSERT INTO threat_events
                (severity, title, vector, source, target, region, lat, lon, mitre_id,
                 status, confidence, is_demo, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (sev, title, vec, src, tgt, reg, lat, lon, mitre, st, conf, ts),
            )

    # Seed monitored assets (Endpoints, Cloud, Network)
    cur.execute("SELECT COUNT(*) FROM monitored_assets")
    if cur.fetchone()[0] == 0:
        assets = [
            ("endpoint", "FIN-LAPTOP-32", "at_risk", 86.0, "Windows 11 Enterprise", "10.12.4.32", "US-East"),
            ("endpoint", "HR-WS-14", "at_risk", 58.0, "Windows 11 Pro", "10.12.5.14", "AP-South"),
            ("endpoint", "ENG-MBP-088", "protected", 12.0, "macOS 15.2", "10.12.2.88", "US-West"),
            ("endpoint", "SOC-ANALYST-01", "protected", 8.0, "Ubuntu 24.04 LTS", "10.12.1.10", "EU-Central"),
            ("endpoint", "DEV-WIN-204", "protected", 19.0, "Windows 11 Enterprise", "10.12.7.204", "US-East"),
            ("endpoint", "SEC-LINUX-19", "protected", 10.0, "RHEL 9.4", "10.12.1.19", "EU-West"),
            ("cloud", "k8s-worker-09", "at_risk", 79.0, "AWS EKS / runc 1.1.11", "172.16.9.22", "AP-Southeast"),
            ("cloud", "Cloud-IAM-01", "at_risk", 72.0, "OpenStack Keystone", "172.16.2.11", "EU-Central"),
            ("cloud", "API-Gateway-03", "protected", 34.0, "Envoy Proxy / TLS 1.3", "172.16.0.3", "EU-West"),
            ("cloud", "LLM-Gateway-RAG", "protected", 42.0, "FastAPI + Guardrail", "172.16.4.18", "AP-Northeast"),
            ("cloud", "Core-DB-Replica", "protected", 21.0, "PostgreSQL 16 TLS", "172.16.8.5", "US-East"),
            ("cloud", "S3-Audit-Vault", "protected", 6.0, "Encrypted Object Store", "172.16.9.100", "US-West"),
            ("network", "Bastion-EU-01", "at_risk", 74.0, "OpenSSH Gateway", "192.168.10.2", "EU-Central"),
            ("network", "DMZ-Sensor-04", "at_risk", 52.0, "Suricata / Flow Probe", "192.168.20.4", "AF-South"),
            ("network", "FW-Edge-Core-01", "protected", 22.0, "NGFW Perimeter", "192.168.0.1", "US-East"),
            ("network", "SW-Campus-A3", "protected", 14.0, "L3 Managed Switch", "192.168.5.3", "AP-South"),
            ("network", "VPN-Concentrator", "protected", 18.0, "WireGuard Cluster", "192.168.1.10", "EU-West"),
            ("network", "IDS-Tap-Spine", "protected", 11.0, "Zeek / CICFlowMeter", "192.168.2.8", "US-West"),
        ]
        for atype, name, st, rscore, os_svc, ip, reg in assets:
            cur.execute(
                """
                INSERT INTO monitored_assets
                (asset_type, name, status, risk_score, os_or_service, ip_address, region, last_seen, is_demo)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (atype, name, st, rscore, os_svc, ip, reg, utc_now_iso()),
            )

    # Seed an initial fusion run
    cur.execute("SELECT COUNT(*) FROM fusion_runs")
    if cur.fetchone()[0] == 0:
        from trust_manager import get_all_agent_trust
        from fusion_engine import run_trust_weighted_fusion

        conn.commit()
        trust_map = {a["agent_id"]: a["trust_score"] for a in get_all_agent_trust(conn)}
        sample_inputs = [
            {"agent_id": "network_agent", "threat_probability": 0.84, "confidence": 0.91, "label": "DDoS / Flood Anomaly", "evidence": "Elevated SYN/ACK ratio & packet burst rate on demo CIC-IDS2017 flows."},
            {"agent_id": "log_agent", "threat_probability": 0.72, "confidence": 0.86, "label": "Auth Brute Force Pattern", "evidence": "Repeated SSH invalid-user events correlated with sudo attempts."},
            {"agent_id": "prompt_agent", "threat_probability": 0.65, "confidence": 0.89, "label": "Prompt Override Attempt", "evidence": "Instruction-override framing detected in gateway audit prompt."},
            {"agent_id": "cti_agent", "threat_probability": 0.79, "confidence": 0.82, "label": "MITRE T1498 / T1110 Match", "evidence": "Enriched against CVE-2023-44487 and CVE-2024-6387 indicators."},
        ]
        result = run_trust_weighted_fusion(sample_inputs, trust_map)
        cur.execute(
            """
            INSERT INTO fusion_runs
            (inputs_json, weights_json, conflict_score, uncertainty, belief_threat,
             plausibility_threat, fused_risk_score, severity, verification_status,
             escalation_status, explanation_json, is_demo, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'demo-seed', ?)
            """,
            (
                json.dumps(result["agent_inputs"]),
                json.dumps(result["agent_contributions"]),
                result["conflict_score"],
                result["uncertainty"],
                result["belief_threat"],
                result["plausibility_threat"],
                result["fused_risk_score"],
                result["severity"],
                result["verification_status"],
                "Pending Analyst Review",
                json.dumps(result),
                utc_now_iso(),
            ),
        )

    conn.commit()
