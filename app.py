"""
ThreatWeave — Evidence-Linked Threat Intelligence Platform
Single-file Streamlit app. No API keys. No model downloads. Runs fully offline.

Run:
    pip install -r requirements.txt
    streamlit run app.py

The app auto-loads a realistic baseline corpus and starts a live ingestion
simulation immediately. Pause it, inject scenarios, or submit your own intel.

Demo data: hand-curated summaries of publicly reported activity (MITRE ATT&CK,
CISA/KEV-style advisories, well-known vendor research) + continuously generated
synthetic reports. Connectors are simulated; no external fetching occurs.
"""

import streamlit as st
import pandas as pd
import numpy as np
import networkx as nx
import plotly.graph_objects as go
import plotly.express as px
import re
import json
import time
import math
import random
import hashlib
import uuid
import html as H
from datetime import datetime, timezone
from collections import defaultdict, deque
from urllib.parse import urlparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

st.set_page_config(page_title="ThreatWeave — Threat Intelligence Graph",
                   page_icon="🕸️", layout="wide")

st.markdown("""
<style>
.tw-title{font-size:32px;font-weight:800;line-height:1.1;
  background:linear-gradient(90deg,#6366f1,#22d3ee,#ec4899);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;display:inline;}
.feed-item{border-left:3px solid #6366f1;padding:5px 10px;margin:4px 0;
  background:rgba(99,102,241,.07);border-radius:6px;font-size:13px;}
.feed-time{color:#94a3b8;font-size:11px;font-family:monospace;margin-right:6px;}
.chip{padding:2px 9px;border-radius:12px;font-size:12px;margin:2px;display:inline-block;border:1px solid;}
.live-dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#22c55e;
  margin-right:6px;animation:pulse 1.4s infinite;}
@keyframes pulse{0%{opacity:1}50%{opacity:.25}100%{opacity:1}}
div[data-testid="stMetric"]{background:rgba(99,102,241,.06);
  border:1px solid rgba(99,102,241,.18);padding:10px 12px;border-radius:10px;}
.mono{font-family:monospace;font-size:12px;}
</style>
""", unsafe_allow_html=True)

# ============================================================================
# CATALOGS — public-knowledge base (illustrative demo data)
# ============================================================================
NODE_COLORS = {
    "actor": "#ef4444", "malware": "#f97316", "tool": "#eab308",
    "vulnerability": "#a855f7", "product": "#64748b", "technique": "#3b82f6",
    "indicator": "#22d3ee", "campaign": "#ec4899", "sector": "#22c55e",
    "mitigation": "#14b8a6",
}
TYPE_ICONS = {"actor": "🎭", "malware": "🦠", "tool": "🔧", "vulnerability": "🐞",
              "product": "📦", "technique": "🧭", "indicator": "🧬",
              "campaign": "🎯", "sector": "🏢", "mitigation": "🛡️"}
CORR_TYPES = {"actor", "malware", "campaign", "indicator"}

SOURCES = {
    "CISA Advisories":  {"type": "Government advisory", "reliability": 0.95, "format": "JSON / STIX"},
    "NVD":              {"type": "Vulnerability feed",  "reliability": 0.97, "format": "CVE JSON"},
    "MITRE ATT&CK":     {"type": "Knowledge base",      "reliability": 0.99, "format": "STIX 2.1"},
    "Vendor Research":  {"type": "Threat report",       "reliability": 0.85, "format": "PDF / HTML"},
    "ISAC Sharing":     {"type": "Sector sharing",      "reliability": 0.88, "format": "STIX / TAXII"},
    "Abuse Feeds":      {"type": "IOC feed",            "reliability": 0.78, "format": "CSV"},
    "OSINT Community":  {"type": "Community feed",      "reliability": 0.62, "format": "Text / paste"},
}

MITIGATIONS = {
    "M1051": "Update Software", "M1016": "Vulnerability Scanning",
    "M1030": "Network Segmentation", "M1032": "Multi-factor Authentication",
    "M1026": "Privileged Account Management", "M1038": "Execution Prevention",
    "M1049": "Antivirus/Antimalware", "M1017": "User Training",
    "M1053": "Data Backup", "M1031": "Network Intrusion Prevention",
    "M1040": "Behavior Prevention on Endpoint",
}
MIT_ALIASES = {
    "M1032": ["MFA", "multi-factor authentication"], "M1051": ["patching", "apply vendor updates"],
    "M1030": ["network segmentation"], "M1017": ["user training", "security awareness"],
    "M1053": ["backups", "offline backups"], "M1049": ["antivirus"],
    "M1038": ["application control"], "M1031": ["IPS"],
}

TECHNIQUES = {
    "T1566":     {"name": "Phishing", "tactic": "Initial Access", "mitigations": ["M1017", "M1049"]},
    "T1566.001": {"name": "Spearphishing Attachment", "tactic": "Initial Access", "mitigations": ["M1049", "M1017"]},
    "T1190":     {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "mitigations": ["M1051", "M1016", "M1030"]},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution", "mitigations": ["M1038", "M1026"]},
    "T1003.001": {"name": "LSASS Memory", "tactic": "Credential Access", "mitigations": ["M1026", "M1040"]},
    "T1486":     {"name": "Data Encrypted for Impact", "tactic": "Impact", "mitigations": ["M1053", "M1040"]},
    "T1490":     {"name": "Inhibit System Recovery", "tactic": "Impact", "mitigations": ["M1053", "M1026"]},
    "T1078":     {"name": "Valid Accounts", "tactic": "Defense Evasion", "mitigations": ["M1032", "M1026"]},
    "T1133":     {"name": "External Remote Services", "tactic": "Initial Access", "mitigations": ["M1032", "M1030"]},
    "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control", "mitigations": ["M1031"]},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "Lateral Movement", "mitigations": ["M1032", "M1030"]},
    "T1055":     {"name": "Process Injection", "tactic": "Defense Evasion", "mitigations": ["M1040"]},
    "T1204.002": {"name": "Malicious File", "tactic": "Execution", "mitigations": ["M1017", "M1038"]},
    "T1027":     {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "mitigations": ["M1049", "M1040"]},
    "T1041":     {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "mitigations": ["M1031"]},
    "T1621":     {"name": "MFA Request Generation", "tactic": "Credential Access", "mitigations": ["M1032", "M1017"]},
    "T1485":     {"name": "Data Destruction", "tactic": "Impact", "mitigations": ["M1053"]},
    "T1210":     {"name": "Exploitation of Remote Services", "tactic": "Lateral Movement", "mitigations": ["M1030", "M1051"]},
}
TECH_NAME_ALIASES = {"T1566": ["phishing"], "T1566.001": ["spearphishing attachment"],
                    "T1059.001": ["PowerShell"], "T1021.001": ["RDP"],
                    "T1003.001": ["LSASS"], "T1486": ["ransomware encryption"]}

PRODUCTS = {
    "prod:log4j":     ("Apache Log4j", ["Log4j"]),
    "prod:exchange":  ("Microsoft Exchange Server", ["Exchange Server", "Microsoft Exchange"]),
    "prod:moveit":    ("MOVEit Transfer", ["MOVEit"]),
    "prod:netscaler": ("Citrix NetScaler", ["NetScaler", "Citrix ADC"]),
    "prod:panos":     ("PAN-OS GlobalProtect", ["GlobalProtect", "PAN-OS"]),
    "prod:fortios":   ("Fortinet FortiOS", ["FortiOS"]),
    "prod:ivanti":    ("Ivanti Connect Secure", ["Ivanti"]),
    "prod:outlook":   ("Microsoft Outlook", ["Outlook"]),
    "prod:smbv1":     ("Microsoft SMBv1", ["SMBv1"]),
    "prod:mshtml":    ("Microsoft MSHTML", ["MSHTML"]),
    "prod:netlogon":  ("Microsoft Netlogon", ["Netlogon"]),
}

CVES = {
    "CVE-2021-44228": {"product": "Apache Log4j", "product_id": "prod:log4j", "cvss": 10.0, "kev": True, "technique": "T1190", "desc": "Log4Shell — RCE via JNDI lookup in Log4j."},
    "CVE-2021-26855": {"product": "Microsoft Exchange Server", "product_id": "prod:exchange", "cvss": 9.8, "kev": True, "technique": "T1190", "desc": "ProxyLogon SSRF enabling unauthenticated access."},
    "CVE-2023-34362": {"product": "MOVEit Transfer", "product_id": "prod:moveit", "cvss": 9.8, "kev": True, "technique": "T1190", "desc": "SQL injection in MOVEit Transfer, mass-exploited."},
    "CVE-2023-4966":  {"product": "Citrix NetScaler", "product_id": "prod:netscaler", "cvss": 9.4, "kev": True, "technique": "T1190", "desc": "Citrix Bleed — session token leakage."},
    "CVE-2024-3400":  {"product": "PAN-OS GlobalProtect", "product_id": "prod:panos", "cvss": 10.0, "kev": True, "technique": "T1190", "desc": "Command injection in GlobalProtect."},
    "CVE-2022-42475": {"product": "Fortinet FortiOS", "product_id": "prod:fortios", "cvss": 9.8, "kev": True, "technique": "T1190", "desc": "Heap overflow in FortiOS SSL-VPN."},
    "CVE-2024-21887": {"product": "Ivanti Connect Secure", "product_id": "prod:ivanti", "cvss": 9.8, "kev": True, "technique": "T1190", "desc": "Command injection in Ivanti web components."},
    "CVE-2023-23397": {"product": "Microsoft Outlook", "product_id": "prod:outlook", "cvss": 9.8, "kev": True, "technique": "T1566", "desc": "Outlook NTLM relay via crafted reminder."},
    "CVE-2020-1472":  {"product": "Microsoft Netlogon", "product_id": "prod:netlogon", "cvss": 10.0, "kev": True, "technique": "T1078", "desc": "ZeroLogon — Netlogon privilege escalation."},
    "CVE-2017-0144":  {"product": "Microsoft SMBv1", "product_id": "prod:smbv1", "cvss": 8.1, "kev": True, "technique": "T1210", "desc": "EternalBlue — SMBv1 remote code execution."},
    "CVE-2021-40444": {"product": "Microsoft MSHTML", "product_id": "prod:mshtml", "cvss": 7.8, "kev": True, "technique": "T1204.002", "desc": "MSHTML RCE via malicious Office documents."},
}

MALWARE = {
    "Emotet": "Modular loader/botnet, primary initial-access broker.",
    "TrickBot": "Modular banking trojan and intrusion platform.",
    "QakBot": "Banking trojan and loader, prolific phishing delivery.",
    "IcedID": "Banking trojan used for initial access brokerage.",
    "BazarLoader": "Loader associated with Conti operations.",
    "SUNBURST": "Supply-chain backdoor in SolarWinds Orion.",
    "WellMess": "Lightweight .NET/Go backdoor used by APT29.",
    "PlugX": "Modular RAT widely used by China-nexus groups.",
    "ShadowPad": "Modular backdoor sold in underground markets.",
    "Industroyer": "ICS-targeting malware for power grid disruption.",
    "BlackEnergy": "Trojan used in destructive energy-sector attacks.",
    "NotPetya": "Destructive wiper masquerading as ransomware.",
    "WannaCry": "Self-propagating ransomware worm (EternalBlue).",
    "Ryuk": "Targeted ransomware deployed post-intrusion.",
    "Conti": "Ransomware-as-a-service, human-operated.",
    "LockBit 3.0": "LockBit Black ransomware variant.",
    "Cl0p ransomware": "Extortion-focused ransomware, mass-exploitation ops.",
    "BlackCat": "ALPHV — Rust-based ransomware-as-a-service.",
    "KV-botnet": "SOHO router botnet used for covert relay.",
    "AppleJeus": "Trojanized crypto trading applications.",
    "Carbanak": "Backdoor used in financial intrusions.",
    "X-Agent": "Modular espionage implant.",
}
MAL_ALIASES = {"BlackCat": ["ALPHV"], "LockBit 3.0": ["LockBit Black"],
               "Cl0p ransomware": ["Clop ransomware"], "KV-botnet": ["KV botnet"]}
TOOLS = {
    "Cobalt Strike": "Commercial adversary-simulation framework, widely abused.",
    "Mimikatz": "Credential-dumping utility.",
    "PsExec": "Sysinternals remote execution tool, abused for lateral movement.",
    "Sliver": "Open-source C2 framework.",
    "Rclone": "Sync utility abused for bulk exfiltration.",
}

ACTORS = {
    "APT29": {"aliases": ["Cozy Bear", "Midnight Blizzard", "The Dukes"], "origin": "Russia", "motivation": "Espionage",
              "sectors": ["Government", "Technology", "Defense"], "malware": ["SUNBURST", "WellMess"], "tools": ["Cobalt Strike"],
              "techniques": ["T1566.001", "T1078", "T1027"], "vulns": ["CVE-2021-26855"]},
    "APT28": {"aliases": ["Fancy Bear", "Sofacy"], "origin": "Russia", "motivation": "Espionage",
              "sectors": ["Government", "Defense"], "malware": ["X-Agent"], "tools": ["Mimikatz"],
              "techniques": ["T1566", "T1003.001"], "vulns": ["CVE-2023-23397"]},
    "APT41": {"aliases": ["Barium", "Winnti"], "origin": "China", "motivation": "Espionage / Financial",
              "sectors": ["Technology", "Healthcare", "Telecom"], "malware": ["PlugX", "ShadowPad"], "tools": ["Cobalt Strike", "Mimikatz"],
              "techniques": ["T1190", "T1055"], "vulns": ["CVE-2021-44228", "CVE-2021-40444"]},
    "Lazarus Group": {"aliases": ["Hidden Cobra", "APT38"], "origin": "North Korea", "motivation": "Financial",
              "sectors": ["Cryptocurrency", "Finance", "Defense"], "malware": ["AppleJeus"], "tools": [],
              "techniques": ["T1566.001", "T1204.002"], "vulns": ["CVE-2021-44228"]},
    "Sandworm": {"aliases": ["Voodoo Bear", "IRIDIUM"], "origin": "Russia", "motivation": "Disruption",
              "sectors": ["Energy", "Government"], "malware": ["Industroyer", "BlackEnergy", "NotPetya"], "tools": ["PsExec"],
              "techniques": ["T1485", "T1486", "T1210"], "vulns": ["CVE-2017-0144", "CVE-2020-1472"]},
    "Volt Typhoon": {"aliases": ["Vanguard Panda"], "origin": "China", "motivation": "Pre-positioning",
              "sectors": ["Telecom", "Government", "Energy"], "malware": ["KV-botnet"], "tools": [],
              "techniques": ["T1078", "T1133", "T1059.001"], "vulns": ["CVE-2022-42475"]},
    "FIN7": {"aliases": ["Carbanak Group"], "origin": "Undisclosed", "motivation": "Financial",
              "sectors": ["Retail", "Finance"], "malware": ["Carbanak"], "tools": ["Cobalt Strike"],
              "techniques": ["T1566.001", "T1059.001"], "vulns": ["CVE-2021-40444"]},
    "LockBit": {"aliases": ["LockBit gang"], "origin": "Undisclosed", "motivation": "Extortion",
              "sectors": ["Manufacturing", "Healthcare", "Finance"], "malware": ["LockBit 3.0"], "tools": ["Mimikatz", "PsExec"],
              "techniques": ["T1486", "T1490", "T1021.001"], "vulns": ["CVE-2023-4966", "CVE-2024-21887"]},
    "Cl0p": {"aliases": ["Clop"], "origin": "Undisclosed", "motivation": "Extortion",
              "sectors": ["Finance", "Technology", "Healthcare"], "malware": ["Cl0p ransomware"], "tools": [],
              "techniques": ["T1190", "T1486", "T1041"], "vulns": ["CVE-2023-34362"]},
    "Scattered Spider": {"aliases": ["UNC3944", "Oktapus"], "origin": "Undisclosed", "motivation": "Extortion / Espionage",
              "sectors": ["Finance", "Technology", "Telecom"], "malware": ["BlackCat"], "tools": ["Mimikatz"],
              "techniques": ["T1621", "T1078"], "vulns": []},
    "Wizard Spider": {"aliases": ["Grim Spider"], "origin": "Undisclosed", "motivation": "Extortion",
              "sectors": ["Healthcare", "Finance", "Manufacturing"], "malware": ["TrickBot", "Conti", "Ryuk", "BazarLoader"],
              "tools": ["Cobalt Strike", "Mimikatz"], "techniques": ["T1566.001", "T1486", "T1003.001"],
              "vulns": ["CVE-2021-44228", "CVE-2020-1472"]},
    "Mummy Spider": {"aliases": ["TA542"], "origin": "Undisclosed", "motivation": "Initial access brokerage",
              "sectors": ["Finance", "Healthcare", "Manufacturing"], "malware": ["Emotet"], "tools": [],
              "techniques": ["T1566.001", "T1027"], "vulns": []},
}

SECTORS = {
    "Healthcare": ["healthcare", "hospital", "hospitals"],
    "Finance": ["finance", "financial", "banking", "financial services"],
    "Technology": ["technology", "software vendor", "tech companies"],
    "Government": ["government", "public sector", "government agencies", "municipal"],
    "Energy": ["energy", "utility", "utilities", "power grid"],
    "Telecom": ["telecom", "telecommunications"],
    "Manufacturing": ["manufacturing", "industrial"],
    "Education": ["education", "university", "universities"],
    "Retail": ["retail", "hospitality"],
    "Defense": ["defense", "military"],
    "Cryptocurrency": ["cryptocurrency", "crypto", "crypto exchanges", "blockchain"],
}

CAMPAIGN_SEEDS = {
    "Operation Coastal Fog": {"actor": "Volt Typhoon"},
    "MOVEit Mass Exploitation": {"actor": "Cl0p"},
    "Healthcare Ransom Wave": {"actor": "Wizard Spider"},
    "Citrix Bleed Extortion": {"actor": "LockBit"},
}
ACTOR_CAMPAIGN = {v["actor"]: k for k, v in CAMPAIGN_SEEDS.items()}

DETECTIONS = {
    "T1566.001": "Email gateway: block executable attachments, sandbox Office documents, alert on macro-enabled files from external senders.",
    "T1190": "WAF + reverse-proxy logs: alert on exploitation URI patterns; monitor child processes of internet-facing services (e.g., w3wp.exe → cmd.exe).",
    "T1003.001": "EDR / Sysmon EID 10: alert on non-system processes opening lsass.exe with PROCESS_VM_READ.",
    "T1486": "Canary files + mass file-modification velocity alerts; detect 'vssadmin delete shadows' and bcdedit recovery tampering.",
    "T1059.001": "Script Block Logging (EID 4104): flag -enc, DownloadString, AMSI-bypass patterns; enforce Constrained Language Mode.",
    "T1078": "Impossible-travel analytics, anomalous MFA enrollment, legacy-auth and service-account interactive logon alerts.",
    "T1490": "Alert on shadow-copy deletion, backup-service stops, and recovery-disable commands in rapid sequence.",
    "T1621": "Alert on MFA push bursts / repeated denied pushes followed by a success; enforce number matching.",
}

SCENARIOS = {
    "zeroday":   {"label": "Zero-day exploitation wave", "actors": ["APT41", "Volt Typhoon", "APT28", "Cl0p"],
                  "kinds": ["exploit", "exploit", "infra", "ttp"], "cves": ["CVE-2024-3400", "CVE-2024-21887"]},
    "ransomware": {"label": "Ransomware outbreak", "actors": ["LockBit", "Cl0p", "Wizard Spider", "Scattered Spider", "Mummy Spider"],
                  "kinds": ["ransom", "exploit", "chain", "infra"], "cves": None},
    "phishing":  {"label": "Phishing burst", "actors": ["Mummy Spider", "FIN7", "APT29", "Lazarus Group"],
                  "kinds": ["phish", "phish", "infra", "chain"], "cves": None},
}

# ============================================================================
# ENTITY INDEX + LEXICON (entity resolution / alias tables)
# ============================================================================
def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")

ENTITY_INDEX = {}
LEX = []

def register(eid, name, etype, aliases=(), props=None):
    ENTITY_INDEX[eid] = {"id": eid, "name": name, "type": etype,
                         "aliases": list(aliases), "props": props or {}}
    for a in [name] + list(aliases):
        LEX.append((re.compile(r"\b" + re.escape(a) + r"\b", re.I), eid, len(a)))

for a, p in ACTORS.items():
    register(f"actor:{_slug(a)}", a, "actor", p["aliases"],
             {"origin": p["origin"], "motivation": p["motivation"]})
for m, d in MALWARE.items():
    register(f"mal:{_slug(m)}", m, "malware", MAL_ALIASES.get(m, []), {"desc": d})
for t, d in TOOLS.items():
    register(f"tool:{_slug(t)}", t, "tool", [], {"desc": d})
for c, v in CVES.items():
    register(f"vuln:{c}", c, "vulnerability", [],
             {"cvss": v["cvss"], "kev": v["kev"], "product": v["product"], "desc": v["desc"]})
for pid, (name, al) in PRODUCTS.items():
    register(pid, name, "product", al, {})
for tid, t in TECHNIQUES.items():
    register(f"tech:{tid}", tid, "technique",
             [t["name"]] + TECH_NAME_ALIASES.get(tid, []),
             {"tactic": t["tactic"], "mitigations": t["mitigations"], "name_full": t["name"]})
for mid, name in MITIGATIONS.items():
    register(f"mit:{mid}", name, "mitigation", [mid] + MIT_ALIASES.get(mid, []), {"mid": mid})
for s, al in SECTORS.items():
    register(f"sector:{_slug(s)}", s, "sector", al, {})
for c in CAMPAIGN_SEEDS:
    register(f"camp:{_slug(c)}", c, "campaign", [], {})

LEX_SORTED = sorted(LEX, key=lambda x: -x[2])

def get_ent(eid):
    if eid in ENTITY_INDEX:
        return ENTITY_INDEX[eid]
    if eid.startswith("vuln:"):
        return {"id": eid, "name": eid[5:], "type": "vulnerability", "aliases": [],
                "props": {"cvss": None, "kev": False, "product": "Unknown",
                          "desc": "Observed in ingested intelligence."}}
    if eid.startswith("tech:"):
        return {"id": eid, "name": eid[5:], "type": "technique", "aliases": [],
                "props": {"tactic": "Unknown", "mitigations": [], "name_full": eid[5:]}}
    return None

# ============================================================================
# INDICATOR NORMALIZATION + NLP EXTRACTION
# ============================================================================
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
RE_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_URL = re.compile(r"\bhttps?://[^\s'\"<>\)\]]+", re.I)
RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
RE_H64 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_H40 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_H32 = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_DOM = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|info|biz|xyz|top|cc|ru|cn|io|site|online|club|su|onion|pw|live|host|space|website|fun|icu|tk|ml|ga|cf|gq)\b", re.I)
DOMAIN_WHITELIST = {"mitre.org", "cisa.gov", "nvd.nist.gov", "attack.mitre.org"}

def refang(t):
    t = re.sub(r"hxxp", "http", t, flags=re.I)
    t = t.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    t = re.sub(r"\[\s*dot\s*\]", ".", t, flags=re.I)
    t = t.replace("[:]", ":").replace("[://]", "://")
    t = t.replace("[at]", "@").replace("(at)", "@").replace("[@]", "@")
    return t

def extract_indicators(text):
    found = {}
    def add(t, raw):
        c = raw.strip().lower().rstrip(".,;)") if t != "url" else raw.strip().rstrip(".,;)")
        if t == "domain":
            c = c.rstrip(".")
            if c in DOMAIN_WHITELIST:
                return
        if c:
            found[(t, c)] = {"type": t, "canonical": c, "raw": raw}
    work = text
    for m in RE_EMAIL.finditer(work):
        add("email", m.group())
    work = RE_EMAIL.sub(" ", work)
    for m in RE_URL.finditer(work):
        u = m.group().rstrip(".,;)")
        add("url", u)
        try:
            h = urlparse(u).hostname or ""
            if RE_IP.fullmatch(h):
                add("ip", h)
            elif "." in h:
                add("domain", h)
        except Exception:
            pass
    work = RE_URL.sub(" ", work)
    for m in RE_IP.finditer(work):
        add("ip", m.group())
    work = RE_IP.sub(" ", work)
    for rx, t in [(RE_H64, "sha256"), (RE_H40, "sha1"), (RE_H32, "md5")]:
        for m in rx.finditer(work):
            add(t, m.group())
        work = rx.sub(" ", work)
    for m in RE_DOM.finditer(work):
        add("domain", m.group())
    return list(found.values())

def scan_entities(text):
    masked = text
    ids = {}
    for pat, eid, _ in LEX_SORTED:
        hit = {"v": False}
        def _mask(m):
            hit["v"] = True
            return " " * len(m.group())
        masked = pat.sub(_mask, masked)
        if hit["v"]:
            e = get_ent(eid)
            if e:
                ids[eid] = e
    return ids

def classify_relations(sent, ents, inds):
    s = sent.lower()
    bt = defaultdict(list)
    for eid, e in ents.items():
        bt[e["type"]].append(eid)
    rels = []
    def cue(*words):
        return any(w in s for w in words)
    def add(a, b, r, strength):
        if a != b:
            rels.append((a, b, r, strength, sent.strip()))
    if cue("target", "victim", "aimed", "against", "focused on"):
        for a in bt["actor"] + bt["campaign"]:
            for sec in bt["sector"]:
                add(a, sec, "targets", 0.9)
    if cue("use", "deploy", "leverag", "employ", "utiliz", "installed", "loaded"):
        for a in bt["actor"] + bt["campaign"]:
            for m in bt["malware"] + bt["tool"]:
                add(a, m, "uses", 0.9)
    if cue("associated", "linked", "infrastructure", "responsible"):
        for a in bt["actor"]:
            for m in bt["malware"]:
                add(a, m, "associated-with", 0.7)
    if cue("exploit"):
        for a in bt["actor"] + bt["malware"] + bt["campaign"]:
            for v in bt["vulnerability"]:
                add(a, v, "exploits", 0.9)
    if cue("affect", "impact", "vulnerability", "flaw"):
        for v in bt["vulnerability"]:
            for p in bt["product"]:
                add(v, p, "affects", 0.9)
    if cue("deliver", "drop", "followed by", "loader", "leads to", "preceded"):
        ms = bt["malware"]
        if len(ms) >= 2:
            ordered = sorted(ms, key=lambda m: s.find(ents[m]["name"].lower()))
            add(ordered[0], ordered[1], "delivers", 0.85)
    if cue("maps to", "technique", "t1", "observed", "via", "using", "leverag"):
        for a in bt["actor"] + bt["malware"] + bt["tool"]:
            for t in bt["technique"]:
                add(a, t, "uses-technique", 0.85)
    if cue("attribut", "tracked as", "operated", "cluster"):
        for c in bt["campaign"]:
            for a in bt["actor"]:
                add(c, a, "attributed-to", 0.85)
    if cue("mitigat", "recommend", "protect", "patch", "update", "defend", "harden", "enforce"):
        for m in bt["mitigation"]:
            for t in bt["technique"] + bt["vulnerability"]:
                add(m, t, "mitigates", 0.9)
    for ind in inds:
        owners = bt["malware"] or bt["actor"]
        if ind["type"] in ("ip", "domain", "url"):
            if cue("beacon", "c2", "command", "communicat", "connect", "callback", "exfil", "gateway", "gate.php", "harvest"):
                for o in owners:
                    add(o, f"ioc:{ind['type']}:{ind['canonical']}", "c2", 0.9)
            elif cue("associated", "indicator", "feed", "infrastructure"):
                for o in owners:
                    add(o, f"ioc:{ind['type']}:{ind['canonical']}", "indicates", 0.65)
        elif ind["type"] in ("sha256", "sha1", "md5"):
            if cue("hash", "sample", "payload", "dropped", "attachment", "sha256", "md5"):
                for o in owners:
                    add(o, f"ioc:{ind['type']}:{ind['canonical']}", "artifact", 0.85)
    seen = set()
    out = []
    for r in rels:
        k = (r[0], r[1], r[2])
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out

def extract_all(text):
    ref = refang(text)
    inds = extract_indicators(ref)
    ents = scan_entities(ref)
    for m in RE_CVE.finditer(ref):
        eid = f"vuln:{m.group().upper()}"
        ents[eid] = get_ent(eid)
    for m in RE_TECH.finditer(ref):
        eid = f"tech:{m.group().upper()}"
        ents[eid] = get_ent(eid)
    rels = []
    for sent in re.split(r"(?<=[.!?])\s+", ref):
        if not sent.strip():
            continue
        se = scan_entities(sent)
        for m in RE_CVE.finditer(sent):
            eid = f"vuln:{m.group().upper()}"
            se[eid] = get_ent(eid)
        for m in RE_TECH.finditer(sent):
            eid = f"tech:{m.group().upper()}"
            se[eid] = get_ent(eid)
        si = [i for i in inds if i["canonical"].lower() in sent.lower()]
        rels += classify_relations(sent, se, si)
    return {"refanged": ref, "indicators": inds, "entities": ents, "relations": rels}

# ============================================================================
# CONFIDENCE MODEL
# ============================================================================
def calc_conf(evs, base=1.0):
    """confidence = reliability x corroboration x recency (+prior), capped 0.99"""
    if not evs:
        return 0.5
    rel = max(e["reliability"] for e in evs)
    srcs = len({e["source"] for e in evs})
    corr = 1.0 - math.exp(-(srcs + 1) / 2.0)
    age_d = max(0.0, (time.time() - max(e["ts"] for e in evs)) / 86400.0)
    rec = 0.55 + 0.45 * math.exp(-age_d / 45.0)
    return round(min(0.99, base * rel * (0.40 + 0.60 * corr) * rec + 0.08), 3)

def fmt_dt(ts):
    return datetime.fromtimestamp(ts).strftime("%b %d, %H:%M")

def fmt_clock(ts):
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")

def fmt_age(ts):
    s = max(0, time.time() - ts)
    if s < 90: return f"{int(s)}s ago"
    if s < 5400: return f"{int(s/60)}m ago"
    if s < 129600: return f"{int(s/3600)}h ago"
    return f"{int(s/86400)}d ago"

def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# ============================================================================
# ENGINE — ingestion, dedup, graph construction, correlation, simulation
# ============================================================================
FEED_COLORS = {"ingest": "#22d3ee", "entity": "#a855f7", "ioc": "#22d3ee",
               "edge": "#6366f1", "dedup": "#f59e0b", "corr": "#ec4899",
               "conf": "#22c55e", "system": "#94a3b8"}

class Engine:
    def __init__(self):
        self.rng = random.Random()
        self.graph = nx.Graph()
        self.reports = []
        self.report_by_id = {}
        self.iocs = {}
        self.events = deque(maxlen=250)
        self.dedup_log = deque(maxlen=120)
        self.correlations = deque(maxlen=60)
        self.timeline = deque(maxlen=600)
        self.counters = defaultdict(int)
        self.source_stats = {s: {"count": 0, "last": None} for s in SOURCES}
        self.actor_infra = {}
        self.actor_pairs = set()
        self.pos = {}
        self.version = 0
        self.tick_count = 0
        self.last_tick = time.time()
        self.started = time.time()
        self.report_seq = 1000
        self.prev_kpi = {}
        self._vec = None
        self._mat = None
        self._doc_ids = []
        self._rpt_count = 0
        self._rpt_docs = []
        self._rpt_ids = []
        self._dirty = True

    # ---------------- events ----------------
    def log(self, icon, kind, text, ts=None, live_only=False):
        ts = ts or time.time()
        if live_only and time.time() - ts > 120:
            return
        self.events.append({"ts": ts, "icon": icon, "kind": kind, "text": text})

    # ---------------- graph ops ----------------
    def upsert_node(self, eid, ent, ev):
        new = eid not in self.graph
        if new:
            self.graph.add_node(eid, name=ent["name"], type=ent["type"],
                                props=dict(ent.get("props", {})),
                                aliases=list(ent.get("aliases", [])),
                                evidence=[ev], first_seen=ev["ts"],
                                last_seen=ev["ts"], confidence=calc_conf([ev]))
            self.counters["nodes_added"] += 1
            if ent["type"] in ("actor", "malware", "campaign", "vulnerability"):
                self.log("🆕", "entity", f"New {ent['type']}: {ent['name']}", ev["ts"], True)
        else:
            d = self.graph.nodes[eid]
            d["evidence"] = (d["evidence"] + [ev])[-40:]
            d["last_seen"] = max(d["last_seen"], ev["ts"])
            d["confidence"] = calc_conf(d["evidence"])
        return new

    def link(self, a, b, rel, ev, strength):
        if a not in self.graph or b not in self.graph or a == b:
            return
        if self.graph.has_edge(a, b):
            d = self.graph.edges[a, b]
            d["evidence"] = (d["evidence"] + [ev])[-30:]
            d["strength"] = max(d["strength"], strength)
            d["confidence"] = calc_conf(d["evidence"], d["strength"])
        else:
            self.graph.add_edge(a, b, rel=rel, strength=strength,
                                evidence=[ev], first_seen=ev["ts"],
                                confidence=calc_conf([ev], strength))
            self.counters["edges_added"] += 1
            if rel in ("uses", "exploits", "targets", "delivers", "attributed-to", "c2"):
                self.log("🧩", "edge",
                         f"{self.graph.nodes[a]['name']} —{rel}→ {self.graph.nodes[b]['name']}",
                         ev["ts"], True)

    # ---------------- TF-IDF (semantic search + dedup) ----------------
    def _ensure_tfidf(self):
        if not self._dirty:
            return
        docs, ids = [], []
        for r in self.reports:
            if r["status"] == "active":
                docs.append(r["title"] + ". " + r["body"])
                ids.append("RPT:" + r["id"])
        self._rpt_count = len(docs)
        for n, d in self.graph.nodes(data=True):
            nb = [self.graph.nodes[m]["name"] for m in list(self.graph.neighbors(n))[:12]]
            card = " ".join([d["name"], d["type"]] + d.get("aliases", [])
                            + [str(v) for v in d.get("props", {}).values()] + nb)
            docs.append(card)
            ids.append("ENT:" + n)
        if not docs:
            docs, ids = ["threat intelligence"], ["RPT:none"]
        self._vec = TfidfVectorizer(stop_words="english", ngram_range=(1, 2),
                                    sublinear_tf=True, max_features=20000)
        self._mat = self._vec.fit_transform(docs)
        self._doc_ids = ids
        self._dirty = False

    def search(self, q, k=6):
        self._ensure_tfidf()
        v = self._vec.transform([refang(q)])
        sims = cosine_similarity(v, self._mat)[0]
        order = np.argsort(-sims)[:k]
        return [(self._doc_ids[i], float(sims[i])) for i in order if sims[i] > 0.04]

    # ---------------- ingestion ----------------
    def ingest(self, title, body, source, ts=None, kind="report"):
        ts = ts or time.time()
        rel = SOURCES[source]["reliability"]
        self.report_seq += 1
        rid = f"RPT-{self.report_seq}"
        self._ensure_tfidf()
        dup_of, sim = None, 0.0
        if self._rpt_count > 3:
            v = self._vec.transform([title + ". " + body])
            sims = cosine_similarity(v, self._mat[:, :] if False else self._mat)[0][:self._rpt_count]
            j = int(np.argmax(sims))
            sim = float(sims[j])
            if sim >= 0.88:
                dup_of = self._rpt_ids[j] if hasattr(self, "_rpt_ids") else None
                if dup_of is None:
                    dup_of = self._doc_ids[j][4:]
        canonical_rid = dup_of or rid
        ex = extract_all(body)
        rec = {"id": rid, "title": title, "body": body, "source": source, "ts": ts,
               "reliability": rel, "kind": kind,
               "status": "duplicate" if dup_of else "active",
               "dup_of": dup_of, "sim": round(sim, 3),
               "n_ent": len(ex["entities"]), "n_ioc": len(ex["indicators"]),
               "n_rel": len(ex["relations"])}
        self.reports.append(rec)
        self.report_by_id[rid] = rec
        ev_base = {"report": canonical_rid, "source": source, "ts": ts, "reliability": rel}
        if dup_of:
            self.counters["dedup"] += 1
            self.dedup_log.append({"ts": ts, "dup": rid, "canonical": dup_of,
                                   "sim": round(sim, 3), "source": source})
            self.log("♻️", "dedup",
                     f"Deduplicated {rid} → {dup_of} (cosine {sim:.2f}); merged as corroborating source", ts, True)
        else:
            self._rpt_docs.append(title + ". " + body)
            if not hasattr(self, "_rpt_ids"):
                self._rpt_ids = []
            self._rpt_ids.append(rid)
            self.counters["accepted"] += 1
            self.log("📥", "ingest", f"[{source}] {title}", ts, True)
        for eid, ent in ex["entities"].items():
            self.upsert_node(eid, ent, {**ev_base, "snippet": title})
        self.counters["ent_mentions"] += len(ex["entities"])
        for ind in ex["indicators"]:
            iid = f"ioc:{ind['type']}:{ind['canonical']}"
            ent = {"id": iid, "name": ind["canonical"], "type": "indicator",
                   "aliases": [], "props": {"ind_type": ind["type"]}}
            prior_sources = set(self.iocs.get(ind["canonical"], {}).get("sources", set()))
            new = self.upsert_node(iid, ent, {**ev_base, "snippet": title})
            reg = self.iocs.setdefault(ind["canonical"],
                                       {"type": ind["type"], "first_seen": ts,
                                        "last_seen": ts, "sources": set(), "reports": set()})
            reg["last_seen"] = max(reg["last_seen"], ts)
            reg["sources"].add(source)
            reg["reports"].add(canonical_rid)
            if new:
                self.counters["iocs_added"] += 1
                self.log("🧬", "ioc", f"New {ind['type']} indicator: {ind['canonical']}", ts, True)
            elif source not in prior_sources and len(reg["sources"]) in (2, 3, 4):
                self.log("📈", "conf",
                         f"{ind['canonical']} corroborated by {source} "
                         f"({len(reg['sources'])} sources, conf {self.graph.nodes[iid]['confidence']:.2f})", ts, True)
        self.counters["ioc_mentions"] += len(ex["indicators"])
        for a, b, r, strength, sent in ex["relations"]:
            self.link(a, b, r, {**ev_base, "snippet": sent}, strength)
        self.counters["rel_mentions"] += len(ex["relations"])
        self.counters["reports"] += 1
        self.timeline.append((ts, kind))
        self.source_stats[source]["count"] += 1
        self.source_stats[source]["last"] = ts
        self._dirty = True
        self._correlate(ts)
        self.version += 1
        return rid

    # ---------------- campaign correlation ----------------
    def _correlate(self, ts):
        sub = self.graph.subgraph([n for n, d in self.graph.nodes(data=True)
                                   if d["type"] in CORR_TYPES])
        pairs = set()
        for comp in nx.connected_components(sub):
            acts = sorted(n for n in comp if self.graph.nodes[n]["type"] == "actor")
            for i in range(len(acts)):
                for j in range(i + 1, len(acts)):
                    pairs.add((acts[i], acts[j]))
        for a, b in pairs - self.actor_pairs:
            shared = [self.graph.nodes[m]["name"] for m in
                      set(self.graph.neighbors(a)) & set(self.graph.neighbors(b))
                      if self.graph.nodes[m]["type"] in ("malware", "indicator")]
            na, nb = self.graph.nodes[a]["name"], self.graph.nodes[b]["name"]
            txt = (f"🔗 Campaign correlation: {na} ⇄ {nb} — shared "
                   + (", ".join(shared[:3]) if shared else "multi-hop infrastructure/malware overlap"))
            self.correlations.append({"ts": ts, "text": txt})
            self.log("🔗", "corr", txt.replace("🔗 ", ""), ts)
        self.actor_pairs = pairs

    def campaign_summaries(self):
        sub = self.graph.subgraph([n for n, d in self.graph.nodes(data=True)
                                   if d["type"] in CORR_TYPES])
        out = []
        for comp in nx.connected_components(sub):
            members = list(comp)
            actors = [m for m in members if self.graph.nodes[m]["type"] == "actor"]
            if not actors or len(members) < 4:
                continue
            malware = [m for m in members if self.graph.nodes[m]["type"] == "malware"]
            camps = [m for m in members if self.graph.nodes[m]["type"] == "campaign"]
            iocs = [m for m in members if self.graph.nodes[m]["type"] == "indicator"]
            lead = max(actors, key=lambda m: len(self.graph.nodes[m]["evidence"]))
            label = self.graph.nodes[camps[0]]["name"] if camps else \
                f"{self.graph.nodes[lead]['name']} activity cluster"
            rids = set()
            for m in members:
                rids |= {e["report"] for e in self.graph.nodes[m]["evidence"]}
            reports = [self.report_by_id[r] for r in rids if r in self.report_by_id]
            sectors, techs = set(), set()
            for m in actors + malware:
                for nb in self.graph.neighbors(m):
                    nd = self.graph.nodes[nb]
                    rel = self.graph.edges[m, nb]["rel"]
                    if nd["type"] == "sector" and rel == "targets":
                        sectors.add(nd["name"])
                    if nd["type"] == "technique":
                        techs.add(nb[5:])
            wsum = sum(len(self.graph.nodes[m]["evidence"]) for m in actors + malware) or 1
            conf = sum(self.graph.nodes[m]["confidence"] * len(self.graph.nodes[m]["evidence"])
                       for m in actors + malware) / wsum
            out.append({"label": label, "members": members, "actors": actors,
                        "malware": malware, "iocs": iocs, "reports": reports,
                        "sectors": sorted(sectors), "techs": sorted(techs),
                        "confidence": round(conf, 3), "size": len(members)})
        return sorted(out, key=lambda c: -c["size"])

    # ---------------- KPIs ----------------
    def kpis(self, camps=None):
        n_nodes = self.graph.number_of_nodes()
        confs = [d["confidence"] for _, d in self.graph.nodes(data=True)]
        return {"reports": len(self.reports),
                "entities": n_nodes - len(self.iocs),
                "indicators": len(self.iocs),
                "relations": self.graph.number_of_edges(),
                "campaigns": len(camps) if camps is not None else len(self.campaign_summaries()),
                "avg_conf": round(float(np.mean(confs)), 3) if confs else 0.0,
                "dedup": self.counters["dedup"]}

    # ---------------- synthetic feed generation ----------------
    def infra_for(self, actor):
        r = self.rng
        pool = self.actor_infra.setdefault(actor, {"ips": [], "doms": []})
        if pool["ips"] and r.random() < 0.65:
            ip = r.choice(pool["ips"])
        else:
            ip = r.choice(["185.220.101.", "45.155.205.", "91.219.236.", "103.75.190.",
                           "23.106.215.", "194.26.29.", "80.66.76."]) + str(r.randint(2, 250))
            pool["ips"] = (pool["ips"] + [ip])[-6:]
        if pool["doms"] and r.random() < 0.6:
            dom = r.choice(pool["doms"])
        else:
            dom = (r.choice(["cdn-update", "secure-login", "telemetry-sync", "cloud-mail",
                             "vpn-portal", "docs-share", "auth-verify", "api-gateway"])
                   + str(r.randint(1, 99)) + "."
                   + r.choice(["top", "xyz", "cc", "ru", "info", "site", "online", "su"]))
            pool["doms"] = (pool["doms"] + [dom])[-6:]
        return ip, dom

    def gen_report(self, scenario=None):
        r = self.rng
        sc = SCENARIOS.get(scenario)
        actor = r.choice(sc["actors"]) if sc else r.choice(list(ACTORS))
        p = ACTORS[actor]
        mal = r.choice(p["malware"])
        tool = r.choice(p["tools"]) if p["tools"] else None
        sector = r.choice(p["sectors"])
        if sc and sc.get("cves"):
            cve = r.choice(sc["cves"])
        else:
            cve = r.choice(p["vulns"]) if p["vulns"] else r.choice(list(CVES))
        tech = r.choice(p["techniques"])
        ip, dom = self.infra_for(actor)
        url = f"http://{ip}/gate.php"
        h = hashlib.sha256(f"{actor}{time.time()}{r.random()}".encode()).hexdigest()
        alias = r.choice(p["aliases"]) if p["aliases"] and r.random() < 0.5 else actor
        camp = ACTOR_CAMPAIGN.get(actor) if r.random() < 0.45 else None
        df = r.random() < 0.45
        dip = ip.replace(".", "[.]") if df else ip
        ddom = dom.replace(".", "[.]") if df else dom
        durl = url.replace("http", "hxxp").replace(".", "[.]") if df else url
        kinds = sc["kinds"] if sc else ["ttp", "ttp", "exploit", "exploit", "infra",
                                        "phish", "ransom", "chain", "advisory", "iocfeed"]
        kind = r.choice(kinds)
        tname = TECHNIQUES.get(tech, {}).get("name", "")
        prod = CVES[cve]["product"]
        camp_s = f" Analysts attribute the {camp} campaign to {actor}." if camp else ""
        if kind == "ttp":
            title = f"{actor} activity targeting {sector} sector"
            body = (f"{alias} was observed targeting {sector} organizations this week. "
                    f"The operators deployed {mal} and leveraged {tool or 'native utilities'} for post-exploitation. "
                    f"Activity maps to technique {tech} ({tname}). "
                    f"Researchers assess the intrusion set continues to evolve its tooling.{camp_s}")
            src = r.choice(["Vendor Research", "ISAC Sharing"])
        elif kind == "exploit":
            title = f"Exploitation of {cve} linked to {actor}"
            body = (f"{actor} exploited {cve} affecting {prod} to gain initial access. "
                    f"Scanning and exploitation attempts originated from {dip}. "
                    f"The intrusion delivered {mal} following successful compromise. "
                    f"This activity maps to {tech}. Organizations should apply vendor updates immediately.{camp_s}")
            src = r.choice(["CISA Advisories", "NVD", "Vendor Research"])
        elif kind == "infra":
            title = f"{mal} command-and-control infrastructure update"
            body = (f"{mal} samples were observed communicating with {dip} and {ddom}. "
                    f"The panel at {durl} serves as a command-and-control gateway. "
                    f"A dropped payload has SHA256 hash {h}. "
                    f"The infrastructure is associated with {alias}. Activity maps to {tech}.")
            src = r.choice(["Abuse Feeds", "OSINT Community"])
        elif kind == "phish":
            title = f"Phishing wave delivering {mal} against {sector}"
            body = (f"{alias} conducted a phishing campaign targeting {sector} organizations. "
                    f"The lure domain {ddom} hosts a credential-harvesting page. "
                    f"Spearphishing emails deliver {mal} as an attachment with SHA256 {h}. "
                    f"The campaign maps to T1566.001 and {tech}. "
                    f"Defenders should enforce M1032 Multi-factor Authentication and user training.{camp_s}")
            src = r.choice(["Vendor Research", "ISAC Sharing", "OSINT Community"])
        elif kind == "ransom":
            title = f"{actor} ransomware intrusion in {sector}"
            body = (f"{actor} compromised a {sector} organization and deployed {mal}. "
                    f"The operators used {tool or 'PsExec'} for lateral movement. "
                    f"Prior to encryption, data was exfiltrated to {dip}. "
                    f"The intrusion maps to T1486 and T1490. A ransom note references {ddom}. "
                    f"{alias} is assessed with moderate confidence to be responsible.{camp_s}")
            src = r.choice(["CISA Advisories", "Vendor Research", "ISAC Sharing"])
        elif kind == "chain":
            pairs = [("Emotet", "TrickBot"), ("TrickBot", "Ryuk"), ("TrickBot", "Conti"),
                     ("QakBot", "IcedID"), ("IcedID", "BlackCat"), ("Emotet", "QakBot")]
            a, b = r.choice(pairs)
            actor = "Scattered Spider" if b == "BlackCat" else ("Mummy Spider" if a in ("Emotet", "QakBot") else "Wizard Spider")
            title = f"{a} → {b} intrusion chain observed"
            body = (f"{a} infections were followed by {b} deployment across victim networks. "
                    f"Both families share command-and-control infrastructure at {dip}. "
                    f"The loader delivered {b} after initial access via T1566.001. "
                    f"{actor} operators leveraged {a} during the intrusion.")
            src = r.choice(["Vendor Research", "ISAC Sharing"])
        elif kind == "advisory":
            title = f"CISA advisory: mitigate {cve} exposure"
            body = (f"CISA urges organizations to patch {cve} affecting {prod}. "
                    f"The vulnerability enables technique T1190. "
                    f"Recommended mitigations include M1051 Update Software and M1016 Vulnerability Scanning. "
                    f"Network segmentation limits post-compromise movement.")
            src = "CISA Advisories"
        else:
            title = f"IOC feed: {mal} indicators"
            body = (f"Fresh indicators associated with {mal}: {dip}, {ddom}, {durl}. "
                    f"The addresses serve as command-and-control endpoints. "
                    f"Payload SHA256: {h}. Feed confidence is moderate; correlate before blocking.")
            src = r.choice(["Abuse Feeds", "OSINT Community"])
        return {"title": title, "body": body, "source": src, "kind": kind}

    def tick(self):
        self.prev_kpi = self.kpis()
        r = self.rng
        active = [x for x in self.reports if x["status"] == "active"]
        if r.random() < 0.16 and len(active) > 5:
            base = r.choice(active[-30:])
            src = r.choice([s for s in SOURCES if s != base["source"]])
            self.ingest("Update: " + base["title"],
                        base["body"] + " Analysts reconfirmed these findings in follow-up telemetry.",
                        src, kind="duplicate")
        else:
            self.ingest(**self.gen_report())
            if r.random() < 0.22:
                rep = self.gen_report()
                rep["kind"] = "iocfeed"
                self.ingest(**rep)
        self.tick_count += 1
        self.last_tick = time.time()

    def burst(self, scenario):
        self.prev_kpi = self.kpis()
        for _ in range(6):
            self.ingest(**self.gen_report(scenario))
        self.last_tick = time.time()

    # ---------------- baseline corpus ----------------
    def seed(self):
        now = time.time()
        D = 86400.0
        evk = {"report": "KB-SEED", "source": "MITRE ATT&CK", "ts": now,
               "reliability": 0.99, "snippet": "MITRE ATT&CK knowledge base (demo snapshot)"}
        evn = {"report": "KB-SEED", "source": "NVD", "ts": now,
               "reliability": 0.97, "snippet": "NVD / KEV-style record (demo snapshot)"}
        for tid, t in TECHNIQUES.items():
            self.upsert_node(f"tech:{tid}", get_ent(f"tech:{tid}"), evk)
            for mid in t["mitigations"]:
                self.upsert_node(f"mit:{mid}", get_ent(f"mit:{mid}"), evk)
                self.link(f"tech:{tid}", f"mit:{mid}", "mitigates", evk, 1.0)
        for c, v in CVES.items():
            self.upsert_node(f"vuln:{c}", get_ent(f"vuln:{c}"), evn)
            self.upsert_node(v["product_id"], get_ent(v["product_id"]), evn)
            self.link(f"vuln:{c}", v["product_id"], "affects", evn, 1.0)
            self.link(f"vuln:{c}", f"tech:{v['technique']}", "enables", evn, 0.9)
        self.actor_infra["Mummy Spider"] = {"ips": ["185.220.101.45", "45.155.205.87"],
                                            "doms": ["update-service-cdn.top"]}
        self.actor_infra["Wizard Spider"] = {"ips": ["185.220.101.45", "91.219.236.14"],
                                             "doms": ["mail-gw-update.top"]}
        self.actor_infra["APT29"] = {"ips": [], "doms": ["avsvmcloud.com"]}
        h1 = hashlib.sha256(b"seed-emotet-1").hexdigest()
        h2 = hashlib.sha256(b"seed-trickbot-1").hexdigest()
        m1 = hashlib.md5(b"seed-trickbot-2").hexdigest()
        seeds = [
            (40, "CISA Advisories", "CISA advisory: APT29 exploitation of Exchange Server",
             "CISA and partners assess that APT29, also tracked as Cozy Bear, exploited CVE-2021-26855 affecting Microsoft Exchange Server to target government and technology organizations. The actors deployed WellMess and leveraged Cobalt Strike. Activity maps to T1190 and T1078."),
            (38, "Vendor Research", "SUNBURST supply-chain intrusion retrospective",
             "APT29, tracked as Midnight Blizzard, compromised build systems to distribute SUNBURST. The backdoor beacons to avsvmcloud[.]com using web protocols. Activity maps to T1071.001 and T1027. The campaign targeted government and technology organizations."),
            (35, "NVD", "CVE-2021-44228 (Log4Shell) exploited in the wild",
             "Critical remote code execution vulnerability CVE-2021-44228 affecting Apache Log4j is exploited in the wild. The flaw enables technique T1190. Multiple intrusion sets deployed PlugX after exploitation."),
            (30, "CISA Advisories", "Conti ransomware targeting healthcare organizations",
             "Wizard Spider targeted healthcare organizations with Conti ransomware. TrickBot infections were followed by Conti deployment. The intrusion maps to T1486 and T1490. Analysts attribute the Healthcare Ransom Wave campaign to Wizard Spider."),
            (27, "Vendor Research", "Emotet botnet returns with new loader modules",
             "Mummy Spider, tracked as TA542, resumed Emotet spam operations. Emotet infections were followed by TrickBot deployment. Both families share command-and-control infrastructure at 185[.]220[.]101[.]45. The loader activity maps to T1566.001 and T1027."),
            (24, "ISAC Sharing", "Ryuk ransomware in hospital networks",
             "Wizard Spider deployed Ryuk against healthcare organizations. Operators leveraged Mimikatz for credential access. Activity maps to T1003.001 and T1486. Analysts attribute the Healthcare Ransom Wave campaign to Wizard Spider."),
            (21, "CISA Advisories", "Cl0p mass exploitation of MOVEit Transfer",
             "Cl0p exploited CVE-2023-34362 affecting MOVEit Transfer to target finance, technology and healthcare organizations. The actors deployed Cl0p ransomware and exfiltrated data. Activity maps to T1190 and T1041. Analysts attribute the MOVEit Mass Exploitation campaign to Cl0p."),
            (18, "Vendor Research", "Citrix Bleed exploited for ransomware access",
             "LockBit exploited CVE-2023-4966 affecting Citrix NetScaler to target manufacturing organizations. The operators deployed LockBit 3.0 and leveraged Mimikatz. Activity maps to T1190 and T1078. Analysts attribute the Citrix Bleed Extortion campaign to LockBit."),
            (15, "CISA Advisories", "Volt Typhoon living-off-the-land intrusions",
             "Volt Typhoon, tracked as Vanguard Panda, targeted telecom and government organizations. The actors exploited CVE-2022-42475 affecting Fortinet FortiOS and leveraged KV-botnet for relay. Activity maps to T1078, T1133 and T1059.001. Analysts attribute the Operation Coastal Fog campaign to Volt Typhoon."),
            (12, "Vendor Research", "Lazarus targets cryptocurrency exchanges",
             "Lazarus Group, tracked as Hidden Cobra, targeted cryptocurrency organizations. The actors deployed AppleJeus via trojanized trading applications. Activity maps to T1566.001 and T1204.002."),
            (10, "Vendor Research", "APT28 Outlook NTLM relay campaign",
             "APT28, tracked as Fancy Bear, exploited CVE-2023-23397 affecting Microsoft Outlook to target government and defense organizations. The actors deployed X-Agent and leveraged Mimikatz. Activity maps to T1566 and T1003.001."),
            (8, "OSINT Community", "IOC dump: TrickBot C2 infrastructure",
             "TrickBot samples were observed communicating with 45[.]155[.]205[.]87 and 91[.]219[.]236[.]14. The panel at hxxp://91[.]219[.]236[.]14/gate.php serves as a command-and-control gateway. A dropped payload has MD5 hash " + m1 + "."),
            (6, "Abuse Feeds", "Emotet epoch5 loader hashes",
             "Fresh indicators associated with Emotet: update-service-cdn[.]top. A dropped payload has SHA256 hash " + h1 + ". The infrastructure is associated with Mummy Spider."),
            (5, "CISA Advisories", "Sandworm destructive operations in energy sector",
             "Sandworm, tracked as Voodoo Bear, targeted energy organizations. The actors deployed Industroyer and BlackEnergy, and leveraged PsExec. NotPetya deployments exploited CVE-2017-0144 affecting Microsoft SMBv1. Activity maps to T1485 and T1210."),
            (3, "Vendor Research", "Scattered Spider social engineering and BlackCat",
             "Scattered Spider, tracked as UNC3944, targeted finance and technology organizations. The operators deployed BlackCat and leveraged Mimikatz. Activity maps to T1621 and T1078."),
            (2, "ISAC Sharing", "FIN7 phishing against retail chains",
             "FIN7 targeted retail organizations with spearphishing. The actors deployed Carbanak and leveraged Cobalt Strike. Exploitation of CVE-2021-40444 affecting Microsoft MSHTML was observed. Activity maps to T1566.001 and T1059.001."),
            (1, "CISA Advisories", "CISA urges patching of exploited vulnerabilities",
             "CISA urges organizations to patch CVE-2023-4966 and CVE-2021-44228. Recommended mitigations include M1051 Update Software, M1016 Vulnerability Scanning and M1032 Multi-factor Authentication. These mitigate technique T1190 and T1078."),
            (0.5, "Abuse Feeds", "TrickBot payload update",
             "A dropped payload has SHA256 hash " + h2 + ". The sample communicates with mail-gw-update[.]top. The infrastructure is associated with TrickBot."),
        ]
        for days, src, title, body in seeds:
            self.ingest(title, body, src, ts=now - days * D, kind="seed")
        self.prev_kpi = self.kpis()
        self.log("🌱", "system",
                 f"Baseline loaded: {len(self.reports)} reports · {self.graph.number_of_nodes()} nodes · "
                 f"{self.graph.number_of_edges()} relations · {len(self.iocs)} indicators")
        self.last_tick = time.time()

# ============================================================================
# UI HELPERS
# ============================================================================
def chip(name, etype):
    c = NODE_COLORS.get(etype, "#94a3b8")
    return (f"<span class='chip' style='background:{c}1c;color:{c};border-color:{c}55'>"
            f"{TYPE_ICONS.get(etype,'')} {H.escape(str(name))}</span>")

def chips_html(ids, graph):
    return " ".join(chip(graph.nodes[i]["name"], graph.nodes[i]["type"]) for i in ids)

def feed_html(events):
    rows = []
    for e in list(events)[::-1][:14]:
        c = FEED_COLORS.get(e["kind"], "#94a3b8")
        rows.append(f"<div class='feed-item' style='border-left-color:{c}'>"
                    f"<span class='feed-time'>{fmt_clock(e['ts'])}</span>{e['icon']} "
                    f"{H.escape(e['text'])}</div>")
    return "".join(rows)

def style_fig(fig, h=260):
    fig.update_layout(height=h, margin=dict(l=10, r=10, t=30, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#94a3b8", size=11))
    return fig

def view_graph(eng, types, minconf, focus, hops, cap=140):
    G = eng.graph
    if focus and focus in G:
        Hh = nx.ego_graph(G, focus, radius=hops)
    else:
        Hh = G
    keep = [n for n, d in Hh.nodes(data=True)
            if d["type"] in types and d["confidence"] >= minconf]
    if focus and focus in Hh and focus not in keep:
        keep.append(focus)
    Hh = Hh.subgraph(keep)
    if Hh.number_of_nodes() > cap:
        boost = {"actor": 2.5, "campaign": 2.5, "malware": 1.2, "vulnerability": 1.0,
                 "sector": 0.8, "tool": 0.6, "technique": 0.4, "product": 0.3,
                 "mitigation": 0.2, "indicator": 0.0}
        scored = sorted(Hh.nodes(),
                        key=lambda n: Hh.degree(n) * 0.4 + Hh.nodes[n]["confidence"] * 2
                        + boost.get(Hh.nodes[n]["type"], 0), reverse=True)[:cap]
        Hh = Hh.subgraph(scored)
    return Hh.copy()

def layout_for(eng, Hh):
    pos = {n: eng.pos[n] for n in Hh if n in eng.pos}
    missing = [n for n in Hh if n not in pos]
    if missing:
        for n in missing:
            seed = int(hashlib.md5(n.encode()).hexdigest(), 16) % (2 ** 32)
            rs = np.random.RandomState(seed)
            nb = [m for m in Hh.neighbors(n) if m in pos]
            if nb:
                pos[n] = np.mean([pos[m] for m in nb], axis=0) + rs.randn(2) * 0.18
            else:
                pos[n] = rs.randn(2) * 1.2
        fixed = [n for n in Hh if n in eng.pos]
        newpos = nx.spring_layout(Hh, pos=pos, fixed=fixed or None, seed=42,
                                  iterations=60,
                                  k=1.3 / math.sqrt(max(Hh.number_of_nodes(), 2)))
        eng.pos.update({n: np.asarray(p) for n, p in newpos.items()})
    return {n: eng.pos[n] for n in Hh}

def build_network(Hh, pos, inspect_id=None):
    traces, trace_map = [], []
    ex, ey, hx, hy = [], [], [], []
    for a, b in Hh.edges():
        x0, y0 = pos[a]; x1, y1 = pos[b]
        if inspect_id and (a == inspect_id or b == inspect_id):
            hx += [x0, x1, None]; hy += [y0, y1, None]
        else:
            ex += [x0, x1, None]; ey += [y0, y1, None]
    types_present = sorted({d["type"] for _, d in Hh.nodes(data=True)})
    for t in types_present:
        nodes = [n for n, d in Hh.nodes(data=True) if d["type"] == t]
        xs, ys, sizes, texts, hovers, widths, lcols = [], [], [], [], [], [], []
        for n in nodes:
            d = Hh.nodes[n]
            x, y = pos[n]
            xs.append(x); ys.append(y)
            deg = Hh.degree(n)
            sz = 9 + 20 * d["confidence"] + 1.6 * min(deg, 8)
            if n == inspect_id:
                sz += 8
            sizes.append(sz)
            show = deg >= 5 or t in ("actor", "campaign") or n == inspect_id
            texts.append(d["name"] if show else "")
            hovers.append(f"<b>{H.escape(d['name'])}</b><br>Type: {t}<br>"
                          f"Confidence: {d['confidence']:.2f}<br>"
                          f"Sources: {len({e['source'] for e in d['evidence']})}<br>"
                          f"Links: {deg}")
            widths.append(3 if n == inspect_id else 1)
            lcols.append("#facc15" if n == inspect_id else "rgba(255,255,255,0.55)")
        traces.append(go.Scatter(
            x=xs, y=ys, mode="markers+text", text=texts, textposition="top center",
            textfont=dict(size=9, color="#94a3b8"),
            marker=dict(size=sizes, color=NODE_COLORS[t], opacity=0.92,
                        line=dict(width=widths, color=lcols)),
            name=f"{TYPE_ICONS.get(t,'')} {t}", legendgroup=t,
            hovertext=hovers, hovertemplate="%{hovertext}<extra></extra>",
            customdata=nodes))
        trace_map.append(nodes)
    traces.append(go.Scatter(x=ex, y=ey, mode="lines",
                             line=dict(color="rgba(148,163,184,0.28)", width=1),
                             hoverinfo="skip", showlegend=False))
    if hx:
        traces.append(go.Scatter(x=hx, y=hy, mode="lines",
                                 line=dict(color="rgba(250,204,21,0.7)", width=2),
                                 hoverinfo="skip", showlegend=False))
    fig = go.Figure(traces)
    fig.update_layout(height=580, margin=dict(l=5, r=5, t=30, b=5),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      xaxis=dict(visible=False), yaxis=dict(visible=False),
                      legend=dict(orientation="h", y=1.07, font=dict(size=11)),
                      dragmode="pan", hovermode="closest",
                      font=dict(color="#94a3b8"), clickmode="event+select")
    return fig, trace_map

def render_dossier(eng, nid, compact=False):
    G = eng.graph
    d = G.nodes[nid]
    st.markdown(f"### {TYPE_ICONS.get(d['type'],'')} {d['name']} &nbsp;{chip(d['type'], d['type'])}",
                unsafe_allow_html=True)
    srcs = {e["source"] for e in d["evidence"]}
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Confidence", f"{d['confidence']:.2f}")
    c2.metric("Sources", len(srcs))
    c3.metric("Links", G.degree(nid))
    c4.metric("Last seen", fmt_age(d["last_seen"]))
    if d.get("aliases"):
        st.markdown("**Aliases:** " + " ".join(chip(a, d["type"]) for a in d["aliases"]),
                    unsafe_allow_html=True)
    p = d.get("props", {})
    if d["type"] == "vulnerability":
        kev = "🔥 KEV — exploited in the wild" if p.get("kev") else "not in KEV"
        st.markdown(f"**Product:** {p.get('product','?')} · **CVSS:** {p.get('cvss','?')} · {kev}")
        st.caption(p.get("desc", ""))
    elif d["type"] == "technique":
        st.markdown(f"**Tactic:** {p.get('tactic','?')} · **{p.get('name_full','')}**")
        mids = p.get("mitigations", [])
        if mids:
            st.markdown("**Mitigations:** " + " ".join(
                chip(MITIGATIONS.get(m, m), "mitigation") for m in mids), unsafe_allow_html=True)
    elif d["type"] == "actor":
        st.markdown(f"**Origin:** {p.get('origin','?')} · **Motivation:** {p.get('motivation','?')}")
    elif p.get("desc"):
        st.caption(p["desc"])
    rows = []
    for nb in G.neighbors(nid):
        ed = G.edges[nid, nb]
        rows.append({"Entity": G.nodes[nb]["name"], "Type": G.nodes[nb]["type"],
                     "Relation": ed["rel"], "Confidence": ed["confidence"],
                     "Evidence": len(ed["evidence"])})
    if rows:
        st.markdown("**Evidence-linked relations**")
        st.dataframe(pd.DataFrame(rows).sort_values("Confidence", ascending=False),
                     use_container_width=True, hide_index=True, height=220,
                     column_config={"Confidence": st.column_config.ProgressColumn(
                         "Confidence", min_value=0.0, max_value=1.0, format="%.2f")})
    evs = d["evidence"][-(3 if compact else 6):][::-1]
    st.markdown("**Source attribution (latest evidence)**")
    for e in evs:
        rtitle = eng.report_by_id.get(e["report"], {}).get("title", e["report"])
        with st.expander(f"📄 {fmt_dt(e['ts'])} · {e['source']} · {e['report']}"):
            st.caption(rtitle)
            st.markdown(f"> {e['snippet']}")

def highlight(text, q):
    esc = H.escape(text)
    for term in sorted({t.lower() for t in re.findall(r"[A-Za-z0-9.\-]{3,}", refang(q))},
                       key=len, reverse=True):
        esc = re.sub("(" + re.escape(H.escape(term)) + ")", r"<mark>\1</mark>",
                     esc, flags=re.I)
    return esc

PATTERN_MAP = {"ip": "[ipv4-addr:value = '{v}']", "domain": "[domain-name:value = '{v}']",
               "url": "[url:value = '{v}']", "email": "[email-addr:value = '{v}']",
               "sha256": "[file:hashes.'SHA-256' = '{v}']",
               "sha1": "[file:hashes.'SHA-1' = '{v}']", "md5": "[file:hashes.MD5 = '{v}']"}
STIX_REL = {"uses": "uses", "targets": "targets", "exploits": "exploits",
            "delivers": "delivers", "attributed-to": "attributed-to",
            "c2": "communicates-with", "indicates": "indicates",
            "uses-technique": "uses", "mitigates": "mitigates"}

def stix_bundle(eng):
    objs, idmap = [], {}
    for n, d in eng.graph.nodes(data=True):
        t = d["type"]
        sid = None
        if t == "indicator":
            pat = PATTERN_MAP.get(d["props"]["ind_type"], "[artifact:payload_bin = '{v}']")
            sid = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, n)}"
            objs.append({"type": "indicator", "spec_version": "2.1", "id": sid,
                         "created": iso(d["first_seen"]), "modified": iso(d["last_seen"]),
                         "pattern": pat.format(v=d["name"]), "pattern_type": "stix",
                         "valid_from": iso(d["first_seen"]),
                         "confidence": int(d["confidence"] * 100), "name": d["name"]})
        elif t in ("actor", "malware", "vulnerability", "campaign", "tool"):
            st = {"actor": "threat-actor"}.get(t, t)
            sid = f"{st}--{uuid.uuid5(uuid.NAMESPACE_URL, n)}"
            o = {"type": st, "spec_version": "2.1", "id": sid,
                 "created": iso(d["first_seen"]), "modified": iso(d["last_seen"]),
                 "name": d["name"], "confidence": int(d["confidence"] * 100)}
            if t == "malware":
                o["is_family"] = True
            objs.append(o)
        if sid:
            idmap[n] = sid
    for a, b, ed in eng.graph.edges(data=True):
        if a in idmap and b in idmap:
            objs.append({"type": "relationship", "spec_version": "2.1",
                         "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, a + b + ed['rel'])}",
                         "created": iso(ed["first_seen"]),
                         "relationship_type": STIX_REL.get(ed["rel"], "related-to"),
                         "source_ref": idmap[a], "target_ref": idmap[b],
                         "confidence": int(ed["confidence"] * 100)})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}

SAMPLE_HASH = hashlib.sha256(b"threatweave-demo").hexdigest()
SAMPLE_TEXT = (
    "URGENT: Cozy Bear activity against government agencies. "
    "The operators exploited CVE-2023-23397 affecting Microsoft Outlook and deployed SUNBURST. "
    "SUNBURST beacons to hxxps://telemetry-sync[.]top/gate.php and 185[.]220[.]101[.]45. "
    f"A dropped payload has SHA256 hash {SAMPLE_HASH}. "
    "Activity maps to T1566.001 and T1078. "
    "Defenders should enforce M1032 Multi-factor Authentication and user training."
)

# ============================================================================
# SESSION INIT — auto-load realistic demo data
# ============================================================================
if "engine" not in st.session_state:
    eng = Engine()
    eng.seed()
    st.session_state.engine = eng
    st.session_state.graph_inspect = "actor:apt29"
    st.session_state.investigate_target = "actor:apt29"
    st.session_state.pg_result = extract_all(SAMPLE_TEXT)
    st.session_state.last_sel = None
eng = st.session_state.engine

# ============================================================================
# SIDEBAR — simulation controls + live heartbeat
# ============================================================================
with st.sidebar:
    st.markdown("## 🕸️ ThreatWeave")
    st.caption("Evidence-linked threat intelligence graph")
    live = st.toggle("▶ Live simulation", value=True, key="live")
    interval = st.select_slider("Ingestion interval (seconds)",
                                options=[1, 2, 3, 4, 5, 8, 12], value=3, key="interval")
    c1, c2 = st.columns(2)
    if c1.button("⏭ Step +1", use_container_width=True):
        eng.tick()
    if c2.button("🔄 Reset", use_container_width=True):
        for k in ["engine", "graph_inspect", "investigate_target", "pg_result",
                  "last_sel", "fig_cache", "gt_focus", "path_a", "path_b", "_fb"]:
            st.session_state.pop(k, None)
        st.rerun()
    st.markdown("**⚡ Inject scenario**")
    if st.button("🧨 Zero-day exploitation wave", use_container_width=True):
        eng.burst("zeroday"); st.toast("Injected 6 zero-day exploitation reports")
    if st.button("💀 Ransomware outbreak", use_container_width=True):
        eng.burst("ransomware"); st.toast("Injected 6 ransomware reports")
    if st.button("🎣 Phishing burst", use_container_width=True):
        eng.burst("phishing"); st.toast("Injected 6 phishing reports")
    st.divider()
    HAS_FRAGMENT = hasattr(st, "fragment")
    if HAS_FRAGMENT:
        try:
            @st.fragment(run_every=(interval if live else None))
            def _heartbeat():
                if live and time.time() - eng.last_tick >= interval:
                    eng.tick()
                    try:
                        st.rerun(scope="app")
                    except Exception:
                        st.session_state["_fb"] = True
                st.caption(f"💓 tick {eng.tick_count} · last ingest {fmt_age(eng.last_tick)}")
            _heartbeat()
        except TypeError:
            HAS_FRAGMENT = False
            st.caption(f"💓 tick {eng.tick_count}")
    else:
        st.caption(f"💓 tick {eng.tick_count}")
    st.caption(f"Uptime {int(time.time() - eng.started)}s · corpus {len(eng.reports)} reports")
    with st.expander("ℹ️ About / provenance"):
        st.markdown(
            "Demo dataset: curated summaries of **publicly reported** activity "
            "(MITRE ATT&CK, CISA/KEV-style advisories, well-known vendor research) "
            "plus continuously generated **synthetic** reports. Connectors are "
            "simulated — no external fetching, no API keys. Generated incidents "
            "are fictional; real actor/CVE names are used illustratively.\n\n"
            "Production mapping: PostgreSQL graph store, FastAPI services, "
            "spaCy / sentence-transformers models, React front-end.")
    st.download_button("⬇ Export STIX 2.1 bundle",
                       json.dumps(stix_bundle(eng), indent=2),
                       "threatweave_bundle.json", "application/json",
                       use_container_width=True)
    try:
        gjson = json.dumps(nx.node_link_data(eng.graph, edges="edges"), default=str)
    except TypeError:
        gjson = json.dumps(nx.node_link_data(eng.graph), default=str)
    st.download_button("⬇ Export graph JSON", gjson,
                       "threatweave_graph.json", "application/json",
                       use_container_width=True)

if (not HAS_FRAGMENT or st.session_state.get("_fb")) and live:
    if time.time() - eng.last_tick >= interval:
        eng.tick()
    time.sleep(0.7)
    st.rerun()

# ============================================================================
# HEADER
# ============================================================================
hc1, hc2 = st.columns([3, 1])
with hc1:
    st.markdown("🕸️ <span class='tw-title'>ThreatWeave</span>", unsafe_allow_html=True)
    st.caption("Public intelligence → ingestion → extraction → normalization → threat graph → correlation → investigation")
with hc2:
    badge = "<span class='live-dot'></span><b>LIVE</b> — ingesting intelligence" if live else "⏸ simulation paused"
    st.markdown(f"<div style='text-align:right;padding-top:12px'>{badge}</div>", unsafe_allow_html=True)

camps = eng.campaign_summaries()
k = eng.kpis(camps)
prev = eng.prev_kpi or k

# ============================================================================
# TABS
# ============================================================================
tabs = st.tabs(["🛰 Live Overview", "🕸 Threat Graph", "🔎 Investigate",
                "🧬 Indicators", "🎯 Campaigns", "🛡 Defense", "⚙ Pipeline & Sources"])

# ---------------------------------------------------------------- OVERVIEW
with tabs[0]:
    cols = st.columns(7)
    defs = [("Reports", "reports", None), ("Entities", "entities", None),
            ("Indicators", "indicators", None), ("Relations", "relations", None),
            ("Campaigns", "campaigns", None), ("Avg confidence", "avg_conf", "f"),
            ("Dedup merged", "dedup", None)]
    for col, (label, key, fmt) in zip(cols, defs):
        v = k[key]; d = v - prev.get(key, v)
        if fmt == "f":
            col.metric(label, f"{v:.2f}", f"{d:+.2f}" if d else None)
        else:
            col.metric(label, f"{v:,}", int(d) if d else None)
    left, right = st.columns([2.1, 1])
    with left:
        st.markdown("#### 📡 Live intelligence feed")
        st.markdown(feed_html(eng.events), unsafe_allow_html=True)
    with right:
        st.markdown("#### 🔗 Correlation alerts")
        if eng.correlations:
            for c in list(eng.correlations)[-5:][::-1]:
                st.markdown(f"<div class='feed-item' style='border-left-color:#ec4899'>"
                            f"<span class='feed-time'>{fmt_clock(c['ts'])}</span>"
                            f"{H.escape(c['text'])}</div>", unsafe_allow_html=True)
        else:
            st.info("Watching for cross-cluster links…")
        day_counts = {}
        for r in eng.reports:
            if r["status"] == "active":
                dkey = datetime.fromtimestamp(r["ts"]).strftime("%b %d")
                day_counts[dkey] = day_counts.get(dkey, 0) + 1
        dfd = pd.DataFrame({"day": list(day_counts.keys())[-14:],
                            "reports": list(day_counts.values())[-14:]})
        fig = px.bar(dfd, x="day", y="reports", color_discrete_sequence=["#6366f1"])
        st.plotly_chart(style_fig(fig, 210), use_container_width=True)
        tc = defaultdict(int)
        for _, d in eng.graph.nodes(data=True):
            tc[d["type"]] += 1
        fig = px.pie(names=list(tc.keys()), values=list(tc.values()), hole=0.55,
                     color=list(tc.keys()), color_discrete_map=NODE_COLORS)
        fig.update_traces(textinfo="percent")
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_fig(fig, 210), use_container_width=True)
    b1, b2 = st.columns([1, 1.4])
    with b1:
        st.markdown("#### 🎭 Most-evidenced actors")
        arows = [{"Actor": d["name"], "Evidence": len(d["evidence"]),
                  "Confidence": d["confidence"]}
                 for _, d in eng.graph.nodes(data=True) if d["type"] == "actor"]
        if arows:
            dfa = pd.DataFrame(arows).sort_values("Evidence", ascending=False).head(8)
            fig = px.bar(dfa, x="Evidence", y="Actor", orientation="h",
                         color="Confidence", color_continuous_scale="Reds")
            fig.update_layout(yaxis=dict(autorange="reversed"), coloraxis_showscale=False)
            st.plotly_chart(style_fig(fig, 300), use_container_width=True)
    with b2:
        st.markdown("#### 📄 Latest reports")
        rrows = [{"ID": r["id"], "Title": r["title"][:70], "Source": r["source"],
                  "Status": "♻️ duplicate" if r["status"] == "duplicate" else "✅ active",
                  "Time": fmt_dt(r["ts"])} for r in eng.reports[-9:][::-1]]
        st.dataframe(pd.DataFrame(rrows), use_container_width=True,
                     hide_index=True, height=300)

# ---------------------------------------------------------------- GRAPH
with tabs[1]:
    gc1, gc2, gc3, gc4 = st.columns([1.6, 1, 1.6, 0.7])
    gtypes = gc1.multiselect("Node types", list(NODE_COLORS.keys()),
                             default=list(NODE_COLORS.keys()), key="gt_types")
    gconf = gc2.slider("Min confidence", 0.0, 0.95, 0.0, 0.05, key="gt_conf")
    ent_labels = {}
    for n, d in sorted(eng.graph.nodes(data=True), key=lambda x: (x[1]["type"], x[1]["name"])):
        ent_labels[f"{d['name']} · {d['type']}"] = n
    focus_lbl = gc3.selectbox("Focus (ego graph)", ["(full graph)"] + list(ent_labels.keys()),
                              key="gt_focus")
    hops = gc4.slider("Hops", 1, 3, 1, key="gt_hops")
    focus_id = ent_labels.get(focus_lbl)
    Hh = view_graph(eng, gtypes or list(NODE_COLORS.keys()), gconf, focus_id, hops)
    inspect = st.session_state.get("graph_inspect")
    if inspect not in Hh:
        inspect = None
    cache_key = (eng.version, tuple(sorted(gtypes or [])), gconf, focus_id, hops, inspect)
    cache = st.session_state.get("fig_cache")
    if not cache or cache["key"] != cache_key:
        pos = layout_for(eng, Hh)
        fig, tmap = build_network(Hh, pos, inspect)
        st.session_state.fig_cache = {"key": cache_key, "fig": fig, "map": tmap}
    cache = st.session_state.fig_cache
    st.caption(f"Showing {Hh.number_of_nodes()} of {eng.graph.number_of_nodes()} nodes · "
               f"{Hh.number_of_edges()} edges · click a node to inspect · drag to pan · scroll to zoom")
    pts = []
    try:
        ev = st.plotly_chart(cache["fig"], use_container_width=True,
                             on_select="rerun", selection_mode="points", key="netgraph")
        try:
            pts = ev.selection.points
        except Exception:
            try:
                pts = ev["selection"]["points"]
            except Exception:
                pts = []
    except TypeError:
        st.plotly_chart(cache["fig"], use_container_width=True)
    def _pget(p, key):
        try:
            return p[key]
        except Exception:
            return getattr(p, key, None)
    if pts:
        cn, pn = _pget(pts[0], "curve_number"), _pget(pts[0], "point_number")
        sig = (cn, pn)
        if sig != st.session_state.get("last_sel") and cn is not None and pn is not None:
            tmap = cache["map"]
            if cn < len(tmap) and pn < len(tmap[cn]):
                st.session_state.graph_inspect = tmap[cn][pn]
                st.session_state.last_sel = sig
    view_labels = {f"{Hh.nodes[n]['name']} · {Hh.nodes[n]['type']}": n for n in
                   sorted(Hh.nodes(), key=lambda n: (Hh.nodes[n]["type"], Hh.nodes[n]["name"]))}
    cur = st.session_state.get("graph_inspect")
    idx = 0
    for i, nid in enumerate(view_labels.values()):
        if nid == cur:
            idx = i
            break
    pick = st.selectbox("Inspect entity", list(view_labels.keys()), index=idx)
    picked_id = view_labels[pick]
    if picked_id != st.session_state.get("graph_inspect"):
        st.session_state.graph_inspect = picked_id
        st.session_state.last_sel = None
    if picked_id in eng.graph:
        render_dossier(eng, picked_id, compact=True)
        nbs = list(eng.graph.neighbors(picked_id))
        if nbs:
            w1, w2, w3 = st.columns([2, 1, 1])
            nb_labels = {f"{eng.graph.nodes[m]['name']} · {eng.graph.nodes[m]['type']}": m for m in nbs}
            walk = w1.selectbox("Walk to neighbor", list(nb_labels.keys()))
            if w2.button("🚶 Walk", use_container_width=True):
                st.session_state.graph_inspect = nb_labels[walk]
                st.session_state.last_sel = None
                st.rerun()
            if w3.button("🔎 Send to Investigate", use_container_width=True):
                st.session_state.investigate_target = picked_id
                st.toast("Loaded in the Investigate tab")

# ---------------------------------------------------------------- INVESTIGATE
with tabs[2]:
    st.markdown("#### 🔎 Semantic search, indicator lookup & entity resolution")
    q = st.text_input("Search the evidence graph",
                      placeholder='Try: "cozy bear exchange" · "185[.]220[.]101[.]45" · "log4shell healthcare" · "MOVEit extortion"',
                      key="q")
    if q:
        inds = extract_indicators(refang(q))
        hits = [i for i in inds if i["canonical"] in eng.iocs]
        if hits:
            st.markdown("**🧬 Indicator matches (normalized):**")
            for i in hits:
                reg = eng.iocs[i["canonical"]]
                iid = f"ioc:{i['type']}:{i['canonical']}"
                d = eng.graph.nodes[iid]
                assoc = [m for m in eng.graph.neighbors(iid)
                         if eng.graph.nodes[m]["type"] in ("malware", "actor", "campaign")]
                st.markdown(
                    f"<div class='feed-item' style='border-left-color:#22d3ee'>"
                    f"<span class='mono'>{H.escape(i['canonical'])}</span> · {i['type']} · "
                    f"conf <b>{d['confidence']:.2f}</b> · {len(reg['sources'])} sources · "
                    f"first {fmt_dt(reg['first_seen'])} · last {fmt_age(reg['last_seen'])}<br>"
                    + chips_html(assoc, eng.graph) + "</div>", unsafe_allow_html=True)
        resolved = scan_entities(refang(q))
        if resolved:
            st.markdown("**🧠 Entity resolution:**")
            st.markdown(" ".join(
                chip(f"{e['name']} ({e['type']})", e["type"]) for e in resolved.values()),
                unsafe_allow_html=True)
            st.caption("Aliases resolved to canonical entities (e.g., Cozy Bear → APT29, ALPHV → BlackCat).")
        results = eng.search(q, 6)
        if results:
            st.markdown("**📚 Semantic matches (TF-IDF cosine over reports + entity cards):**")
            for doc_id, score in results:
                if doc_id.startswith("RPT:"):
                    r = eng.report_by_id.get(doc_id[4:])
                    if not r:
                        continue
                    st.markdown(f"**{H.escape(r['title'])}** · {r['source']} · {fmt_dt(r['ts'])} · score `{score:.3f}`")
                    st.progress(min(1.0, score))
                    st.markdown(highlight(r["body"][:260] + "…", q), unsafe_allow_html=True)
                    with st.expander(f"Full report + extractions · {r['id']}"):
                        st.text(r["body"])
                        ex = extract_all(r["body"])
                        st.markdown(chips_html(list(ex["entities"].keys()), eng.graph)
                                    if all(e in eng.graph for e in ex["entities"])
                                    else " ".join(chip(e["name"], e["type"]) for e in ex["entities"].values()),
                                    unsafe_allow_html=True)
                else:
                    nid = doc_id[4:]
                    if nid in eng.graph:
                        d = eng.graph.nodes[nid]
                        st.markdown(f"{chip(d['name'], d['type'])} entity card · score `{score:.3f}`",
                                    unsafe_allow_html=True)
                        if st.button(f"Open dossier: {d['name']}", key=f"open_{nid}"):
                            st.session_state.investigate_target = nid
        elif not hits and not resolved:
            st.info("No matches yet — let the simulation ingest more intelligence, or refine the query.")
    else:
        st.info("💡 Search understands defanged IOCs, actor aliases, CVE IDs and natural language. The dossier below is always live.")
    st.divider()
    dcol, pcol = st.columns([1.3, 1])
    with dcol:
        st.markdown("#### 🗂 Entity dossier (evidence-linked)")
        all_labels = {}
        for n, d in sorted(eng.graph.nodes(data=True), key=lambda x: (x[1]["type"], x[1]["name"])):
            all_labels[f"{d['name']} · {d['type']}"] = n
        target = st.session_state.get("investigate_target", "actor:apt29")
        idx = 0
        for i, nid in enumerate(all_labels.values()):
            if nid == target:
                idx = i
                break
        pick = st.selectbox("Choose entity", list(all_labels.keys()), index=idx)
        pid = all_labels[pick]
        if pid != st.session_state.get("investigate_target"):
            st.session_state.investigate_target = pid
        render_dossier(eng, pid)
    with pcol:
        st.markdown("#### 🧵 Connection tracer")
        st.caption("How are two entities connected? Shortest evidence path across the graph.")
        labels = list(all_labels.keys())
        def_a = next((i for i, n in enumerate(all_labels.values()) if n == "actor:wizard-spider"), 0)
        def_b = next((i for i, n in enumerate(all_labels.values()) if n == "sector:healthcare"), 0)
        pa = st.selectbox("From", labels, index=def_a, key="path_a")
        pb = st.selectbox("To", labels, index=def_b, key="path_b")
        if st.button("🧵 Trace connection", use_container_width=True):
            a, b = all_labels[pa], all_labels[pb]
            if a == b:
                st.info("Pick two different entities.")
            else:
                try:
                    path = nx.shortest_path(eng.graph, a, b)
                    confs = [eng.graph.edges[path[i], path[i + 1]]["confidence"]
                             for i in range(len(path) - 1)]
                    st.success(f"Path found · {len(path)-1} hops · weakest link {min(confs):.2f}")
                    st.markdown(f"**{eng.graph.nodes[path[0]]['name']}**")
                    for i in range(len(path) - 1):
                        ed = eng.graph.edges[path[i], path[i + 1]]
                        st.markdown(f"↓ &nbsp; `{ed['rel']}` &nbsp; (conf {ed['confidence']:.2f}) → "
                                    f"**{eng.graph.nodes[path[i+1]]['name']}**")
                    for i in range(len(path) - 1):
                        ed = eng.graph.edges[path[i], path[i + 1]]
                        e = ed["evidence"][-1]
                        with st.expander(f"Evidence · hop {i+1} · {e['source']} · {e['report']}"):
                            st.markdown(f"> {e['snippet']}")
                except nx.NetworkXNoPath:
                    st.warning("No path in the current graph — the entities are not (yet) correlated.")

# ---------------------------------------------------------------- INDICATORS
with tabs[3]:
    tc = defaultdict(int)
    for v in eng.iocs.values():
        tc[v["type"]] += 1
    mcols = st.columns(max(1, len(tc)))
    for col, (t, n) in zip(mcols, sorted(tc.items())):
        col.metric(t.upper(), n)
    f1, f2 = st.columns([1, 2])
    itypes = f1.multiselect("Filter types", sorted(tc.keys()), default=sorted(tc.keys()), key="ioc_types")
    iq = f2.text_input("Filter value", key="ioc_q", placeholder="substring filter, e.g. 185.220")
    rows = []
    for canon, reg in eng.iocs.items():
        if reg["type"] not in (itypes or sorted(tc.keys())):
            continue
        if iq and iq.lower() not in canon:
            continue
        iid = f"ioc:{reg['type']}:{canon}"
        d = eng.graph.nodes[iid]
        assoc = [eng.graph.nodes[m]["name"] for m in eng.graph.neighbors(iid)
                 if eng.graph.nodes[m]["type"] in ("malware", "actor", "campaign")]
        rows.append({"Indicator": canon, "Type": reg["type"],
                     "Confidence": d["confidence"], "Sources": len(reg["sources"]),
                     "Reports": len(reg["reports"]), "First seen": fmt_dt(reg["first_seen"]),
                     "Last seen": fmt_age(reg["last_seen"]),
                     "Linked entities": ", ".join(assoc[:4])})
    if rows:
        dfi = pd.DataFrame(rows).sort_values(["Confidence", "Sources"], ascending=False)
        st.dataframe(dfi, use_container_width=True, hide_index=True, height=360,
                     column_config={"Confidence": st.column_config.ProgressColumn(
                         "Confidence", min_value=0.0, max_value=1.0, format="%.2f")})
        st.download_button("⬇ Export indicators CSV", dfi.to_csv(index=False),
                           "threatweave_iocs.csv", "text/csv")
    st.divider()
    n1, n2 = st.columns([1, 1.4])
    with n1:
        st.markdown("#### 🧪 Normalizer (defang → canonical)")
        nin = st.text_input("Paste an indicator (defanged OK)",
                            value="hxxps://telemetry-sync[.]top/gate.php", key="norm_in")
        parsed = extract_indicators(refang(nin))
        if parsed:
            st.dataframe(pd.DataFrame([{"Raw": i["raw"], "Canonical": i["canonical"],
                                        "Type": i["type"],
                                        "In graph": "✅ " + str(len(eng.iocs[i["canonical"]]["sources"])) + " sources"
                                        if i["canonical"] in eng.iocs else "— not observed"}
                                       for i in parsed]),
                         use_container_width=True, hide_index=True)
        else:
            st.caption("No indicator recognized yet.")
        st.markdown("#### ♻️ Deduplication log")
        if eng.dedup_log:
            st.dataframe(pd.DataFrame([{"Time": fmt_clock(x["ts"]), "Duplicate": x["dup"],
                                        "Merged into": x["canonical"], "Cosine": x["sim"],
                                        "Source": x["source"]}
                                       for x in list(eng.dedup_log)[-12:][::-1]]),
                         use_container_width=True, hide_index=True, height=240)
        else:
            st.caption("Duplicates will appear here as the feed re-reports findings.")
    with n2:
        st.markdown("#### 🔬 Extraction playground — paste any intel text")
        bulk = st.text_area("Raw intelligence (defanged IOCs welcome)", value=SAMPLE_TEXT,
                            height=170, key="bulk_text")
        pc1, pc2 = st.columns(2)
        if pc1.button("🔬 Run extraction pipeline", use_container_width=True):
            st.session_state.pg_result = extract_all(bulk)
        if pc2.button("📥 Ingest into graph", use_container_width=True):
            eng.ingest("Analyst-submitted report", bulk, "OSINT Community")
            st.toast("Ingested — watch the feed, graph and confidence scores react")
        pg = st.session_state.get("pg_result")
        if pg:
            st.markdown(f"**Indicators ({len(pg['indicators'])})**")
            if pg["indicators"]:
                st.dataframe(pd.DataFrame([{"Canonical": i["canonical"], "Type": i["type"]}
                                           for i in pg["indicators"]]),
                             use_container_width=True, hide_index=True)
            st.markdown(f"**Entities ({len(pg['entities'])})**")
            st.markdown(" ".join(chip(e["name"], e["type"]) for e in pg["entities"].values()),
                        unsafe_allow_html=True)
            st.markdown(f"**Classified relations ({len(pg['relations'])})**")
            if pg["relations"]:
                st.dataframe(pd.DataFrame([
                    {"Source": pg["entities"].get(a, get_ent(a) or {}).get("name", a.split(":")[-1]),
                     "Relation": r,
                     "Target": pg["entities"].get(b, get_ent(b) or {}).get("name", b.split(":")[-1]),
                     "Strength": s} for a, b, r, s, _ in pg["relations"]]),
                    use_container_width=True, hide_index=True, height=220)

# ---------------------------------------------------------------- CAMPAIGNS
with tabs[4]:
    st.markdown(f"#### 🎯 {len(camps)} correlated campaigns / activity clusters")
    st.caption("Correlation engine: connected components over actor–malware–campaign–infrastructure subgraph. "
               "Shared C2 or malware lineage merges clusters and raises alerts.")
    if not camps:
        st.info("No clusters yet.")
    for c in camps[:8]:
        with st.container(border=True):
            h1, h2 = st.columns([3, 1])
            h1.markdown(f"### 🎯 {c['label']}")
            h2.metric("Cluster confidence", f"{c['confidence']:.2f}")
            st.progress(min(1.0, float(c["confidence"])))
            cc1, cc2, cc3 = st.columns([1.4, 1.4, 1])
            with cc1:
                st.markdown("**Actors**<br>" + chips_html(c["actors"], eng.graph), unsafe_allow_html=True)
                st.markdown("**Malware**<br>" + chips_html(c["malware"][:6], eng.graph), unsafe_allow_html=True)
            with cc2:
                st.markdown("**Targeted sectors**<br>" + " ".join(chip(s, "sector") for s in c["sectors"]),
                            unsafe_allow_html=True)
                st.markdown("**Techniques:** " + (", ".join(c["techs"][:8]) or "—"))
            with cc3:
                st.metric("Reports", len(c["reports"]))
                st.metric("IOCs", len(c["iocs"]))
                st.metric("Nodes", c["size"])
            if c["reports"]:
                ts_days = {}
                for r in c["reports"]:
                    dk = datetime.fromtimestamp(r["ts"]).strftime("%b %d")
                    ts_days[dk] = ts_days.get(dk, 0) + 1
                dft = pd.DataFrame({"day": list(ts_days.keys()), "reports": list(ts_days.values())})
                fig = px.area(dft, x="day", y="reports", color_discrete_sequence=["#ec4899"])
                st.plotly_chart(style_fig(fig, 140), use_container_width=True)
            with st.expander(f"📄 Evidence ({len(c['reports'])} reports)"):
                for r in sorted(c["reports"], key=lambda x: -x["ts"])[:12]:
                    st.markdown(f"- `{r['id']}` **{r['title']}** — {r['source']} · {fmt_dt(r['ts'])}")
            mids = set()
            for t in c["techs"]:
                mids |= set(TECHNIQUES.get(t, {}).get("mitigations", []))
            if mids:
                st.markdown("**Recommended mitigations:** " + " ".join(
                    chip(f"{m} {MITIGATIONS.get(m,'')}", "mitigation") for m in sorted(mids)),
                    unsafe_allow_html=True)
    st.markdown("#### 🔗 Correlation history")
    for c in list(eng.correlations)[-8:][::-1]:
        st.markdown(f"<div class='feed-item' style='border-left-color:#ec4899'>"
                    f"<span class='feed-time'>{fmt_dt(c['ts'])}</span>{H.escape(c['text'])}</div>",
                    unsafe_allow_html=True)

# ---------------------------------------------------------------- DEFENSE
with tabs[5]:
    st.markdown("#### 🐞 Vulnerability prioritization (CVSS × observed exploitation × KEV)")
    vrows = []
    for n, d in eng.graph.nodes(data=True):
        if d["type"] != "vulnerability":
            continue
        actors = [eng.graph.nodes[m]["name"] for m in eng.graph.neighbors(n)
                  if eng.graph.nodes[m]["type"] == "actor"
                  and eng.graph.edges[n, m]["rel"] == "exploits"]
        p = d["props"]
        cvss = p.get("cvss") or 7.0
        kev = bool(p.get("kev"))
        priority = round(min(10.0, cvss * (0.55 + 0.15 * min(len(actors), 3))
                             * (1.15 if kev else 0.9)), 1)
        mids = set()
        for m in eng.graph.neighbors(n):
            if eng.graph.nodes[m]["type"] == "technique":
                mids |= set(TECHNIQUES.get(m[5:], {}).get("mitigations", []))
        vrows.append({"CVE": d["name"], "Product": p.get("product", "?"),
                      "CVSS": cvss, "KEV": kev, "Exploiting actors": ", ".join(actors) or "—",
                      "Evidence": len(d["evidence"]), "Priority": priority,
                      "Mitigations": ", ".join(sorted(mids))})
    if vrows:
        dfv = pd.DataFrame(vrows).sort_values("Priority", ascending=False)
        d1, d2 = st.columns([1.5, 1])
        d1.dataframe(dfv, use_container_width=True, hide_index=True, height=380,
                     column_config={"Priority": st.column_config.ProgressColumn(
                         "Priority", min_value=0.0, max_value=10.0, format="%.1f")})
        top = dfv.head(8)
        fig = px.bar(top, x="Priority", y="CVE", orientation="h", color="Priority",
                     color_continuous_scale="Redor")
        fig.update_layout(yaxis=dict(autorange="reversed"), coloraxis_showscale=False)
        d2.plotly_chart(style_fig(fig, 380), use_container_width=True)
    st.markdown("#### 🧭 ATT&CK technique × actor heatmap (observed usage)")
    hrows = []
    for a, b, ed in eng.graph.edges(data=True):
        na, nb = eng.graph.nodes[a], eng.graph.nodes[b]
        if ed["rel"] == "uses-technique":
            actor = a if na["type"] == "actor" else (b if nb["type"] == "actor" else None)
            tech = b if nb["type"] == "technique" else (a if na["type"] == "technique" else None)
            if actor and tech:
                hrows.append({"Actor": eng.graph.nodes[actor]["name"],
                              "Technique": tech[5:], "n": len(ed["evidence"])})
    if hrows:
        dfh = pd.DataFrame(hrows).groupby(["Actor", "Technique"])["n"].sum().unstack(fill_value=0)
        fig = px.imshow(dfh.values, x=dfh.columns.tolist(), y=dfh.index.tolist(),
                        text_auto=True, aspect="auto", color_continuous_scale="Blues",
                        labels=dict(color="observations"))
        st.plotly_chart(style_fig(fig, 420), use_container_width=True)
    else:
        st.info("No technique observations yet.")
    st.markdown("#### 🛡 Mitigation coverage & detection notes")
    observed = {t[5:] for a, b, ed in eng.graph.edges(data=True)
                if ed["rel"] == "uses-technique"
                for t in (a, b) if t.startswith("tech:")}
    cov = []
    for mid, name in MITIGATIONS.items():
        covered = [t for t in observed if mid in TECHNIQUES.get(t, {}).get("mitigations", [])]
        if covered:
            cov.append({"Mitigation": f"{mid} {name}", "Techniques covered": len(covered),
                        "Covers": ", ".join(sorted(covered))})
    if cov:
        dfc = pd.DataFrame(cov).sort_values("Techniques covered", ascending=False)
        fig = px.bar(dfc, x="Techniques covered", y="Mitigation", orientation="h",
                     color_discrete_sequence=["#14b8a6"])
        fig.update_layout(yaxis=dict(autorange="reversed"))
        st.plotly_chart(style_fig(fig, 320), use_container_width=True)
        st.dataframe(dfc, use_container_width=True, hide_index=True)
    for t in sorted(observed):
        if t in DETECTIONS:
            with st.expander(f"🔍 Detection guidance · {t} {TECHNIQUES.get(t,{}).get('name','')}"):
                st.markdown(DETECTIONS[t])

# ---------------------------------------------------------------- PIPELINE
with tabs[6]:
    st.markdown("#### ⚙ Live pipeline throughput")
    stage_names = list(SOURCES.keys()) + ["Ingestion", "Extraction", "Normalization",
                                          "Threat Graph", "Correlation", "Deduplication", "Dashboard"]
    sidx = {n: i for i, n in enumerate(stage_names)}
    src_l, tgt_l, val_l, col_l = [], [], [], []
    palette = ["#6366f1", "#22d3ee", "#a855f7", "#ec4899", "#22c55e", "#f59e0b", "#14b8a6"]
    for i, s in enumerate(SOURCES):
        cnt = eng.source_stats[s]["count"]
        if cnt > 0:
            src_l.append(sidx[s]); tgt_l.append(sidx["Ingestion"])
            val_l.append(cnt); col_l.append("rgba(99,102,241,0.35)")
    flows = [("Ingestion", "Extraction", eng.counters["accepted"]),
             ("Ingestion", "Deduplication", max(1, eng.counters["dedup"])),
             ("Extraction", "Normalization", eng.counters["ent_mentions"] + eng.counters["ioc_mentions"]),
             ("Normalization", "Threat Graph", eng.graph.number_of_edges()),
             ("Threat Graph", "Correlation", max(1, len(camps) * 3)),
             ("Correlation", "Dashboard", max(1, len(camps) + len(eng.correlations)))]
    for a, b, v in flows:
        src_l.append(sidx[a]); tgt_l.append(sidx[b]); val_l.append(max(1, v))
        col_l.append("rgba(34,211,238,0.30)")
    node_cols = ["#64748b"] * len(SOURCES) + palette
    fig = go.Figure(go.Sankey(
        node=dict(label=stage_names, color=node_cols, pad=14, thickness=16),
        link=dict(source=src_l, target=tgt_l, value=val_l, color=col_l)))
    st.plotly_chart(style_fig(fig, 380), use_container_width=True)
    p1, p2, p3, p4, p5 = st.columns(5)
    p1.metric("Reports accepted", eng.counters["accepted"])
    p2.metric("Duplicates merged", eng.counters["dedup"])
    p3.metric("Entity mentions", eng.counters["ent_mentions"])
    p4.metric("IOC mentions", eng.counters["ioc_mentions"])
    p5.metric("Relations classified", eng.counters["rel_mentions"])
    st.markdown("#### 📚 Source registry & attribution")
    srows = [{"Source": s, "Type": v["type"], "Format": v["format"],
              "Reliability": v["reliability"], "Items ingested": eng.source_stats[s]["count"],
              "Last ingest": fmt_age(eng.source_stats[s]["last"]) if eng.source_stats[s]["last"] else "—"}
             for s, v in SOURCES.items()]
    st.dataframe(pd.DataFrame(srows), use_container_width=True, hide_index=True,
                 column_config={"Reliability": st.column_config.ProgressColumn(
                     "Reliability", min_value=0.0, max_value=1.0, format="%.2f")})
    st.download_button("⬇ Export reports CSV",
                       pd.DataFrame([{kk: r[kk] for kk in
                                      ("id", "title", "source", "kind", "status", "n_ent", "n_ioc", "n_rel")}
                                     for r in eng.reports]).to_csv(index=False),
                       "threatweave_reports.csv", "text/csv")
    st.markdown("#### 🧠 Model cards / methodology")
    with st.expander("NLP extraction & indicator normalization"):
        st.markdown("Deterministic refanging (`hxxp`, `[.]`, `[at]` → canonical), validated regex "
                    "recognizers (IPv4 octet checks, hash lengths, CVE/ATT&CK IDs), and lexicon NER "
                    "with longest-match masking over curated public-knowledge catalogs. "
                    "Production swap-in: spaCy NER — the `extract_all()` interface is identical.")
    with st.expander("Entity resolution"):
        st.markdown("Alias tables map vendor naming to canonical entities "
                    "(Cozy Bear / Midnight Blizzard → APT29; ALPHV → BlackCat; TA542 → Mummy Spider). "
                    "Indicators deduplicate on `(type, canonical_value)` keys.")
    with st.expander("Relationship classification"):
        st.markdown("Sentence-level entity co-occurrence + lexical cue patterns "
                    "(`exploited`, `deployed`, `beacons to`, `followed by`, `attribute`…) with "
                    "per-pattern strength. Every edge retains its supporting sentence, source and report ID.")
    with st.expander("Semantic search & deduplication"):
        st.markdown("TF-IDF (1–2 grams, sublinear TF) cosine similarity over the report corpus + entity "
                    "cards — a zero-download stand-in for sentence-transformers embeddings. "
                    "Report cosine ≥ 0.88 ⇒ deduplicated and converted into a corroborating source.")
    with st.expander("Confidence scoring"):
        st.code("confidence = min(0.99, strength × reliability × (0.4 + 0.6 × (1 − e^(−(sources+1)/2))) × recency + 0.08)\n"
                "recency = 0.55 + 0.45 × e^(−age_days/45)", language="text")
        st.markdown("Combines Admiralty-style source reliability, independent-source corroboration, "
                    "and exponential recency decay. Edges additionally weight extraction strength.")
    with st.expander("Campaign correlation"):
        st.markdown("Connected components over the actor–malware–campaign–indicator subgraph "
                    "(tools/techniques excluded to avoid universal connectors). New cross-actor "
                    "pairs trigger correlation alerts with the shared infrastructure or malware lineage.")
    st.caption("⚠️ Demo environment: simulated connectors over public-knowledge entities + synthetic "
               "incident generation. Not live threat data — validate before operational use.")

st.caption("ThreatWeave · single-file Streamlit demo · evidence-linked intelligence graph · "
           "no API keys · STIX 2.1-compatible export")