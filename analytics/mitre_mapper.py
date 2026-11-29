"""
analytics/mitre_mapper.py — hujum ma'lumotini (payload) MITRE ATT&CK texnikalariga bog'lash.

Ikki klassifikator bor (taqqoslash uchun):
  HybridClassifier       — AI-Hybrid: normallashtirish (URL/HTML dekodlash, SQL izohlarini olib
                           tashlash, katta-kichik harf), kontekst. Buyruq faqat zararli qoidaga
                           mos kelsa signal beradi (alohida oq ro'yxat yo'q: uptime, df kabi oddiy
                           buyruqlar hech bir qoidaga tushmaydi). Cheklov: whoami, id, uname, crontab -l
                           kabi kashfiyot buyruqlari ma'murlar uchun ham odatiy, ular low/high signal beradi.
  TraditionalSignatures  — an'anaviy: statik qatorlar (bir marta URL-dekodlash, harf sezgir),
                           har bir buyruq avtomatik ravishda "shubhali" deb belgilanadi.

Asosiy texnikalar (spetsifikatsiya): T1110 Brute Force, T1190 SQLi, T1059.007 XSS,
T1083 LFI, T1059.004 RCE, T1548 PrivEsc (+ qo'shimcha: canary, exfiltration va h.k.).
"""
import html
import re
import urllib.parse
from dataclasses import dataclass, field

import config

# id -> (nomi, taktika)
TECHNIQUES = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.004": ("Brute Force: Credential Stuffing", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application (SQLi)", "Initial Access"),
    "T1059.007": ("Command and Scripting Interpreter: JavaScript (XSS)", "Execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell (RCE)", "Execution"),
    "T1083": ("File and Directory Discovery (LFI)", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1548.001": ("Abuse Elevation Control: Setuid and Setgid", "Privilege Escalation"),
    "T1548.003": ("Abuse Elevation Control: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files (Canary)", "Credential Access"),
    "T1005": ("Data from Local System (Canary)", "Collection"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
}


@dataclass
class Detection:
    mitre_id: str
    attack_type: str
    severity: str
    reason: str = ""
    is_canary: bool = False
    extra: dict = field(default_factory=dict)

    @property
    def mitre_name(self):
        return TECHNIQUES.get(self.mitre_id, ("Unknown", "Unknown"))[0]

    @property
    def tactic(self):
        return TECHNIQUES.get(self.mitre_id, ("Unknown", "Unknown"))[1]

    @property
    def rank(self):
        return config.SEVERITY_ORDER.get(self.severity, 0)


def top_detection(detections):
    """Eng xavfli aniqlashni qaytaradi (yoki None)."""
    return max(detections, key=lambda d: d.rank, default=None)


_I = re.IGNORECASE


def _rule(pattern, mitre_id, attack_type, severity, flags=_I):
    return re.compile(pattern, flags), mitre_id, attack_type, severity


# ==========================================================================
#  AI-HYBRID klassifikator
# ==========================================================================
class HybridClassifier:
    name = config.MODE_HYBRID

    COMMAND_RULES = [
        # RCE / reverse shell
        _rule(r"/dev/tcp/|\bnc(at)?\b[^\n]*\s-e\s|\bbash\s+-i\b|\bmkfifo\b|socat\b[^\n]*exec|"
              r"python3?\s+-c\s+['\"][^'\"]*socket", "T1059.004", "rce", "critical"),
        _rule(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "T1059.004", "rce", "critical"),
        # Privilege escalation
        _rule(r"\bsudo\s+(find|vim?|less|more|awk|python3?|perl|env|nmap|tar|man|ftp|zip)\b[^\n]*"
              r"(-exec|/bin/(ba)?sh|:!|system\(|pty\.spawn|--checkpoint-action|!/bin)",
              "T1548.003", "privesc", "critical"),
        _rule(r">>?\s*/etc/sudoers|NOPASSWD", "T1548.003", "privesc", "critical"),
        _rule(r"\bsudo\s+(-i\b|-s\b|su\b|(ba)?sh\b)", "T1548.003", "privesc", "high"),
        _rule(r"\bchmod\s+([ug]?\+s|[0-7]?[2467][0-7]{3})\b", "T1548.001", "privesc", "high"),
        _rule(r"\b(pkexec|CVE-\d{4}-\d+|dirtypipe|pwnkit|linpeas|linenum)\b", "T1548", "privesc", "high"),
        _rule(r"\bfind\b[^\n]*-perm\s+(-4000|-u=s|/4000|-2000|-g=s|/6000)", "T1548.001", "privesc", "medium"),
        _rule(r"\bsudo\s+-l\b", "T1548.003", "privesc", "medium"),
        _rule(r"^\s*su(\s+-)?(\s+root)?\s*$", "T1548", "privesc", "medium"),
        # Ma'lumot o'g'irlash va yashirish
        _rule(r"\bscp\b[^\n]*@|\bcurl\b[^\n]*(-T\s|--upload-file|-F\s|--data-binary\s+@|-d\s+@)|"
              r"\bnc\b\s+\S+\s+\d+\s*<|base64\b[^\n]*\|\s*(curl|nc)", "T1048", "exfiltration", "high"),
        _rule(r"\b(wget|curl)\b[^\n]*\b(https?|ftp)://", "T1105", "tool_transfer", "high"),
        _rule(r"\bcrontab\s+-|\|\s*crontab\b|/etc/cron", "T1053.003", "persistence", "high"),
        _rule(r"authorized_keys", "T1098.004", "persistence", "high"),
        _rule(r"\bhistory\s+-c\b|unset\s+HISTFILE|rm\b[^\n]*(\.bash_history|/var/log/)",
              "T1070.003", "defense_evasion", "high"),
        # Parol fayllari va kashfiyot
        _rule(r"/etc/shadow", "T1003.008", "credential_dump", "high"),
        _rule(r"\bcat\s+/etc/passwd\b", "T1003.008", "credential_dump", "medium"),
        _rule(r"\bgrep\b[^\n]*-r[^\n]*(pass(word|wd)?|secret|api_?key|token)", "T1083", "discovery", "medium"),
        _rule(r"\bfind\s+/\S*[^\n]*-name|\blocate\b|\bls\s+-\w*\s+/(root|srv|etc|var/backups)\b",
              "T1083", "discovery", "low"),
        _rule(r"^\s*(uname|lscpu|hostnamectl|id|whoami)\b|cat\s+/etc/(os-release|issue|lsb-release)|"
              r"cat\s+/proc/(cpuinfo|version)", "T1082", "discovery", "low"),
    ]

    WEB_RULES = [
        _rule(r"[;|&`]\s*(id|whoami|uname|cat|ls|wget|curl|nc|bash|sh|ping|python3?)\b|"
              r"\$\([^)]*\)|`[^`]+`|\$\{IFS\}", "T1059.004", "rce", "critical"),
        _rule(r"\bunion\b\s+(all\s+)?\bselect\b", "T1190", "sqli", "critical"),
        _rule(r"'\s*(or|and)\s+['\"\w]+\s*(=|like)\s*['\"\w]+|'\s*(or|and)\s+\d+\s*=\s*\d+|'\s*(--|#)|"
              r";\s*(drop|delete|insert|update|shutdown)\b|\b(sleep|benchmark|pg_sleep)\s*\(|"
              r"waitfor\s+delay|information_schema|@@version|\bconvert\s*\(\s*int", "T1190", "sqli", "high"),
        _rule(r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|php://|file://|(boot|win)\.ini|%00|\x00",
              "T1083", "lfi", "high"),
        _rule(r"<\s*script|javascript\s*:|\bon(error|load|mouseover|focus|click|toggle)\s*=|"
              r"<\s*(iframe|svg|img|body|details)\b[^>]*\bon\w+\s*=|<\s*iframe", "T1059.007", "xss", "high"),
    ]

    SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|"
                            r"acunetix|nessus|openvas|feroxbuster|ffuf", _I)
    PROBE_PATH = re.compile(r"/\.env\b|/\.git|/wp-(admin|login)|phpmyadmin|/backup\.(zip|sql|tar)|"
                            r"/server-status|/config\.php|/admin\.php", _I)

    @staticmethod
    def normalize(text):
        """Chetlab o'tish usullarini yo'qotish: %xx, &#61;, /**/, ortiqcha bo'shliq."""
        if not text:
            return ""
        out = text
        for _ in range(3):                       # ikki/uch marta kodlanganlarni ham ochamiz
            decoded = urllib.parse.unquote_plus(out)
            if decoded == out:
                break
            out = decoded
        out = html.unescape(out)
        out = re.sub(r"/\*.*?\*/", " ", out)     # SQL izohlari: UN/**/ION -> UN ION
        out = re.sub(r"\s+", " ", out)
        return out

    def classify_command(self, cmd):
        found = []
        for pattern, mid, atype, sev in self.COMMAND_RULES:
            if pattern.search(cmd):
                found.append(Detection(mid, atype, sev, reason=pattern.pattern[:60]))
        return _dedupe(found)

    def classify_web(self, method, path, raw_url, values, headers):
        """values — barcha parametr va forma qiymatlari (allaqachon bir marta dekodlangan)."""
        found = []
        blob = self.normalize(" ".join([path] + [str(v) for v in values]))
        for pattern, mid, atype, sev in self.WEB_RULES:
            if pattern.search(blob):
                found.append(Detection(mid, atype, sev, reason=pattern.pattern[:60]))
        ua = headers.get("user-agent", "")
        if self.SCANNER_UA.search(ua):
            found.append(Detection("T1595.002", "scanner", "low", reason="scanner user-agent"))
        if self.PROBE_PATH.search(path):
            found.append(Detection("T1595.003", "scanner", "low", reason="sensitive path probe"))
        return _dedupe(found)


# ==========================================================================
#  TRADITIONAL (an'anaviy) imzolar — taqqoslash uchun bazaviy daraja
# ==========================================================================
class TraditionalSignatures:
    name = config.MODE_TRADITIONAL

    COMMAND_SIGNATURES = [
        ("wget http", "T1105", "tool_transfer", "high"),
        ("/dev/tcp/", "T1059.004", "rce", "critical"),
        ("nc -e", "T1059.004", "rce", "critical"),
        ("cat /etc/shadow", "T1003.008", "credential_dump", "high"),
        ("chmod +s", "T1548.001", "privesc", "high"),
        ("sudo su", "T1548.003", "privesc", "high"),
    ]
    WEB_SIGNATURES = [
        ("' or '1'='1", "T1190", "sqli", "high"),
        ("' or 1=1", "T1190", "sqli", "high"),
        ("union select", "T1190", "sqli", "critical"),
        ("UNION SELECT", "T1190", "sqli", "critical"),
        ("<script>", "T1059.007", "xss", "high"),
        ("../", "T1083", "lfi", "high"),
        ("/etc/passwd", "T1083", "lfi", "high"),
        (";id", "T1059.004", "rce", "critical"),
        ("; cat ", "T1059.004", "rce", "critical"),
    ]

    def classify_command(self, cmd):
        found = [Detection(mid, at, sev, reason=f"signature: {sig}")
                 for sig, mid, at, sev in self.COMMAND_SIGNATURES if sig in cmd]
        # An'anaviy yondashuv: honeypot'dagi HAR QANDAY buyruq — shubhali faollik
        found.append(Detection("T1059.004", "shell_activity", "low", reason="any command on honeypot"))
        return _dedupe(found)

    def classify_web(self, method, path, raw_url, values, headers):
        blob = urllib.parse.unquote_plus(raw_url + " " + " ".join(str(v) for v in values))
        return _dedupe([Detection(mid, at, sev, reason=f"signature: {sig}")
                        for sig, mid, at, sev in self.WEB_SIGNATURES if sig in blob])


def _dedupe(detections):
    """Bir xil MITRE ID dan faqat eng xavflisini qoldiradi."""
    best = {}
    for d in detections:
        if d.mitre_id not in best or d.rank > best[d.mitre_id].rank:
            best[d.mitre_id] = d
    return sorted(best.values(), key=lambda d: -d.rank)


def get_classifier(mode):
    return HybridClassifier() if mode == config.MODE_HYBRID else TraditionalSignatures()


def canary_detection(canary_name, action="read"):
    info = config.CANARY_FILES[canary_name]
    return Detection(info["mitre_id"], "canary_theft", "critical",
                     reason=f"canary {action}: {canary_name}", is_canary=True,
                     extra={"canary": canary_name, "action": action})
