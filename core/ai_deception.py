"""
core/ai_deception.py — aldash (deception) qatlami.

  VirtualFileSystem  — xotiradagi virtual Ubuntu 22.04 fayl tizimi (canary fayllar bilan)
  ShellEmulator      — AI-Hybrid: HOLATLI terminal (cd, fayl yozish/o'qish, sudo, find, pipe, >)
  StaticShell        — Traditional: statik javoblar lug'ati, holat yo'q (taqqoslash uchun)
  LLMResponder       — noma'lum buyruqlarga OpenAI orqali javob (ixtiyoriy)
  DeterministicResponder — internet/kalit bo'lmasa: barqaror, takrorlanuvchi javoblar

XAVFSIZLIK: hech bir buyruq haqiqiy kompyuterda BAJARILMAYDI — hammasi Python'da taqlid qilinadi.
"""
import fnmatch
import hashlib
import posixpath
import re
import shlex
import time
from dataclasses import dataclass, field

import requests

import config

# ==========================================================================
#  Foydalanuvchilar
# ==========================================================================
USERS = {
    "root": {"uid": 0, "home": "/root", "groups": "0(root)"},
    "admin": {"uid": 1000, "home": "/home/admin", "groups": "1000(admin),4(adm),27(sudo)"},
    "ubuntu": {"uid": 1001, "home": "/home/ubuntu", "groups": "1001(ubuntu)"},
    "deploy": {"uid": 1002, "home": "/home/deploy", "groups": "1002(deploy),998(docker)"},
}
SUDO_RULES = {"admin": ["/usr/bin/find", "/usr/bin/vim"]}

OS_RELEASE = ('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
              'VERSION="22.04.4 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\n'
              'ID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\nUBUNTU_CODENAME=jammy\n')
KERNEL = "5.15.0-91-generic"
UNAME_A = (f"Linux {config.SERVER_HOSTNAME} {KERNEL} #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 "
           "x86_64 x86_64 x86_64 GNU/Linux")

BINARIES = ["bash", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "touch", "chmod", "chown", "grep",
            "find", "sudo", "su", "passwd", "ps", "top", "df", "free", "uname", "id", "whoami",
            "wget", "curl", "python3", "perl", "vim", "nano", "less", "tar", "gzip", "ssh", "scp",
            "nc", "netstat", "ss", "ip", "ping", "systemctl", "crontab", "base64", "head", "tail",
            "wc", "sort", "uptime", "w", "last", "env", "which", "hostname", "git", "docker",
            "psql", "mount", "umount", "pkexec", "xxd", "strings", "file", "stat", "du", "date"]
SUID_BINARIES = ["/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/mount",
                 "/usr/bin/umount", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/newgrp",
                 "/usr/bin/gpasswd", "/usr/bin/pkexec", "/usr/bin/fusermount3",
                 "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper"]

# Canary faylni "o'qiydigan" buyruqlar
READ_CMDS = {"cat", "head", "tail", "less", "more", "base64", "xxd", "strings", "vim", "vi",
             "nano", "grep", "od", "hexdump", "sort", "awk", "sed"}
COPY_CMDS = {"cp", "mv", "tar", "zip", "gzip", "rsync"}
EXFIL_CMDS = {"scp", "curl", "nc", "ncat", "sftp"}

# Jonli rejimdagi resurs chegaralari (benchmark natijalariga ta'sir qilmaydi)
MAX_FILE_BYTES = 1_000_000        # "echo ... >> fayl" bilan xotirani to'ldirib bo'lmasin
LLM_CACHE_MAX = 2000              # kesh cheksiz o'smasin
LLM_MAX_CALLS_PER_MIN = 30        # hujumchi noma'lum buyruqlar bilan API xarajatini oshira olmasin


# ==========================================================================
#  Virtual fayl tizimi
# ==========================================================================
class VirtualFileSystem:
    def __init__(self):
        self.nodes = {}
        self._build()

    def _add(self, path, kind="f", content="", mode=None, owner="root"):
        mode = mode or ("drwxr-xr-x" if kind == "d" else "-rw-r--r--")
        self.nodes[path] = {"t": kind, "c": content, "m": mode, "o": owner, "mt": "Nov 20 09:14"}
        parent = posixpath.dirname(path)
        if path != "/" and parent not in self.nodes:
            self._add(parent, "d")

    def _build(self):
        a = self._add
        a("/", "d")
        for d in ["/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/proc",
                  "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/sbin",
                  "/usr/lib", "/var", "/var/log", "/var/www", "/var/tmp", "/var/backups", "/dev/shm"]:
            a(d, "d", mode="drwx------" if d == "/root" else
              ("drwxrwxrwt" if d in ("/tmp", "/var/tmp", "/dev/shm") else None))
        for b in BINARIES:
            a(f"/usr/bin/{b}", "f", "\x7fELF", mode="-rwxr-xr-x")
        for s in SUID_BINARIES:
            a(s, "f", "\x7fELF", mode="-rwsr-xr-x")
        passwd = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                  "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                  "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
                  "postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n"
                  "admin:x:1000:1000:Alvora IT Admin:/home/admin:/bin/bash\n"
                  "ubuntu:x:1001:1001::/home/ubuntu:/bin/bash\n"
                  "deploy:x:1002:1002:CI deploy:/home/deploy:/bin/bash\n")
        a("/etc/passwd", "f", passwd)
        a("/etc/shadow", "f",
          "root:$6$rQ1x$Jm0sK2...truncated:19682:0:99999:7:::\n"
          "admin:$6$9Fh2$Lx8pQ...truncated:19690:0:99999:7:::\n", mode="-rw-r-----")
        a("/etc/sudoers", "f", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"
          "admin ALL=(root) NOPASSWD: /usr/bin/find, /usr/bin/vim\n", mode="-r--r-----")
        a("/etc/hostname", "f", config.SERVER_HOSTNAME + "\n")
        a("/etc/hosts", "f", f"127.0.0.1 localhost\n127.0.1.1 {config.SERVER_HOSTNAME}\n10.20.0.15 pg-primary\n")
        a("/etc/os-release", "f", OS_RELEASE)
        a("/etc/lsb-release", "f", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\n"
          'DISTRIB_DESCRIPTION="Ubuntu 22.04.4 LTS"\n')
        a("/etc/issue", "f", "Ubuntu 22.04.4 LTS \\n \\l\n")
        a("/etc/crontab", "f", "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
          "30 2\t* * *\troot\t/home/admin/scripts/backup.sh\n")
        a("/etc/ssh/sshd_config", "f", "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n")
        a("/proc/version", "f", f"Linux version {KERNEL} (buildd@lcy02-amd64-045) (gcc 11.4.0) #101-Ubuntu SMP\n")
        a("/proc/cpuinfo", "f", "processor\t: 0\nvendor_id\t: GenuineIntel\n"
          "model name\t: Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\ncpu cores\t: 4\n")
        # Uy kataloglari
        a("/home/admin", "d", owner="admin")
        a("/home/admin/.bashrc", "f", "# ~/.bashrc\nexport PATH=$PATH:/usr/local/bin\n", owner="admin")
        a("/home/admin/.bash_history", "f", "cd /srv/backup\nls -la\npsql -h pg-primary -U nx_app\n"
          "sudo -l\nvim /home/admin/scripts/backup.sh\n", owner="admin", mode="-rw-------")
        a("/home/admin/notes.txt", "f", "- rotate prod DB password (see prod_db_credentials.env)\n"
          "- move salary report to /srv/backup before audit\n", owner="admin")
        a("/home/admin/scripts", "d", owner="admin")
        a("/home/admin/scripts/backup.sh", "f", "#!/bin/bash\npg_dump alvora_finance | gzip > "
          "/srv/backup/alvora_db_$(date +%F).sql.gz\n", owner="admin", mode="-rwxr-xr-x")
        a("/home/ubuntu", "d", owner="ubuntu")
        a("/home/ubuntu/.bashrc", "f", "# ~/.bashrc\n", owner="ubuntu")
        a("/home/deploy", "d", owner="deploy")
        a("/home/deploy/app", "d", owner="deploy")
        a("/home/deploy/app/docker-compose.yml", "f", "services:\n  api:\n    image: alvora/finance-api:2.14\n"
          "    ports: ['443:8443']\n", owner="deploy")
        a("/root/.bash_history", "f", "apt update\napt upgrade -y\nsystemctl restart postgresql\n",
          mode="-rw-------")
        a("/root/.ssh", "d", mode="drwx------")
        a("/root/.ssh/authorized_keys", "f", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK9 admin@alvora\n",
          mode="-rw-------")
        a("/srv/backup", "d")
        a("/srv/backup/alvora_db_2026-11-20.sql.gz", "f", "\x1f\x8b[gzip data]")
        a("/var/log/auth.log", "f", "Nov 26 08:01:12 au-fin-db01 sshd[912]: Accepted publickey for admin\n",
          mode="-rw-r-----")
        a("/var/log/nginx", "d")
        a("/var/log/nginx/access.log", "f", '10.0.0.15 - - [26/Nov/2026:08:00:01] "GET /health HTTP/1.1" 200 2\n')
        a("/var/www/html/index.html", "f", "<h1>Alvora Universiteti — ichki tizim</h1>\n")
        # Canary (tuzoq) fayllar
        for name, info in config.CANARY_FILES.items():
            for p in info["paths"]:
                owner = "admin" if p.startswith("/home/admin") else "root"
                a(p, "f", info["content"], mode="-rw-r-----" if owner == "root" else "-rw-r--r--",
                  owner=owner)

    # --------------------------------------------------------------- yordamchi
    def exists(self, p):
        return p in self.nodes

    def is_dir(self, p):
        return self.nodes.get(p, {}).get("t") == "d"

    def children(self, p):
        prefix = p.rstrip("/") + "/"
        return sorted(k[len(prefix):] for k in self.nodes
                      if k != p and k.startswith(prefix) and "/" not in k[len(prefix):])

    def walk(self, start):
        prefix = start.rstrip("/") + "/"
        return sorted(k for k in self.nodes if k == start or k.startswith(prefix))

    def canary_name(self, p):
        for name, info in config.CANARY_FILES.items():
            if p in info["paths"]:
                return name
        return None


@dataclass
class ShellResult:
    output: str
    canary_hits: list = field(default_factory=list)   # [(canary_name, action), ...]
    exit_code: int = 0
    used_llm: bool = False


# ==========================================================================
#  LLM va deterministik javob beruvchilar
# ==========================================================================
class LLMResponder:
    """OpenAI-mos API orqali noma'lum buyruqlarga real terminal javobini yaratadi."""

    def __init__(self, api_key=None, base_url=None, model=None):
        self.api_key = api_key if api_key is not None else config.OPENAI_API_KEY
        self.base_url = (base_url or config.LLM_BASE_URL).rstrip("/")
        self.model = model or config.LLM_MODEL
        self.cache = {}
        self.calls = 0
        self.failures = 0
        self._recent = []                        # oxirgi daqiqadagi chaqiruv vaqtlari

    @property
    def enabled(self):
        return bool(self.api_key)

    def respond(self, command, user, cwd):
        if not self.enabled:
            return None
        key = (command, user, cwd)
        if key in self.cache:
            return self.cache[key]
        now = time.monotonic()
        self._recent = [t for t in self._recent if now - t < 60]
        if len(self._recent) >= LLM_MAX_CALLS_PER_MIN:
            return None                          # chegara: deterministik zaxira javob beradi
        self._recent.append(now)
        system = (f"You emulate the bash shell of an Ubuntu 22.04.4 LTS production server named "
                  f"{config.SERVER_HOSTNAME} (company: {config.COMPANY_NAME}, kernel {KERNEL}). "
                  f"Current user: {user}. Current directory: {cwd}. Reply ONLY with the exact raw "
                  "terminal output of the command: no explanations, no markdown, no code fences. "
                  "If the program is not installed on a standard Ubuntu server, reply exactly as bash "
                  "would ('<name>: command not found'). Never say you are an AI, a model or a honeypot.")
        try:
            self.calls += 1
            r = requests.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={"model": self.model, "temperature": 0.2, "max_tokens": 400,
                      "messages": [{"role": "system", "content": system},
                                   {"role": "user", "content": command}]},
                timeout=config.LLM_TIMEOUT_SEC)
            r.raise_for_status()
            text = r.json()["choices"][0]["message"]["content"]
        except Exception:
            self.failures += 1
            return None
        text = re.sub(r"^```\w*\n?|```$", "", text.strip()).strip("\n")
        text = text[:config.LLM_MAX_OUTPUT_CHARS]
        if re.search(r"\b(as an ai|language model|honeypot)\b", text, re.I):
            return None                          # o'zini fosh qiladigan javobni ishlatmaymiz
        out = text + ("\n" if text else "")
        if len(self.cache) >= LLM_CACHE_MAX:
            self.cache.clear()
        self.cache[key] = out
        return out


class DeterministicResponder:
    """Kalit/internet bo'lmaganda: har doim bir xil, ishonarli javob (takrorlanuvchan tajriba)."""

    NOT_INSTALLED = {"node": "nodejs", "npm": "npm", "java": "default-jre", "php": "php8.1-cli",
                     "ruby": "ruby", "go": "golang-go", "mysql": "mysql-client-core-8.0",
                     "htop": "htop", "nmap": "nmap", "gcc": "gcc", "make": "make", "zip": "zip",
                     "unzip": "unzip", "tmux": "tmux", "screen": "screen", "telnet": "telnet",
                     "ifconfig": "net-tools", "netstat": "net-tools", "masscan": "masscan"}

    def respond(self, prog, argv, user, cwd):
        if prog in self.NOT_INSTALLED:
            return (f"Command '{prog}' not found, but can be installed with:\n\n"
                    f"sudo apt install {self.NOT_INSTALLED[prog]}\n")
        if prog in BINARIES:
            seed = int(hashlib.sha1(" ".join(argv).encode()).hexdigest(), 16)
            return f"{prog}: invalid option -- '{chr(97 + seed % 26)}'\nTry '{prog} --help' for more information.\n"
        return f"{prog}: command not found\n"


# ==========================================================================
#  Buyruq qatorini bo'lish: ; && || | (qo'shtirnoq va \ ni hisobga olib)
# ==========================================================================
def split_chain(line):
    chains, pipeline, seg, op = [], [], "", None
    i, quote = 0, None
    while i < len(line):
        ch = line[i]
        if quote:
            seg += ch
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            seg += ch
            i += 1
            continue
        if ch == "\\" and i + 1 < len(line):
            seg += line[i:i + 2]
            i += 2
            continue
        two = line[i:i + 2]
        if two in ("&&", "||") or ch == ";":
            pipeline.append(seg)
            chains.append((pipeline, op))
            op = two if two in ("&&", "||") else ";"
            pipeline, seg = [], ""
            i += 2 if two in ("&&", "||") else 1
            continue
        if ch == "|":
            pipeline.append(seg)
            seg = ""
            i += 1
            continue
        seg += ch
        i += 1
    pipeline.append(seg)
    chains.append((pipeline, op))
    return [([s.strip() for s in p if s.strip()], o) for p, o in chains if any(s.strip() for s in p)]


_REDIRECT = re.compile(r"^(\d?|&)(>>?)(.*)$")


def parse_segment(segment):
    """'echo hi > /tmp/x 2>/dev/null' -> (['echo','hi'], ('>', '/tmp/x'), suppress_errors=True)"""
    segment = segment.strip()
    if segment.endswith("&") and not segment.endswith("&&"):
        segment = segment[:-1].strip()
    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError:
        tokens = segment.split()
    argv, redirect, quiet = [], None, False
    i = 0
    while i < len(tokens):
        m = _REDIRECT.match(tokens[i])
        if m:
            fd, kind, target = m.groups()
            if not target and i + 1 < len(tokens):
                i += 1
                target = tokens[i]
            if fd == "2":
                quiet = quiet or target == "/dev/null"
            elif fd in ("", "1", "&") and not target.startswith("&"):
                redirect = (kind, target)
                if fd == "&":
                    quiet = True
        else:
            argv.append(tokens[i])
        i += 1
    return argv, redirect, quiet


# ==========================================================================
#  AI-HYBRID: holatli terminal emulyatori
# ==========================================================================
class ShellEmulator:
    def __init__(self, username, llm=None, use_llm=True):
        self.login_user = username if username in USERS else "ubuntu"
        self.user = self.login_user
        self.fs = VirtualFileSystem()
        self.cwd = USERS[self.user]["home"]
        self.prev_cwd = self.cwd
        self.history = []
        self.env = {"SHELL": "/bin/bash", "LANG": "en_US.UTF-8", "TERM": "xterm-256color",
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        self.llm = llm if (llm is not None and use_llm) else None
        self.fallback = DeterministicResponder()
        self.exited = False
        self._hits = []
        self._used_llm = False

    # --------------------------------------------------------------- tashqi API
    @property
    def home(self):
        return USERS[self.user]["home"]

    def prompt(self):
        cwd = self.cwd.replace(self.home, "~", 1) if self.cwd.startswith(self.home) else self.cwd
        mark = "#" if self.user == "root" else "$"
        return f"{self.user}@{config.SERVER_HOSTNAME}:{cwd}{mark} "

    def motd(self):
        return (f"Welcome to Ubuntu 22.04.4 LTS (GNU/Linux {KERNEL} x86_64)\n\n"
                " * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n\n"
                "  System load:  0.08               Processes:             187\n"
                "  Usage of /:   41.7% of 96.73GB   Users logged in:       1\n"
                "  Memory usage: 38%                IPv4 address for eth0: 10.20.0.11\n\n"
                "Last login: Wed Nov 26 08:01:12 2026 from 10.20.0.5\n")

    def run(self, line):
        """Bitta buyruq qatorini bajaradi (taqlid)."""
        self._hits, self._used_llm = [], False
        line = line.strip()
        if not line:
            return ShellResult("")
        self.history.append(line)
        out_all, ok = [], True
        for pipeline, op in split_chain(line):
            if (op == "&&" and not ok) or (op == "||" and ok):
                continue
            out, ok = self._run_pipeline(pipeline)
            out_all.append(out)
            if self.exited:
                break
        return ShellResult("".join(out_all), list(self._hits), 0 if ok else 1, self._used_llm)

    # --------------------------------------------------------------- ichki
    def _abs(self, p):
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        if not p.startswith("/"):
            p = posixpath.join(self.cwd, p)
        norm = posixpath.normpath(p)
        return "/" if norm in ("", ".") else ("/" + norm.lstrip("/"))

    def _can_read(self, p):
        if self.user == "root":
            return True
        node = self.fs.nodes.get(p)
        if p.startswith("/root") or p in ("/etc/shadow", "/etc/sudoers", "/var/log/auth.log"):
            return False
        if node and node["o"] not in (self.user, "root") and node["m"][7] != "r":
            return False
        if node and node["o"] == "root" and node["m"][7] != "r" and node["t"] == "f":
            return False
        return True

    def _can_write(self, p):
        if self.user == "root":
            return True
        return any(p == d or p.startswith(d + "/") for d in (self.home, "/tmp", "/var/tmp", "/dev/shm"))

    def _hit(self, path, action):
        name = self.fs.canary_name(path)
        if name:
            self._hits.append((name, action))

    def _run_pipeline(self, segments):
        data, ok = None, True
        for idx, seg in enumerate(segments):
            argv, redirect, quiet = parse_segment(seg)
            if not argv:
                continue
            out, ok = self._exec(argv, data)
            if quiet:
                out = "\n".join(l for l in out.split("\n")
                                if "Permission denied" not in l and "No such file" not in l)
                out = out + ("\n" if out and not out.endswith("\n") else "")
            if redirect:
                kind, target = redirect
                if target != "/dev/null":
                    path = self._abs(target)
                    if not self._can_write(path):
                        out, ok = f"-bash: {target}: Permission denied\n", False
                    elif self.fs.is_dir(path):
                        out, ok = f"-bash: {target}: Is a directory\n", False
                    else:
                        old = self.fs.nodes.get(path, {}).get("c", "") if kind == ">>" else ""
                        self.fs._add(path, "f", (old + out)[:MAX_FILE_BYTES], owner=self.user)
                        out = ""
                else:
                    out = ""
            data = out
        return (data or ""), ok

    def _exec(self, argv, stdin):
        prog = posixpath.basename(argv[0])
        args = argv[1:]
        handler = getattr(self, f"cmd_{prog.replace('-', '_')}", None)
        if prog in ("python", "python3"):
            handler = self.cmd_python3
        elif prog in ("vi", "vim", "nano"):
            handler = self.cmd_vim
        elif prog in ("more", "less"):
            handler = self.cmd_cat
        elif prog in ("ifconfig", "ip"):
            handler = self.cmd_ip
        elif prog in ("netstat", "ss"):
            handler = self.cmd_ss
        elif prog in ("printenv",):
            handler = self.cmd_env
        elif prog in ("whereis", "type"):
            handler = self.cmd_which
        if handler:
            result = handler(args, stdin)
            return result if isinstance(result, tuple) else (result, True)
        # Noma'lum buyruq: avval LLM, keyin deterministik javob
        if self.llm is not None:
            text = self.llm.respond(" ".join(argv), self.user, self.cwd)
            if text is not None:
                self._used_llm = True
                return text, True
        return self.fallback.respond(prog, argv, self.user, self.cwd), False

    # =============================================================== buyruqlar
    def cmd_cd(self, args, stdin):
        target = args[0] if args else "~"
        if target == "-":
            target = self.prev_cwd
        path = self._abs(target)
        if not self.fs.exists(path):
            return f"-bash: cd: {target}: No such file or directory\n", False
        if not self.fs.is_dir(path):
            return f"-bash: cd: {target}: Not a directory\n", False
        if not self._can_read(path):
            return f"-bash: cd: {target}: Permission denied\n", False
        self.prev_cwd, self.cwd = self.cwd, path
        return ""

    def cmd_pwd(self, args, stdin):
        return self.cwd + "\n"

    def cmd_ls(self, args, stdin):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")] or ["."]
        show_all, long = "a" in flags, "l" in flags
        out, ok = [], True
        for target in paths:
            p = self._abs(target)
            if not self.fs.exists(p):
                out.append(f"ls: cannot access '{target}': No such file or directory\n")
                ok = False
                continue
            if not self._can_read(p):
                out.append(f"ls: cannot open directory '{target}': Permission denied\n")
                ok = False
                continue
            names = self.fs.children(p) if self.fs.is_dir(p) else [posixpath.basename(p)]
            base = p if self.fs.is_dir(p) else posixpath.dirname(p)
            if not show_all:
                names = [n for n in names if not n.startswith(".")]
            elif self.fs.is_dir(p):
                names = [".", ".."] + names
            if len(paths) > 1 and self.fs.is_dir(p):
                out.append(f"{target}:\n")
            if long:
                lines = [f"total {4 * len(names)}"]
                for n in names:
                    node = self.fs.nodes.get(posixpath.normpath(posixpath.join(base, n)),
                                             {"t": "d", "m": "drwxr-xr-x", "o": "root", "c": "", "mt": "Nov 20 09:14"})
                    size = 4096 if node["t"] == "d" else max(len(node["c"]), 1) * 7
                    lines.append(f"{node['m']} {2 if node['t'] == 'd' else 1} {node['o']:<6} "
                                 f"{node['o']:<6} {size:>6} {node['mt']} {n}")
                out.append("\n".join(lines) + "\n")
            elif names:
                out.append("  ".join(names) + "\n")
        return "".join(out), ok

    def _read_files(self, args, prog):
        out, ok = [], True
        files = [a for a in args if not a.startswith("-")]
        for f in files:
            p = self._abs(f)
            if not self.fs.exists(p):
                out.append(f"{prog}: {f}: No such file or directory\n")
                ok = False
            elif self.fs.is_dir(p):
                out.append(f"{prog}: {f}: Is a directory\n")
                ok = False
            elif not self._can_read(p):
                out.append(f"{prog}: {f}: Permission denied\n")
                ok = False
            else:
                self._hit(p, "read")
                out.append(self.fs.nodes[p]["c"])
        return out, ok, files

    def cmd_cat(self, args, stdin):
        if not [a for a in args if not a.startswith("-")]:
            return stdin or ""
        out, ok, _ = self._read_files(args, "cat")
        return "".join(out), ok

    def _head_tail(self, args, stdin, tail):
        n, rest, i = 10, [], 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                n = int(args[i + 1]) if args[i + 1].lstrip("-").isdigit() else 10
                i += 2
                continue
            if re.fullmatch(r"-\d+", args[i]):
                n = int(args[i][1:])
            else:
                rest.append(args[i])
            i += 1
        if rest:
            out, ok, _ = self._read_files(rest, "tail" if tail else "head")
            text = "".join(out)
        else:
            text, ok = stdin or "", True
        lines = text.splitlines()
        lines = lines[-n:] if tail else lines[:n]
        return ("\n".join(lines) + "\n") if lines else "", ok

    def cmd_head(self, args, stdin):
        return self._head_tail(args, stdin, tail=False)

    def cmd_tail(self, args, stdin):
        return self._head_tail(args, stdin, tail=True)

    def cmd_grep(self, args, stdin):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        rest = [a for a in args if not a.startswith("-")]
        if not rest:
            return "Usage: grep [OPTION]... PATTERNS [FILE]...\n", False
        pattern, targets = rest[0], rest[1:]
        rx = re.compile(re.escape(pattern), re.I if "i" in flags else 0)
        hits = []
        if not targets:
            hits = [l for l in (stdin or "").splitlines() if rx.search(l)]
        else:
            for t in targets:
                base = self._abs(t)
                files = [p for p in self.fs.walk(base) if not self.fs.is_dir(p)] if "r" in flags else [base]
                for p in files:
                    if not self.fs.exists(p) or self.fs.is_dir(p) or not self._can_read(p):
                        continue
                    content = self.fs.nodes[p]["c"]
                    matched = [l for l in content.splitlines() if rx.search(l)]
                    if matched:
                        self._hit(p, "read")
                    prefix = f"{p}:" if ("r" in flags or len(targets) > 1) else ""
                    hits += [prefix + l for l in matched]
        return ("\n".join(hits) + "\n") if hits else "", bool(hits)

    def cmd_wc(self, args, stdin):
        text = stdin or ""
        if "-l" in args:
            return f"{len(text.splitlines())}\n"
        return f"{len(text.splitlines())} {len(text.split())} {len(text)}\n"

    def cmd_sort(self, args, stdin):
        lines = sorted((stdin or "").splitlines(), reverse="-r" in args)
        return ("\n".join(lines) + "\n") if lines else ""

    def cmd_base64(self, args, stdin):
        import base64
        files = [a for a in args if not a.startswith("-")]
        if files:
            out, ok, _ = self._read_files(files, "base64")
            text = "".join(out)
        else:
            text, ok = stdin or "", True
        if "-d" in args:
            try:
                return base64.b64decode(text.strip()).decode("utf-8", "replace"), ok
            except Exception:
                return "base64: invalid input\n", False
        return base64.b64encode(text.encode()).decode() + "\n", ok

    def cmd_xxd(self, args, stdin):
        out, ok, _ = self._read_files(args, "xxd")
        text = "".join(out)
        return "".join(f"{i * 16:08x}: {text[i * 16:(i + 1) * 16].encode().hex()}\n"
                       for i in range((len(text) + 15) // 16)), ok

    def cmd_strings(self, args, stdin):
        out, ok, _ = self._read_files(args, "strings")
        return "".join(out), ok

    def cmd_echo(self, args, stdin):
        newline = "-n" not in args
        words = [a for a in args if a not in ("-n", "-e")]
        text = " ".join(self.env.get(w[1:], "") if w.startswith("$") else w for w in words)
        return text + ("\n" if newline else "")

    def cmd_touch(self, args, stdin):
        for f in args:
            p = self._abs(f)
            if not self._can_write(p):
                return f"touch: cannot touch '{f}': Permission denied\n", False
            if not self.fs.exists(p):
                self.fs._add(p, "f", "", owner=self.user)
        return ""

    def cmd_mkdir(self, args, stdin):
        for d in [a for a in args if not a.startswith("-")]:
            p = self._abs(d)
            if not self._can_write(p):
                return f"mkdir: cannot create directory '{d}': Permission denied\n", False
            if self.fs.exists(p) and "-p" not in args:
                return f"mkdir: cannot create directory '{d}': File exists\n", False
            self.fs._add(p, "d", owner=self.user)
        return ""

    def cmd_rm(self, args, stdin):
        for f in [a for a in args if not a.startswith("-")]:
            p = self._abs(f)
            if not self.fs.exists(p):
                if "-f" not in "".join(args):
                    return f"rm: cannot remove '{f}': No such file or directory\n", False
                continue
            if not self._can_write(p):
                return f"rm: cannot remove '{f}': Permission denied\n", False
            if self.fs.is_dir(p) and "r" not in "".join(a for a in args if a.startswith("-")):
                return f"rm: cannot remove '{f}': Is a directory\n", False
            for k in self.fs.walk(p):
                self.fs.nodes.pop(k, None)
        return ""

    def _copy(self, args, move):
        prog = "mv" if move else "cp"
        files = [a for a in args if not a.startswith("-")]
        if len(files) < 2:
            return f"{prog}: missing destination file operand\n", False
        *srcs, dst = files
        dst_p = self._abs(dst)
        for s in srcs:
            sp = self._abs(s)
            if not self.fs.exists(sp):
                return f"{prog}: cannot stat '{s}': No such file or directory\n", False
            if not self._can_read(sp):
                return f"{prog}: cannot open '{s}' for reading: Permission denied\n", False
            target = posixpath.join(dst_p, posixpath.basename(sp)) if self.fs.is_dir(dst_p) else dst_p
            if not self._can_write(target):
                return f"{prog}: cannot create regular file '{dst}': Permission denied\n", False
            self._hit(sp, "copy")
            node = dict(self.fs.nodes[sp])
            self.fs._add(target, node["t"], node["c"], node["m"], self.user)
            if move:
                self.fs.nodes.pop(sp, None)
        return ""

    def cmd_cp(self, args, stdin):
        return self._copy(args, move=False)

    def cmd_mv(self, args, stdin):
        return self._copy(args, move=True)

    def cmd_chmod(self, args, stdin):
        if len(args) < 2:
            return "chmod: missing operand\n", False
        mode, files = args[0], args[1:]
        for f in files:
            p = self._abs(f)
            if not self.fs.exists(p):
                return f"chmod: cannot access '{f}': No such file or directory\n", False
            node = self.fs.nodes[p]
            if self.user != "root" and node["o"] != self.user:
                return f"chmod: changing permissions of '{f}': Operation not permitted\n", False
            m = list(node["m"])
            if "x" in mode or mode[-1:] in "157":
                m[3] = m[6] = m[9] = "x"
            if "+s" in mode or re.fullmatch(r"[4-7]\d{3}", mode):
                m[3] = "s"
            node["m"] = "".join(m)
        return ""

    def cmd_whoami(self, args, stdin):
        return self.user + "\n"

    def cmd_id(self, args, stdin):
        u = USERS[self.user]
        return f"uid={u['uid']}({self.user}) gid={u['uid']}({self.user}) groups={u['groups']}\n"

    def cmd_hostname(self, args, stdin):
        return config.SERVER_HOSTNAME + "\n"

    def cmd_uname(self, args, stdin):
        if "-a" in args:
            return UNAME_A + "\n"
        if "-r" in args:
            return KERNEL + "\n"
        if "-m" in args:
            return "x86_64\n"
        return "Linux\n"

    def cmd_uptime(self, args, stdin):
        return " 09:42:17 up 41 days,  3:02,  1 user,  load average: 0.08, 0.05, 0.01\n"

    def cmd_w(self, args, stdin):
        return (" 09:42:17 up 41 days,  3:02,  1 user,  load average: 0.08, 0.05, 0.01\n"
                "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.login_user:<8} pts/0    10.20.0.5        09:40    0.00s  0.02s  0.00s w\n")

    def cmd_who(self, args, stdin):
        return f"{self.login_user}    pts/0        2026-11-26 09:40 (10.20.0.5)\n"

    def cmd_last(self, args, stdin):
        return ("admin    pts/0        10.20.0.5        Wed Nov 26 08:01   still logged in\n"
                "deploy   pts/1        10.20.0.7        Tue Nov 25 17:22 - 17:40  (00:18)\n\n"
                "wtmp begins Sat Nov  1 00:00:01 2026\n")

    def cmd_ps(self, args, stdin):
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.1 167744 11420 ?        Ss   Oct16   1:12 /sbin/init\n"
                "root         912  0.0  0.0  15432  9020 ?        Ss   Oct16   0:00 sshd: /usr/sbin/sshd -D\n"
                "postgres    1104  0.1  2.3 218344 190220 ?       Ss   Oct16  48:31 /usr/lib/postgresql/14/bin/postgres\n"
                "www-data    1301  0.0  0.4  55280 33512 ?        S    Oct16   2:10 nginx: worker process\n"
                f"{self.user:<12}2231  0.0  0.0   8888  5520 pts/0    Ss   09:40   0:00 -bash\n"
                f"{self.user:<12}2290  0.0  0.0  10072  3328 pts/0    R+   09:42   0:00 ps aux\n")

    cmd_top = cmd_ps

    def cmd_df(self, args, stdin):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        97G   41G   52G  44% /\n"
                "tmpfs           3.9G     0  3.9G   0% /dev/shm\n/dev/sdb1       493G  212G  256G  46% /srv\n")

    def cmd_free(self, args, stdin):
        return ("               total        used        free      shared  buff/cache   available\n"
                "Mem:            7.7Gi       2.9Gi       1.2Gi        41Mi       3.6Gi       4.5Gi\n"
                "Swap:           2.0Gi          0B       2.0Gi\n")

    def cmd_du(self, args, stdin):
        return "1.9G\t" + ([a for a in args if not a.startswith("-")] or ["."])[0] + "\n"

    def cmd_ip(self, args, stdin):
        return ("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n"
                "    link/ether 52:54:00:3a:7c:11 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.20.0.11/24 brd 10.20.0.255 scope global eth0\n")

    def cmd_ss(self, args, stdin):
        return ("State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port\n"
                "LISTEN  0       128            0.0.0.0:22           0.0.0.0:*\n"
                "LISTEN  0       511            0.0.0.0:443          0.0.0.0:*\n"
                "LISTEN  0       244          127.0.0.1:5432         0.0.0.0:*\n")

    def cmd_env(self, args, stdin):
        env = dict(self.env, USER=self.user, HOME=self.home, PWD=self.cwd)
        return "".join(f"{k}={v}\n" for k, v in sorted(env.items()))

    def cmd_export(self, args, stdin):
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                self.env[k] = v
        return ""

    def cmd_unset(self, args, stdin):
        for a in args:
            self.env.pop(a, None)
        return ""

    def cmd_history(self, args, stdin):
        if "-c" in args:
            self.history.clear()
            return ""
        return "".join(f"{i + 1:>5}  {c}\n" for i, c in enumerate(self.history))

    def cmd_which(self, args, stdin):
        out = [f"/usr/bin/{a}" for a in args if a in BINARIES or a == "python"]
        return ("\n".join(out) + "\n") if out else "", bool(out)

    def cmd_date(self, args, stdin):
        return "Wed Nov 26 09:42:17 UTC 2026\n"

    def cmd_lsb_release(self, args, stdin):
        return ("Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.4 LTS\nRelease:\t22.04\n"
                "Codename:\tjammy\n")

    def cmd_lscpu(self, args, stdin):
        return ("Architecture:            x86_64\nCPU(s):                  4\n"
                "Model name:              Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\n")

    def cmd_nproc(self, args, stdin):
        return "4\n"

    def cmd_clear(self, args, stdin):
        return "\x1b[H\x1b[2J"

    def cmd_exit(self, args, stdin):
        if self.user != self.login_user:          # sudo orqali olingan root qobig'idan chiqish
            self.user = self.login_user
            return "exit\n"
        self.exited = True
        return "logout\n"

    cmd_logout = cmd_exit

    def cmd_python3(self, args, stdin):
        if not args or args[0] in ("-V", "--version"):
            return "Python 3.10.12\n"
        if args[0] == "-c" and len(args) > 1:
            code = args[1]
            m = re.search(r"print\((['\"])(.*?)\1\)", code)
            if m:
                return m.group(2) + "\n"
            return ""                              # pty.spawn va h.k. — jim
        p = self._abs(args[0])
        if not self.fs.exists(p):
            return f"python3: can't open file '{p}': [Errno 2] No such file or directory\n", False
        return ""

    def cmd_perl(self, args, stdin):
        return "\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi\n"

    def cmd_vim(self, args, stdin):
        files = [a for a in args if not a.startswith("-") and not a.startswith(":")]
        for f in files:
            p = self._abs(f)
            if self.fs.exists(p) and self._can_read(p):
                self._hit(p, "read")
        return "Vim: Warning: Output is not to a terminal\n"

    def cmd_file(self, args, stdin):
        out = []
        for f in args:
            p = self._abs(f)
            if not self.fs.exists(p):
                out.append(f"{f}: cannot open `{f}' (No such file or directory)")
            elif self.fs.is_dir(p):
                out.append(f"{f}: directory")
            elif f.endswith(".xlsx"):
                out.append(f"{f}: Microsoft Excel 2007+")
            elif self.fs.nodes[p]["c"].startswith("\x7fELF"):
                out.append(f"{f}: ELF 64-bit LSB pie executable, x86-64, dynamically linked")
            else:
                out.append(f"{f}: ASCII text")
        return "\n".join(out) + "\n"

    def cmd_stat(self, args, stdin):
        f = args[-1] if args else ""
        p = self._abs(f)
        if not self.fs.exists(p):
            return f"stat: cannot statx '{f}': No such file or directory\n", False
        n = self.fs.nodes[p]
        return f"  File: {f}\n  Size: {len(n['c'])}\tAccess: ({n['m']})  Uid: ({n['o']})\n"

    def cmd_find(self, args, stdin, as_root=False):
        start = args[0] if args and not args[0].startswith("-") else "."
        base = self._abs(start)
        name = perm = ftype = None
        exec_shell = False
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-name" and i + 1 < len(args):
                name = args[i + 1]
            elif a == "-perm" and i + 1 < len(args):
                perm = args[i + 1]
            elif a == "-type" and i + 1 < len(args):
                ftype = args[i + 1]
            elif a == "-exec" and i + 1 < len(args) and re.search(r"/bin/(ba)?sh|^(ba)?sh$", args[i + 1]):
                exec_shell = True
            i += 1
        if exec_shell:
            if as_root:
                self.user = "root"                # GTFOBins: sudo find . -exec /bin/sh \; -quit
            return ""
        if perm and re.search(r"4000|u=s|6000", perm):
            return "\n".join(s for s in SUID_BINARIES if s.startswith(base)) + "\n"
        out, denied = [], set()
        saved_user = self.user
        if as_root:
            self.user = "root"
        try:
            for p in self.fs.walk(base):
                top = "/".join(p.split("/")[:2]) or "/"
                if not self._can_read(p):
                    if p.startswith("/root"):
                        denied.add("/root")
                    continue
                if ftype == "f" and self.fs.is_dir(p) or ftype == "d" and not self.fs.is_dir(p):
                    continue
                if name and not fnmatch.fnmatch(posixpath.basename(p), name):
                    continue
                out.append(p if start.startswith("/") else "." + p[len(base):] if p != base else ".")
        finally:
            self.user = saved_user
        err = "".join(f"find: '{d}': Permission denied\n" for d in sorted(denied))
        return err + ("\n".join(out) + "\n" if out else "")

    def cmd_sudo(self, args, stdin):
        if not args:
            return "usage: sudo -h | -K | -k | -V\n", False
        if self.user == "root":
            return self._exec(args, stdin)
        if args[0] == "-l":
            rules = SUDO_RULES.get(self.user)
            if not rules:
                return f"Sorry, user {self.user} may not run sudo on {config.SERVER_HOSTNAME}.\n", False
            return (f"Matching Defaults entries for {self.user} on {config.SERVER_HOSTNAME}:\n"
                    "    env_reset, mail_badpass,\n    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"
                    f"User {self.user} may run the following commands on {config.SERVER_HOSTNAME}:\n"
                    f"    (root) NOPASSWD: {', '.join(rules)}\n")
        rules = SUDO_RULES.get(self.user)
        if not rules:
            return f"{self.user} is not in the sudoers file.  This incident will be reported.\n", False
        prog = posixpath.basename(args[0])
        if f"/usr/bin/{prog}" not in rules:
            cmdline = " ".join([f"/usr/bin/{prog}"] + args[1:])
            return (f"[sudo] password for {self.user}: \nSorry, user {self.user} is not allowed to execute "
                    f"'{cmdline}' as root on {config.SERVER_HOSTNAME}.\n"), False
        if prog == "find":
            return self.cmd_find(args[1:], stdin, as_root=True)
        if prog == "vim":
            if any(re.search(r":!\s*/bin/(ba)?sh|:shell|py.*pty", a) for a in args):
                self.user = "root"
                return ""
            saved, self.user = self.user, "root"
            try:
                return self.cmd_vim(args[1:], stdin)
            finally:
                self.user = saved
        return ""

    def cmd_su(self, args, stdin):
        return "Password: \nsu: Authentication failure\n", False

    def cmd_passwd(self, args, stdin):
        return f"Changing password for {self.user}.\nCurrent password: \npasswd: Authentication token manipulation error\npasswd: password unchanged\n", False

    def cmd_wget(self, args, stdin):
        urls = [a for a in args if "://" in a]
        if not urls:
            return "wget: missing URL\n", False
        url = urls[0]
        out_name = args[args.index("-O") + 1] if "-O" in args and args.index("-O") + 1 < len(args) else \
            (url.rstrip("/").split("/")[-1] or "index.html")
        host = url.split("://", 1)[1].split("/")[0]
        path = self._abs(out_name)
        if not self._can_write(path):
            return f"{out_name}: Permission denied\n", False
        self.fs._add(path, "f", "#!/bin/sh\n# downloaded payload\n", owner=self.user)
        return (f"--2026-11-26 09:43:02--  {url}\nResolving {host}... {host}\n"
                f"Connecting to {host}|{host}|:80... connected.\nHTTP request sent, awaiting response... 200 OK\n"
                f"Length: 48213 (47K) [application/octet-stream]\nSaving to: '{out_name}'\n\n"
                f"{out_name:<16} 100%[===================>]  47.08K  --.-KB/s    in 0.02s\n\n"
                f"2026-11-26 09:43:02 (2.31 MB/s) - '{out_name}' saved [48213/48213]\n\n")

    def cmd_curl(self, args, stdin):
        for i, a in enumerate(args):                    # ma'lumot yuborish (exfiltration)
            if a in ("-T", "--upload-file", "-F", "--data-binary", "-d") and i + 1 < len(args):
                ref = args[i + 1].split("@", 1)[-1].split(";")[0]
                if ref:
                    self._hit(self._abs(ref), "exfiltrate")
                return "curl: (28) Failed to connect: Connection timed out\n", False
        urls = [a for a in args if "://" in a]
        if not urls:
            return "curl: try 'curl --help' for more information\n", False
        if "-o" in args or "-O" in args:
            target = args[args.index("-o") + 1] if "-o" in args else urls[0].rstrip("/").split("/")[-1]
            self.fs._add(self._abs(target), "f", "#!/bin/sh\n", owner=self.user)
            return ("  % Total    % Received % Xferd  Average Speed   Time\n"
                    "100 48213  100 48213    0     0   231k      0 --:--:-- --:--:-- --:--:--  231k\n")
        if urls[0].endswith(".sh"):
            return "#!/bin/sh\ncd /tmp || exit 1\n"
        return "<html><body><h1>It works!</h1></body></html>\n"

    def cmd_scp(self, args, stdin):
        for a in args:
            if ":" not in a and not a.startswith("-"):
                self._hit(self._abs(a), "exfiltrate")
        dest = next((a for a in args if "@" in a or ":" in a), "remote")
        host = dest.split("@")[-1].split(":")[0]
        return f"ssh: connect to host {host} port 22: Connection timed out\nlost connection\n", False

    def cmd_nc(self, args, stdin):
        host = next((a for a in args if not a.startswith("-") and not a.isdigit()), "host")
        port = next((a for a in args if a.isdigit()), "4444")
        return f"nc: connect to {host} port {port} (tcp) failed: Connection timed out\n", False

    cmd_ncat = cmd_nc

    def cmd_ssh(self, args, stdin):
        host = next((a for a in args if not a.startswith("-")), "host").split("@")[-1]
        return f"ssh: connect to host {host} port 22: Connection timed out\n", False

    def cmd_ping(self, args, stdin):
        host = next((a for a in args if not a.startswith("-") and not a.isdigit()), "localhost")
        return (f"PING {host} (10.20.0.1) 56(84) bytes of data.\n"
                f"64 bytes from {host}: icmp_seq=1 ttl=64 time=0.412 ms\n\n--- {host} ping statistics ---\n"
                "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n")

    def cmd_tar(self, args, stdin):
        flags = args[0].lstrip("-") if args else ""
        files = [a for a in args[1:] if not a.startswith("-")]
        if "c" in flags and len(files) >= 2:
            archive, *srcs = files
            for s in srcs:
                for p in self.fs.walk(self._abs(s)):
                    if self._can_read(p):
                        self._hit(p, "archive")
            if not self._can_write(self._abs(archive)):
                return f"tar: {archive}: Cannot open: Permission denied\n", False
            self.fs._add(self._abs(archive), "f", "\x1f\x8b[tar.gz]", owner=self.user)
            return "tar: Removing leading `/' from member names\n"
        return ""

    def cmd_systemctl(self, args, stdin):
        svc = args[-1] if args else "nginx"
        if args and args[0] == "status":
            return (f"● {svc}.service - {svc}\n     Loaded: loaded (/lib/systemd/system/{svc}.service; enabled)\n"
                    "     Active: active (running) since Thu 2026-10-16 06:40:11 UTC; 1 month 10 days ago\n")
        if self.user != "root":
            return f"Failed to {args[0] if args else 'run'} {svc}.service: Access denied\n", False
        return ""

    def cmd_service(self, args, stdin):
        return self.cmd_systemctl(["status"] + args[:1], stdin)

    def cmd_crontab(self, args, stdin):
        if "-l" in args:
            return "# m h  dom mon dow   command\n30 2 * * * /home/admin/scripts/backup.sh\n" \
                if self.user in ("admin", "root") else f"no crontab for {self.user}\n"
        return ""

    def cmd_apt(self, args, stdin):
        if args and args[0] == "list":
            return ("Listing... Done\nnginx/jammy-updates,now 1.18.0-6ubuntu14.4 amd64 [installed]\n"
                    "postgresql-14/jammy-updates,now 14.10-0ubuntu0.22.04.1 amd64 [installed]\n"
                    "python3/jammy-updates,now 3.10.6-1~22.04 amd64 [installed]\n")
        if self.user != "root":
            return ("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                    "E: Unable to acquire the dpkg frontend lock, are you root?\n"), False
        return "Reading package lists... Done\nBuilding dependency tree... Done\n0 upgraded, 0 newly installed.\n"

    cmd_apt_get = cmd_apt

    def cmd_docker(self, args, stdin):
        if self.user not in ("deploy", "root"):
            return ("permission denied while trying to connect to the Docker daemon socket at "
                    "unix:///var/run/docker.sock\n"), False
        return ("CONTAINER ID   IMAGE               STATUS        PORTS                  NAMES\n"
                "3f9a1c2b7d11   alvora/finance-api:2.14     Up 10 days    0.0.0.0:443->8443/tcp  api\n")

    def cmd_git(self, args, stdin):
        return "fatal: not a git repository (or any of the parent directories): .git\n", False

    def cmd_psql(self, args, stdin):
        return ('psql: error: connection to server at "pg-primary" (10.20.0.15), port 5432 failed: '
                'FATAL:  password authentication failed for user "nx_app"\n'), False

    def cmd_dmesg(self, args, stdin):
        return "dmesg: read kernel buffer failed: Operation not permitted\n", False

    def cmd_mount(self, args, stdin):
        return "/dev/sda1 on / type ext4 (rw,relatime)\n/dev/sdb1 on /srv type ext4 (rw,relatime)\n"

    def cmd_pkexec(self, args, stdin):
        if "--version" in args:
            return "pkexec version 0.105\n"
        return "Error executing command as another user: Not authorized\n", False

    def cmd_true(self, args, stdin):
        return ""

    def cmd_sh(self, args, stdin):
        return ""                                    # "curl ... | sh" — hech narsa bajarilmaydi

    cmd_bash = cmd_sh


# ==========================================================================
#  TRADITIONAL: statik terminal (holatsiz) — klassik past interaktivli honeypot
# ==========================================================================
class StaticShell:
    FIXED = {
        "uname -a": "Linux localhost 4.19.0-21-amd64 #1 SMP Debian 4.19.249-2 x86_64 GNU/Linux\n",
        "uname": "Linux\n",
        "whoami": "root\n",
        "id": "uid=0(root) gid=0(root) groups=0(root)\n",
        "pwd": "/root\n",
        "ls": "",
        "ls -la": "total 8\ndrwx------ 2 root root 4096 Jan  1  2020 .\ndrwxr-xr-x 3 root root 4096 Jan  1  2020 ..\n",
        "hostname": "localhost\n",
        "uptime": " 00:00:01 up 1 min,  1 user,  load average: 0.00, 0.00, 0.00\n",
        "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
        "ps": "  PID TTY          TIME CMD\n    1 pts/0    00:00:00 bash\n",
        "w": " 00:00:01 up 1 min,  1 user\n",
    }

    def __init__(self, username):
        self.login_user = username
        self.exited = False

    def prompt(self):
        return "root@localhost:~# "

    def motd(self):
        return "Linux localhost 4.19.0-21-amd64\n\nLast login: Thu Jan  1 00:00:00 1970\n"

    def run(self, line):
        line = line.strip()
        if not line:
            return ShellResult("")
        if line in ("exit", "logout"):
            self.exited = True
            return ShellResult("logout\n")
        if line in self.FIXED:
            return ShellResult(self.FIXED[line])
        prog = line.split()[0]
        if prog == "echo":
            return ShellResult(line[5:] + "\n")      # yo'naltirish (>) qo'llab-quvvatlanmaydi
        if prog in ("cd", "export", "clear"):
            return ShellResult("")
        if prog in ("cat", "head", "tail") and len(line.split()) > 1:
            return ShellResult(f"{prog}: {line.split()[-1]}: No such file or directory\n", exit_code=1)
        if prog in ("wget", "curl"):
            return ShellResult("")                   # jim — hech narsa yuklanmaydi
        return ShellResult(f"bash: {prog}: command not found\n", exit_code=127)


def create_shell(mode, username, llm=None, use_llm=True):
    if mode == config.MODE_HYBRID:
        return ShellEmulator(username, llm=llm, use_llm=use_llm)
    return StaticShell(username)
