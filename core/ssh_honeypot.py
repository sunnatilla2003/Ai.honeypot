"""
core/ssh_honeypot.py — asyncio asosidagi haqiqiy SSH protokolli tuzoq (asyncssh kutubxonasi).

Haqiqiy SSH mijozi bilan ulanish mumkin:   ssh -p 2222 admin@127.0.0.1   (parol: admin123)
Har bir login urinishi, har bir buyruq va canary faylga murojaat bazaga yoziladi.
Buyruqlar haqiqiy kompyuterda BAJARILMAYDI — ShellEmulator taqlid qiladi.
"""
import asyncio
import logging
import os

import asyncssh

import config

logging.getLogger("asyncssh").setLevel(logging.WARNING)

SERVER_VERSIONS = {
    config.MODE_HYBRID: config.SSH_BANNER.replace("SSH-2.0-", ""),
    config.MODE_TRADITIONAL: "OpenSSH_6.0p1 Debian-4+deb7u2",
}


def load_host_key():
    """Server kalitini birinchi ishga tushirishda yaratadi va saqlaydi."""
    os.makedirs(config.DATA_DIR, exist_ok=True)
    if not os.path.exists(config.SSH_HOST_KEY):
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(config.SSH_HOST_KEY)
    return asyncssh.read_private_key(config.SSH_HOST_KEY)


class _HoneySSHServer(asyncssh.SSHServer):
    def __init__(self, engine):
        self.engine = engine
        self.session = None

    def connection_made(self, conn):
        peer = conn.get_extra_info("peername") or ("0.0.0.0", 0)
        self.session = self.engine.open_session("ssh", peer[0], "")
        conn.set_extra_info(hp_session=self.session)

    def connection_lost(self, exc):
        if self.session is not None:
            self.engine.close_session(self.session)

    def begin_auth(self, username):
        return True                          # har doim parol so'raymiz

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return False

    def kbdint_auth_supported(self):
        return False

    def validate_password(self, username, password):
        resp = self.engine.responder
        if resp is not None and resp.is_trap_blocked(self.session.src_ip):   # canary'dan keyin eshik yopiq
            return False
        return self.engine.authenticate(self.session, username, password)


def _make_process_handler(engine):
    async def handle(process):
        session = process.get_extra_info("hp_session")

        def write(text):
            # PTY rejimida asyncssh "\n" ni o'zi "\r\n" ga aylantiradi
            process.stdout.write(text.replace("\r\n", "\n"))

        try:
            if process.command:                     # ssh host "buyruq" (exec rejimi)
                res = engine.run_command(session, process.command)
                write(res.output)
                process.exit(res.exit_code)
                return
            shell = session.shell
            write(shell.motd() + "\n")
            while not shell.exited:
                write(shell.prompt())
                try:
                    line = await asyncio.wait_for(process.stdin.readline(), 300)
                except asyncssh.TerminalSizeChanged:
                    continue
                except (asyncio.TimeoutError, asyncssh.BreakReceived, asyncssh.SignalReceived):
                    break
                if not line:                         # EOF
                    break
                res = engine.run_command(session, line.rstrip("\r\n"))
                write(res.output)
            process.exit(0)
        except (asyncssh.Error, ConnectionError, OSError):
            pass

    return handle


async def start_ssh_server(engine, host=None, port=None):
    port = port or config.ports_for(engine.mode)["ssh"]
    return await asyncssh.create_server(
        lambda: _HoneySSHServer(engine), host or config.BIND_HOST, port,
        server_host_keys=[load_host_key()],
        server_version=SERVER_VERSIONS[engine.mode],
        process_factory=_make_process_handler(engine),
        login_timeout=60,
        encoding="utf-8",
    )
