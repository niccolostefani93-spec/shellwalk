"""Guided setup in the terminal: `./shellwalk setup`, `reset-auth`, `status`.

Runs over SSH on a headless box: three questions, then it prints where to
open Shellwalk and, when the LAN or Tailscale was chosen and no password
exists yet, a short-lived setup password for the first sign-in from another
device (see server/auth.py's bootstrap section).

On a server with a public address (a VPS) "the local network" is the whole
internet, in plain HTTP. Setup notices, proposes the two ways that expose
nothing new instead: an SSH tunnel to loopback, or the Tailscale address.

Nothing here weakens an install that is already configured: an existing LAN
password is never replaced or shown, and no setup password is issued while
one exists. `reset-auth` is the deliberate way back to the unconfigured state.

Autostart is a systemd *user* service plus lingering, so it needs no sudo and
no path is hard-coded: the unit is written for this checkout and this user.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from . import auth
from .config import DATA_HOME, ROOT, load_settings, save_settings

AMBER = "\033[38;5;179m"
DIM = "\033[38;5;244m"
RED = "\033[38;5;167m"
GREEN = "\033[38;5;108m"
BOLD = "\033[1m"
OFF = "\033[0m"

SERVICE_NAME = "shellwalk.service"
LOOPBACK = "127.0.0.1"
LAN = "0.0.0.0"
TAILNET = ipaddress.ip_network("100.64.0.0/10")     # Tailscale's addresses


def say(text: str = "", colour: str = "") -> None:
    print(f"{colour}{text}{OFF}" if colour else text, flush=True)


# ---------------------------------------------------------------- questions

def _ask(prompt: str, default: str) -> str:
    try:
        answer = input(f"  {prompt} [{default}] ").strip()
    except EOFError:
        print()
        raise KeyboardInterrupt
    return answer or default


def ask_choice(prompt: str, options: list[str], default: int) -> int:
    for number, label in enumerate(options, 1):
        say(f"    {number}) {label}")
    numbers = " or ".join(str(n) for n in range(1, len(options) + 1))
    say(f"  Type {numbers} and press Enter (Enter alone keeps {default}).", DIM)
    while True:
        answer = _ask(prompt, str(default))
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return int(answer)
        say(f"  Type a number from 1 to {len(options)}.", RED)


def ask_yes_no(prompt: str, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    say(f"  Type y or n and press Enter (Enter alone means {'yes' if default else 'no'}).", DIM)
    while True:
        answer = _ask(prompt, hint).lower()
        if answer == hint.lower():
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        say("  Answer y or n.", RED)


def ask_port(default: int) -> int:
    say(f"  Type a number and press Enter (Enter alone keeps {default}).", DIM)
    while True:
        answer = _ask("Port", str(default))
        if answer.isdigit() and 1024 <= int(answer) <= 65535:
            return int(answer)
        say("  A number from 1024 to 65535.", RED)


# ----------------------------------------------------------------- network

def lan_addresses() -> list[str]:
    """The address other devices on the network reach this machine at: the
    one on the default route. Only when there is none, every private IPv4
    address (hostname -I), which also lists bridges such as Docker's, so it
    is the fallback and not the rule. Best effort: an empty list just means
    no address is printed."""
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))          # TEST-NET: nothing is sent
            found.append(probe.getsockname()[0])
    except OSError:
        pass
    if not found:
        try:
            out = subprocess.run(["hostname", "-I"], capture_output=True, text=True,
                                 timeout=3).stdout
            found += out.split()
        except (OSError, subprocess.SubprocessError):
            pass
    result = []
    for text in found:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if (address.version == 4 and address.is_private and not address.is_loopback
                and not address.is_link_local and text not in result):
            result.append(text)
    return result


def port_in_use(port: int, host: str = LOOPBACK) -> bool:
    probe = LOOPBACK if host in (LAN, "::", "localhost") else host
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((probe, port)) == 0


def default_route_address() -> str | None:
    """This machine's address on the default route. Nothing is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))          # TEST-NET
            return probe.getsockname()[0]
    except OSError:
        return None


def is_public(text: str | None) -> bool:
    try:
        return bool(text) and ipaddress.ip_address(text).is_global
    except ValueError:
        return False


# Substrings of /sys/class/dmi/id/{sys_vendor,product_name} on the common
# clouds. A cloud server can sit behind 1:1 NAT with a private address on
# its interface, so the address alone does not always tell.
CLOUD_VENDORS = ("amazon ec2", "google compute engine", "digitalocean", "hetzner",
                 "linode", "akamai", "vultr", "ovh", "scaleway", "oraclecloud",
                 "alibaba cloud", "upcloud", "openstack")


def cloud_vendor() -> str | None:
    for name in ("sys_vendor", "product_name"):
        try:
            text = Path(f"/sys/class/dmi/id/{name}").read_text().strip()
        except OSError:
            continue
        if any(vendor in text.lower() for vendor in CLOUD_VENDORS):
            return text
    return None


def server_reason() -> str | None:
    """Why this looks like a server on the internet (a VPS), or None."""
    address = default_route_address()
    if is_public(address):
        return f"its address, {address}, is a public internet address"
    vendor = cloud_vendor()
    if vendor:
        return f"it runs on {vendor}"
    return None


def tailscale_address() -> str | None:
    """This machine's Tailscale IPv4 address, while Tailscale is up."""
    if not shutil.which("tailscale"):
        return None
    try:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.split():
        try:
            if ipaddress.ip_address(line) in TAILNET:
                return line
        except ValueError:
            continue
    return None


def tailscale_name() -> str | None:
    """The MagicDNS name (vps.tail1234.ts.net), when MagicDNS gives one."""
    try:
        out = subprocess.run(["tailscale", "status", "--self", "--json"],
                             capture_output=True, text=True, timeout=5).stdout
        name = json.loads(out).get("Self", {}).get("DNSName", "")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        return None
    return name.rstrip(".") or None


def is_tailnet(host: str) -> bool:
    try:
        return ipaddress.ip_address(host) in TAILNET
    except ValueError:
        return False


def other_login_users() -> list[str]:
    """Other accounts here that can log in. Any of them can connect to
    127.0.0.1 too, and with tunnel mode off loopback is trusted."""
    me = os.getuid()
    names = []
    for entry in pwd.getpwall():
        if (entry.pw_uid >= 1000 and entry.pw_uid != 65534 and entry.pw_uid != me
                and not entry.pw_shell.endswith(("nologin", "false", "sync"))):
            names.append(entry.pw_name)
    return names


# ---------------------------------------------------------------- autostart

def _runtime_dir() -> Path:
    return Path(f"/run/user/{os.getuid()}")


def _systemctl(*args: str) -> subprocess.CompletedProcess:
    # Outside a login session (cron, a system service, `su`) XDG_RUNTIME_DIR
    # is unset and systemctl --user cannot find the user manager by itself.
    env = dict(os.environ)
    if not env.get("XDG_RUNTIME_DIR") and _runtime_dir().is_dir():
        env["XDG_RUNTIME_DIR"] = str(_runtime_dir())
    return subprocess.run(["systemctl", "--user", *args], capture_output=True,
                          text=True, env=env)


def systemd_present() -> bool:
    """systemd is the init system here, so autostart is worth offering."""
    return bool(shutil.which("systemctl")) and Path("/run/systemd/system").is_dir()


def systemd_user_available() -> bool:
    if not systemd_present():
        return False
    return _systemctl("show-environment").returncode == 0


def _user() -> str:
    return os.environ.get("USER") or Path.home().name


def ensure_linger() -> bool:
    """Lingering keeps this user's systemd manager running without a login:
    without it a user service starts at login and stops at logout, which on
    a headless box means "never" or "only while you are in SSH". Enabling it
    for yourself needs no sudo on most distributions. True once the user
    manager is reachable."""
    if shutil.which("loginctl") and not linger_enabled():
        subprocess.run(["loginctl", "enable-linger", _user()], capture_output=True)
        for _ in range(30):                          # it starts asynchronously
            if systemd_user_available():
                break
            time.sleep(0.1)
    return systemd_user_available()


def unit_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".config"
    return base / "systemd" / "user" / SERVICE_NAME


def unit_text() -> str:
    venv_python = ROOT / ".venv" / "bin" / "python"
    python = venv_python if venv_python.exists() else Path(sys.executable)
    # A setup run with SHELLWALK_HOME (a test install, a second instance)
    # must start the service on that same data folder, not the default one.
    explicit = os.environ.get("SHELLWALK_HOME", "").strip()
    home_line = f'Environment="SHELLWALK_HOME={DATA_HOME}"\n' if explicit else ""
    return f"""[Unit]
Description=Shellwalk (web terminal and file manager)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={ROOT}
ExecStart="{python}" "{ROOT / 'run.py'}" --auto-setup
Environment=PYTHONUNBUFFERED=1
{home_line}Restart=on-failure
RestartSec=5
# run.py stops cleanly on SIGINT.
KillSignal=SIGINT
TimeoutStopSec=10

[Install]
WantedBy=default.target
"""


def autostart_enabled() -> bool:
    return (unit_path().is_file()
            and _systemctl("is-enabled", SERVICE_NAME).stdout.strip() == "enabled")


def service_active() -> bool:
    return _systemctl("is-active", SERVICE_NAME).stdout.strip() == "active"


def linger_enabled() -> bool:
    out = subprocess.run(["loginctl", "show-user", _user(), "--property=Linger", "--value"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "yes"


def enable_autostart() -> bool:
    if not ensure_linger():
        say("  Could not reach your systemd user manager. Run this once, then "
            "./shellwalk setup again:", RED)
        say(f"      sudo loginctl enable-linger {_user()}")
        return False
    path = unit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(unit_text())
    _systemctl("daemon-reload")
    result = _systemctl("enable", SERVICE_NAME)
    if result.returncode != 0:
        say(f"  Could not enable the service: {result.stderr.strip()}", RED)
        return False
    say(f"  Autostart on: {path}", GREEN)
    if linger_enabled():
        say("  It starts at boot, before anyone logs in.", DIM)
    else:
        say("  It starts when you log in. To start it at boot instead, run once:", DIM)
        say(f"      sudo loginctl enable-linger {_user()}")
    return True


def disable_autostart() -> None:
    if not unit_path().is_file() or not systemd_user_available():
        return
    _systemctl("disable", "--now", SERVICE_NAME)
    unit_path().unlink(missing_ok=True)
    _systemctl("daemon-reload")
    say("  Autostart removed.", DIM)


# -------------------------------------------------------------------- setup

def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shellwalk setup",
        description="Guided setup. With no options it asks; options answer for it.")
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--local", action="store_true",
                       help="only this machine (from elsewhere: an SSH tunnel)")
    where.add_argument("--lan", action="store_true", help="every device on the local network")
    where.add_argument("--tailscale", action="store_true",
                       help="only devices on your Tailscale network")
    parser.add_argument("--port", type=int, help="port to listen on (default 8022)")
    start = parser.add_mutually_exclusive_group()
    start.add_argument("--autostart", action="store_true", help="start at boot")
    start.add_argument("--no-autostart", action="store_true", help="do not start at boot")
    tunnel = parser.add_mutually_exclusive_group()
    tunnel.add_argument("--tunnel", action="store_true",
                        help="reached from the internet through a tunnel or proxy")
    tunnel.add_argument("--no-tunnel", action="store_true", help="no tunnel or proxy")
    parser.add_argument("--yes", "-y", action="store_true",
                        help="take the default for anything not given, ask nothing")
    parser.add_argument("--allow-root", action="store_true",
                        help="set up as root anyway (every shell is then a root shell)")
    return parser.parse_args(argv)


def _refuse_root(allow: bool) -> bool:
    if os.geteuid() != 0:
        return False
    if allow:
        say()
        say("  Setting up as root (--allow-root).", RED + BOLD)
        say("  Every shell Shellwalk opens is a root shell: a stolen password, a bug,", RED)
        say("  or any process here that reaches 127.0.0.1 gets the whole machine.", RED)
        return False
    say()
    say("  Do not set up Shellwalk as root.", RED + BOLD)
    say("  Every shell it opens runs as the user that set it up, so as root a", DIM)
    say("  stolen password is the whole machine. Make an ordinary user and run", DIM)
    say("  setup as that user (log in as it over SSH, so systemd sees a session):", DIM)
    say("      adduser walker              # any name; on some systems: useradd -m walker")
    say("      ssh walker@<this machine>   # then clone Shellwalk and run setup.sh there")
    say("  Only root here (a container), and you know what it means? Run", DIM)
    say("      ./shellwalk setup --allow-root")
    say()
    return True


def _current_mode(settings: dict) -> str:
    host = settings.get("bind_host", LOOPBACK)
    if host in (LOOPBACK, "localhost", "::1"):
        return "local"
    return "tailscale" if is_tailnet(host) else "lan"


def _ask_where(current: str, server: str | None) -> str:
    say("  1. Who should be able to open Shellwalk?", BOLD)
    if server:
        say(f"  This looks like a server on the internet: {server}.", AMBER)
        say("  Here 1 or 3 is the way: 2 would put a shell on the internet, in plain HTTP.",
            AMBER)
    modes = ["local", "lan", "tailscale"]
    default = current if not (server and current == "lan") else "local"
    while True:
        mode = modes[ask_choice("Your choice", [
            "Only this machine (from your computer: an SSH tunnel, no password)",
            "Every device on my local network (phone, laptop...), with a password",
            "Only my Tailscale network (tailnet), with a password",
        ], modes.index(default) + 1) - 1]
        if mode == "lan" and server:
            say()
            say("  On this machine that means anyone on the internet can reach the login,", RED)
            say("  and the password crosses the network unencrypted.", RED)
            if not ask_yes_no("Do it anyway?", False):
                say()
                continue
        say()
        return mode


def _tailscale_missing() -> None:
    say("  Tailscale is not running on this machine, so there is no tailnet", RED)
    say("  address to listen on. Install it and sign in, then run setup again:", RED)
    say("      curl -fsSL https://tailscale.com/install.sh | sh")
    say("      sudo tailscale up")
    say("  Put Tailscale on your phone and computer too, with the same account.", DIM)
    say()


def setup(argv: list[str]) -> int:
    args = _arguments(argv)
    if _refuse_root(args.allow_root):
        return 2
    interactive = sys.stdin.isatty() and not args.yes
    settings = load_settings()
    current = _current_mode(settings)
    current_port = int(settings.get("port") or 8022)
    can_autostart = systemd_present()
    server = server_reason()

    say()
    say("  Shellwalk setup", AMBER + BOLD)
    say(f"  Settings and passwords live in {DATA_HOME}", DIM)
    if auth.password_is_set():
        say("  A password is already set. It stays as it is; to start over, "
            "run ./shellwalk reset-auth.", DIM)
    say()

    # 1. Where from
    if args.lan or args.local or args.tailscale:
        mode = "lan" if args.lan else "tailscale" if args.tailscale else "local"
        if mode == "lan" and server:
            say(f"  Warning: this looks like a server on the internet ({server}).", RED)
            say("  --lan puts the login on the internet, in plain HTTP.", RED)
            say()
    elif interactive:
        mode = _ask_where(current, server)
    else:
        mode = current

    bind = {"local": LOOPBACK, "lan": LAN}.get(mode)
    if mode == "tailscale":
        bind = tailscale_address()
        if not bind:
            _tailscale_missing()
            return 1
    lan = mode != "local"                      # reached from other devices

    # 2. Port
    if args.port is not None:
        if not 1024 <= args.port <= 65535:
            say("  The port has to be between 1024 and 65535.", RED)
            return 2
        port = args.port
    elif interactive:
        say("  2. Which port?", BOLD)
        port = ask_port(current_port)
        say()
    else:
        port = current_port

    # 3. Autostart
    if args.autostart or args.no_autostart:
        autostart = args.autostart
    elif interactive and can_autostart:
        say("  3. Start Shellwalk automatically when this machine boots?", BOLD)
        autostart = ask_yes_no("Start at boot?", True)
        say()
    else:
        autostart = autostart_enabled()
    # 4. Tunnel
    if args.tunnel or args.no_tunnel:
        tunnel = args.tunnel
    elif interactive:
        say("  4. Will you reach it from the internet through a tunnel or reverse",
            BOLD)
        say("     proxy on this machine (cloudflared, ngrok, nginx, socat...)?", BOLD)
        say("     Not an SSH tunnel or Tailscale: for those the answer is no.", DIM)
        say("     Such a tunnel connects from 127.0.0.1, so Shellwalk then stops", DIM)
        say("     trusting 127.0.0.1 by itself: on this machine too you sign in once,", DIM)
        say("     with the link from ./shellwalk link.", DIM)
        tunnel = ask_yes_no("Tunnel or proxy?", auth.tunnel_mode())
        say()
    else:
        tunnel = auth.tunnel_mode()

    if autostart and not can_autostart:
        say("  systemd user services are not available here, so autostart is "
            "skipped. Start it by hand with ./shellwalk", RED)
        autostart = False

    save_settings({"bind_host": bind, "port": port})

    if tunnel:
        auth.set_tunnel_mode(True)
    elif auth.internet_password_active():
        if auth.tunnel_mode():
            say("  Tunnel mode stays on: an internet password is active "
                "(Settings › Access).", DIM)
    else:
        auth.set_tunnel_mode(False)

    setup_password = None
    if lan and not auth.password_is_set() and not auth.lan_open():
        setup_password = auth.issue_bootstrap_password()
    elif not lan:
        auth.clear_bootstrap_password()      # nothing on the LAN to sign in to

    if autostart:
        autostart = enable_autostart()
    else:
        disable_autostart()

    _summary(mode, bind, port, setup_password)

    # Start, or restart so the new address and port take effect. Last, and
    # without waiting: when this runs from a Shellwalk terminal, the restart
    # ends this very shell.
    if autostart:
        verb = "restart" if service_active() else "start"
        _systemctl("--no-block", verb, SERVICE_NAME)
        say(f"  Shellwalk is {'restarting' if verb == 'restart' else 'starting'} "
            f"as a service. Logs: journalctl --user -u shellwalk -f", DIM)
    elif port_in_use(port) or port_in_use(port, bind):
        say(f"  Something already listens on port {port}. If it is Shellwalk, "
            "restart it to apply", DIM)
        say("  these settings; otherwise run ./shellwalk setup again and pick "
            "another port.", DIM)
    else:
        say("  Start it with:", DIM)
        say("      ./shellwalk")
    say()
    return 0


def _ssh_target() -> str:
    """What to type after ssh: this machine's address on the default route
    (a VPS's public one, a home box's LAN one), else its hostname."""
    return default_route_address() or socket.gethostname()


def _summary(mode: str, bind: str, port: int, setup_password: str | None) -> None:
    say("  Done.", GREEN + BOLD)
    say()
    if mode == "local":
        _summary_ssh(port)
    elif mode == "tailscale":
        say("  Open Shellwalk from any device on your tailnet (Tailscale on):", BOLD)
        name = tailscale_name()
        if name:
            say(f"      http://{name}:{port}")
            short = name.split(".")[0]
            say(f"      http://{short}:{port}" + " " * max(1, len(name) - len(short))
                + "(the same, with MagicDNS)")
        say(f"      http://{bind}:{port}")
        say("  It does not answer on 127.0.0.1, nor on the public address.", DIM)
        say()
    else:
        say("  Open Shellwalk at:", BOLD)
        say(f"      http://127.0.0.1:{port}        (on this machine)")
        addresses = lan_addresses()
        for address in addresses:
            say(f"      http://{address}:{port}" + " " * max(1, 17 - len(address))
                + "(from your network)")
        if not addresses:
            say(f"      http://<this machine's IP>:{port}   (from your network)")
        say()

    if auth.tunnel_mode():
        say("  Tunnel mode is on: 127.0.0.1 is not trusted by itself. To sign in "
            "from", DIM)
        say("  a browser on this machine, open the link printed by: "
            "./shellwalk link", DIM)
        say()

    if mode == "local":
        return
    where = "your tailnet" if mode == "tailscale" else "your network"
    if setup_password:
        expires = time.strftime("%H:%M", time.localtime(auth.bootstrap_expires_at()))
        say("  Setup password (shown only now):", BOLD)
        say(f"      {AMBER}{BOLD}{setup_password}{OFF}")
        say(f"  Use it once, from a device on {where}, before {expires}. "
            f"It then asks", DIM)
        say("  you to choose your real password. If it expires, run "
            "./shellwalk setup again.", DIM)
    elif auth.password_is_set():
        say(f"  Sign in from {where} with your password.", DIM)
    elif auth.lan_open():
        say("  “LAN without a password” is on (Settings › Access): "
            f"anyone on {where} gets a shell here.", RED)
    say()
    if shutil.which("ufw"):
        rule = (f"sudo ufw allow in on tailscale0 to any port {port} proto tcp"
                if mode == "tailscale" else f"sudo ufw allow {port}/tcp")
        say(f"  If the ufw firewall is enabled, allow the port: {rule}", DIM)
        say()


def _summary_ssh(port: int) -> None:
    user = _user()
    target = _ssh_target()
    say(f"  On this machine:  http://127.0.0.1:{port}", BOLD)
    say()
    say("  From your own computer, through an SSH tunnel. Run there:", BOLD)
    say(f"      ssh -N -L {port}:127.0.0.1:{port} {user}@{target}")
    say(f"  and, while it runs, open http://localhost:{port} in that computer's browser.",
        DIM)
    if not auth.tunnel_mode():
        say("  No password: SSH has already checked who you are, and nothing new", DIM)
        say("  is exposed to the network.", DIM)
    say(f"  Port {port} taken on your computer? Use another one on the left:", DIM)
    say(f"      ssh -N -L 9000:127.0.0.1:{port} {user}@{target}   "
        f"→ http://localhost:9000", DIM)
    say()
    say("  To open the tunnel with just `ssh shellwalk`, add this to", DIM)
    say("  ~/.ssh/config on your computer:", DIM)
    say("      Host shellwalk")
    say(f"          HostName {target}")
    say(f"          User {user}")
    say(f"          LocalForward {port} 127.0.0.1:{port}")
    say()
    others = other_login_users()
    if others and not auth.tunnel_mode():
        shown = ", ".join(others[:5]) + (", ..." if len(others) > 5 else "")
        say(f"  Other accounts can log in here ({shown}). They can reach", RED)
        say("  127.0.0.1 too, and would get your shell without a password. If you do", RED)
        say("  not trust them, answer yes to the tunnel question (./shellwalk setup", RED)
        say("  --tunnel): every browser then signs in, with the link from ./shellwalk link.",
            RED)
        say()


# ------------------------------------------------------------- reset / status

def reset_auth(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="shellwalk reset-auth",
        description="Forget the LAN password and go back to the unconfigured state.")
    parser.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)

    say()
    say("  This removes the password, switches off “LAN without a password”,", BOLD)
    say("  signs out every browser, and makes Shellwalk listen on this machine only.")
    say("  Devices enrolled with an internet password are kept (revoke them in Settings).", DIM)
    if not args.yes:
        if not sys.stdin.isatty():
            say("  Not a terminal: pass --yes to confirm.", RED)
            return 2
        try:
            if not ask_yes_no("Go ahead?", False):
                say("  Nothing changed.")
                return 0
        except KeyboardInterrupt:
            say("\n  Nothing changed.")
            return 0
    auth.reset_access()
    save_settings({"bind_host": LOOPBACK})
    say("  Done. Shellwalk is back to its unconfigured state.", GREEN)
    say()
    if sys.stdin.isatty() and not args.yes:
        try:
            if ask_yes_no("Run setup now?", True):
                return setup([])
        except KeyboardInterrupt:
            say()
    say("  Run ./shellwalk setup to configure it again.", DIM)
    return 0


def status(argv: list[str]) -> int:
    settings = load_settings()
    host = settings.get("bind_host", LOOPBACK)
    port = settings.get("port", 8022)
    say()
    reach = {"local": "this machine (and SSH tunnels)", "lan": "the local network",
             "tailscale": "your Tailscale network"}[_current_mode(settings)]
    say(f"  Data         {DATA_HOME}")
    say(f"  Listens on   {host}:{port}"
        + ("" if host in ("127.0.0.1", "::1") or auth.lan_exposure_allowed()
           else "  (falls back to 127.0.0.1: nothing protects the LAN)"))
    say(f"  Reachable    from {reach}")
    say(f"  Password     {'set' if auth.password_is_set() else 'not set'}")
    if auth.bootstrap_active():
        expires = time.strftime("%H:%M", time.localtime(auth.bootstrap_expires_at()))
        say(f"  Setup pass.  active until {expires}")
    if auth.lan_open():
        say("  LAN open     yes: no password asked on the LAN", RED)
    say(f"  Tunnel mode  {'on: 127.0.0.1 must sign in too' if auth.tunnel_mode() else 'off: 127.0.0.1 is trusted'}")
    if systemd_present():
        say(f"  Autostart    {'on' if autostart_enabled() else 'off'}"
            + (f", service {'running' if service_active() else 'stopped'}"
               if unit_path().is_file() else ""))
    running = port_in_use(int(port)) or port_in_use(int(port), host)
    say(f"  Running      {'yes' if running else 'no'}")
    say()
    return 0


def link(argv: list[str]) -> int:
    """The proof-of-locality link (server/auth.py), read from this user's
    own files: being able to run this is the proof. Kept out of the logs on
    purpose, so this is the way to get it when Shellwalk runs as a service."""
    parser = argparse.ArgumentParser(
        prog="shellwalk link",
        description="Print the link that signs in a browser on this machine.")
    parser.add_argument("--open", action="store_true", help="also open it in the browser")
    args = parser.parse_args(argv)
    settings = load_settings()
    port = int(settings.get("port") or 8022)
    host = settings.get("bind_host", LOOPBACK)
    token = auth.local_token()
    if is_tailnet(host) and port_in_use(port, host) and not port_in_use(port):
        say(f"  Shellwalk listens only on {host} (Tailscale), and this link needs", RED)
        say("  127.0.0.1. Sign in from your tailnet with your password; if you lost", DIM)
        say("  it, ./shellwalk reset-auth puts it back on this machine only.", DIM)
        return 1
    if not port_in_use(port) or not token:
        say(f"  Shellwalk is not running on port {port}. Start it first.", RED)
        return 1
    url = f"http://127.0.0.1:{port}/auth/local?token={token}"
    say()
    say("  Open this in a browser on this machine (it only works from here):", DIM)
    say(f"      {url}")
    say("  It changes every time Shellwalk restarts.", DIM)
    say()
    if args.open:
        import webbrowser
        webbrowser.open(url)
    return 0


COMMANDS = {"setup": setup, "reset-auth": reset_auth, "status": status, "link": link}


def main(argv: list[str]) -> int:
    name, rest = argv[0], argv[1:]
    try:
        return COMMANDS[name](rest)
    except KeyboardInterrupt:
        say("\n  Stopped.", DIM)
        return 130
