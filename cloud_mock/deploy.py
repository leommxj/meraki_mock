#!/usr/bin/env python3
"""Deploy cloud-mock config to an MR56 with verified writes.

Renders the static /storage/config.local policy layer (bootstrap.py),
pushes it, and reboots the AP. If ``--served-config PATH`` is supplied,
that file is also pushed byte-for-byte as /storage/config.

Transports:
  --ap ADDR          SSH (dropbear on the AP; requires --key)
  --serial DEV       serial console (stdlib-only, no pyserial)

Safety model (same for both transports):
  1. config.local must contain the access lock (serial, SSH key, firewall,
     claimed) or we refuse to push anything.
  2. Every file goes to a REMOTE TEMP path first — the live config is never
     truncated by a dropped connection.
  3. The temp is read back and byte-compared with the local file.
  4. Only then the old file is backed up (<path>.pushbak) and the temp is
     atomically mv'ed into place. On any mismatch the AP is NOT rebooted.

Examples:
  python3 deploy.py --ap 192.0.2.2 --key id_ssh --pubkey id_ssh.pub
  python3 deploy.py --serial /dev/ttyACM0 --pubkey id_ssh.pub

There are no default targets, key paths, or config paths. ``--tunnel`` is
SSH-only and starts a reverse port forward; it never rewrites the supplied
served config, whose addresses must already match the intended topology.
"""

import argparse
import base64
import hashlib
import os
import re
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

import bootstrap

REQUIRED_LOCK_LINES = (
    "leave_config_local_alone true",
    "valid_config true",
    "claimed true",
    "serial_access_enabled true",
    "more_keys ssh-",
    "root_access_list ",
    "firewall_host_ssh false",
    "firewall_inet_ssh false",
)

CHUNK = 64
BAUD = {
    9600: termios.B9600, 19200: termios.B19200, 38400: termios.B38400,
    57600: termios.B57600, 115200: termios.B115200,
}


class DeployError(RuntimeError):
    pass


def require_lock_lines(text):
    """Refuse to push a config.local that would brick serial/SSH access."""
    lines = text.splitlines()
    for req in REQUIRED_LOCK_LINES:
        if not any(line.startswith(req) for line in lines):
            raise DeployError(
                f"rendered config.local is missing {req!r}; "
                "refusing to push (would remove access)")


# ---------------------------------------------------------------- transports

class SshTransport:
    def __init__(self, ap, key):
        # UserKnownHostsFile=/dev/null: APs may regenerate SSH host keys
        # (e.g. after config apply); never let stale known_hosts break us.
        self.base = ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null",
                     "-o", "ConnectTimeout=10", f"root@{ap}"]

    def _run(self, remote, stdin=None, capture=False):
        return subprocess.run(
            self.base + [remote], input=stdin,
            stdout=subprocess.PIPE if capture else None, check=True)

    def push_verified(self, local_bytes, remote, label):
        tmp = f"{remote}.pushnew"
        self._run(f"cat > {tmp} && sync", stdin=local_bytes)
        rb = self._run(f"cat {tmp}", capture=True).stdout
        if rb != local_bytes:
            subprocess.run(self.base + [f"rm -f {tmp}"])
            raise DeployError(
                f"read-back verification failed for {label}; "
                "live config UNTOUCHED, AP NOT rebooted")
        self._run(f"cp {remote} {remote}.pushbak 2>/dev/null; "
                  f"mv {tmp} {remote} && sync")
        print(f"  {label}: verified and installed -> {remote}", flush=True)

    def reboot(self):
        self._run('sh -c "(sleep 1; reboot -f) >/dev/null 2>&1 &"')


class SerialShell:
    """Minimal expect-style serial shell.

    No status markers: flow control waits for each upload line's own echo,
    correctness is proven by two end-to-end sha256 comparisons (after
    decode, and again on the live path after the atomic mv).
    """

    NULL_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

    def __init__(self, port, baud, timeout=15):
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = attrs[1] = attrs[3] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[4] = attrs[5] = BAUD[baud]
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        self.timeout = timeout
        self.buf = ""
        self.pos = 0

    def close(self):
        os.close(self.fd)

    def _fill(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if r:
            try:
                chunk = os.read(self.fd, 4096)
            except BlockingIOError:
                return
            if chunk:
                self.buf += chunk.decode("utf-8", "replace")
                if "<Meraki>" in self.buf[self.pos:]:
                    raise DeployError(
                        "console is the gated <Meraki> prompt "
                        "(serial_access_enabled not in effect)")

    def expect(self, token, timeout=None):
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            i = self.buf.find(token, self.pos)
            if i >= 0:
                self.pos = i + len(token)
                return
            if time.monotonic() >= deadline:
                raise DeployError(f"timeout waiting for {token!r}")
            self._fill(0.2)

    def expect_hash(self, timeout=None):
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            m = re.search(r"[0-9a-f]{64}", self.buf[self.pos:])
            if m:
                self.pos += m.end()
                return m.group(0)
            if time.monotonic() >= deadline:
                raise DeployError("timeout waiting for sha256 output")
            self._fill(0.2)

    def sendline(self, line, pace=0.02):
        os.write(self.fd, (line + "\n").encode())
        if pace:
            time.sleep(pace)

    def sync_prompt(self, retries=3, timeout=20):
        # Known-answer probe: md5sum /dev/null has a constant 32-hex output
        # (the echoed command line cannot contain it). First send a newline
        # to flush any partial input line left by a previous session.
        for _ in range(retries):
            try:
                self.sendline("")
                self.sendline("md5sum /dev/null")
                self.expect(self.NULL_MD5, timeout=timeout)
                return
            except DeployError:
                continue
        raise DeployError("no usable shell on serial console")

    def sha256(self, path):
        self.sendline(f"sha256sum {path}", 0.05)
        return self.expect_hash()

    def push_verified(self, local_bytes, remote, label):
        want = hashlib.sha256(local_bytes).hexdigest()
        b64 = base64.b64encode(local_bytes).decode()
        tmp = f"{remote}.pushnew"
        steps = (len(b64) + CHUNK - 1) // CHUNK
        done = 0
        for line in plan_push(b64, tmp, remote):
            self.sendline(line)
            if line.startswith("echo '"):
                self.expect(">> /tmp/.push.b64\r\n", timeout=10)
                done += 1
                if done % 50 == 0 or done == steps:
                    print(f"  {label}: {done}/{steps} lines", flush=True)
            elif line.startswith("sha256sum"):
                got = self.expect_hash()
                if got != want:
                    self.sendline(f"rm -f {tmp}", 0.05)
                    raise DeployError(
                        f"sha256 mismatch for {label}; "
                        f"live {remote} UNTOUCHED")
            elif line.startswith("mv "):
                time.sleep(0.3)
        print(f"  {label}: verified and installed -> {remote}", flush=True)

    def reboot(self):
        self.sendline("sync", 0.2)
        self.sendline("(sleep 1; reboot -f) >/dev/null 2>&1 &", 0.2)


def plan_push(b64, remote_tmp, remote_final):
    """Command plan for one file: upload, decode, verify, backup, atomic mv,
    and a final sha256 of the live path as the install proof."""
    lines = ["rm -f /tmp/.push.b64"]
    lines += [f"echo '{b64[i:i + CHUNK]}' >> /tmp/.push.b64"
              for i in range(0, len(b64), CHUNK)]
    lines.append(f"base64 -d /tmp/.push.b64 > {remote_tmp}")
    lines.append(f"sha256sum {remote_tmp}")
    lines.append(f"cp {remote_final} {remote_final}.pushbak 2>/dev/null")
    lines.append(f"mv {remote_tmp} {remote_final} && sync")
    lines.append(f"sha256sum {remote_final}")
    return lines


# -------------------------------------------------------------------- main

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    transport = parser.add_mutually_exclusive_group(required=True)
    transport.add_argument("--ap", help="AP address for SSH transport")
    transport.add_argument("--serial", metavar="DEV",
                           help="use the serial console (e.g. /dev/ttyACM0)")
    parser.add_argument("--key", help="SSH private key (SSH transport only)")
    parser.add_argument("--pubkey", required=True,
                        help="SSH public key to inject into config.local")
    parser.add_argument("--served-config",
                        help="also push this file as /storage/config")
    parser.add_argument("--baud", type=int, default=115200,
                        choices=sorted(BAUD))
    parser.add_argument("--tunnel", action="store_true",
                        help="start an SSH reverse forward after deployment")
    parser.add_argument("--no-reboot", action="store_true",
                        help="push but do not reboot the AP")
    parser.add_argument("--grpc-port", type=int, default=0,
                        help="also forward this port for --tunnel nextunnel")
    args = parser.parse_args(argv)
    if args.ap and not args.key:
        parser.error("--key is required with --ap")
    if args.serial and args.key:
        parser.error("--key is only valid with --ap")
    if args.serial and args.tunnel:
        parser.error("--tunnel requires SSH transport (--ap)")
    if args.grpc_port and not args.tunnel:
        parser.error("--grpc-port requires --tunnel")
    if not 0 <= args.grpc_port <= 65535:
        parser.error("--grpc-port must be between 0 and 65535")
    return args


def build_files(pubkey_path, served_config_path=None):
    """Build the explicit local-to-remote deployment file list."""
    config_local = bootstrap.render_config_local(
        ssh_pubkey=Path(pubkey_path).read_text(encoding="utf-8"))
    require_lock_lines(config_local)
    files = [("/storage/config.local", config_local.encode(), "config.local")]
    if served_config_path:
        files.append(("/storage/config", Path(served_config_path).read_bytes(),
                      "config"))
    return files


def main(argv=None):
    args = parse_args(argv)

    files = build_files(args.pubkey, args.served_config)

    if args.serial:
        transport = SerialShell(args.serial, args.baud)
        print(f"serial: syncing prompt on {args.serial} ...", flush=True)
        transport.sync_prompt()
    else:
        transport = SshTransport(args.ap, args.key)

    try:
        for remote, content, label in files:
            transport.push_verified(content, remote, label)
        if args.no_reboot:
            print("pushed; NOT rebooting (--no-reboot).", flush=True)
        else:
            transport.reboot()
            print("AP rebooting.", flush=True)
    finally:
        if args.serial:
            transport.close()

    if args.tunnel:
        fwd = ["ssh", "-i", args.key, "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null",
               "-N", "-R", "9999:127.0.0.1:9999"]
        if args.grpc_port:
            fwd += ["-R", f"{args.grpc_port}:127.0.0.1:{args.grpc_port}"]
        fwd += [f"root@{args.ap}"]
        subprocess.Popen(fwd, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         start_new_session=True)
        print("tunnel: ssh -R 9999 forward started; "
              "served config must target the forwarded listener", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DeployError, ValueError, subprocess.CalledProcessError,
            OSError) as exc:
        print(f"deploy: ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
