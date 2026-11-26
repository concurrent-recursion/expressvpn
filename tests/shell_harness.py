"""Runs the container's Bash scripts against stub system tools, so their behavior can be tested without root."""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FILES = REPO / "files"

EXPRESSVPNCTL = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys, time
    stub = os.environ["STUB_DIR"]
    path = os.path.join(stub, "ctl.json")
    state = json.load(open(path))
    args = sys.argv[1:]
    if args[:1] == ["--timeout"]:
        args = args[2:]
    with open(os.path.join(stub, "calls.log"), "a") as log:
        log.write("expressvpnctl " + " ".join(args) + "\\n")

    def save():
        json.dump(state, open(path, "w"))

    if not state.get("daemon_up", True):
        print("Timed out after 5 sec")
        sys.exit(2)
    if args[:1] == ["login"]:
        with open(os.path.join(stub, "login-code"), "w") as out:
            out.write(open(args[1]).read())
        outcome = state.get("login", "ok")
        if outcome == "already":
            print("Already logged into account")
            sys.exit(1)
        if outcome == "fail":
            print("Unable to log in.")
            sys.exit(1)
    elif args == ["status"]:
        print(f"{state['connectionstate']} to {state['region']}")
    elif args[:1] == ["get"]:
        print(state.get(args[1], ""))
    elif args[:1] == ["set"]:
        state[args[1]] = args[2]
        save()
    elif args[:1] == ["connect"]:
        if state.get("connect_hang"):
            time.sleep(30)
        if args[1] in state.get("connect_fail", []):
            print(f"Unknown region: {args[1]}")
            sys.exit(1)
        state["connectionstate"] = "Connected"
        state["region"] = args[1]
        save()
    elif args == ["disconnect"]:
        state["connectionstate"] = "Disconnected"
        save()
    """
)

IPTABLES = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys
    stub = os.environ["STUB_DIR"]
    path = os.path.join(stub, "iptables.json")
    chains = json.load(open(path))
    args = sys.argv[1:]
    with open(os.path.join(stub, "calls.log"), "a") as log:
        log.write("iptables " + " ".join(args) + "\\n")
    op, chain, rest = args[0], args[1], args[2:]

    def save():
        json.dump(chains, open(path, "w"))

    if op == "-N":
        if chain in chains:
            sys.exit(1)
        chains[chain] = []
        save()
        sys.exit(0)
    if chain not in chains:
        sys.exit(2)
    if op == "-S":
        print(f"-N {chain}")
        for rule in chains[chain]:
            print(f"-A {chain} {rule}")
    elif op == "-C":
        sys.exit(0 if " ".join(rest) in chains[chain] else 1)
    elif op == "-A":
        chains[chain].append(" ".join(rest))
    elif op == "-I":
        position = 1
        if rest and rest[0].isdigit():
            position, rest = int(rest[0]), rest[1:]
        chains[chain].insert(position - 1, " ".join(rest))
    elif op == "-D":
        rule = " ".join(rest)
        if rule not in chains[chain]:
            sys.exit(1)
        chains[chain].remove(rule)
    save()
    """
)

IP = textwrap.dedent(
    """\
    #!/bin/bash
    echo "ip $*" >> "${STUB_DIR}/calls.log"
    if [[ "$*" == "route show default" && -f "${STUB_DIR}/default_route" ]]; then
        cat "${STUB_DIR}/default_route"
    fi
    """
)

SETPRIV = textwrap.dedent(
    """\
    #!/bin/bash
    user=""
    while [[ $# -gt 0 && "$1" == --* ]]; do
        [[ "$1" == --reuid=* ]] && user="${1#--reuid=}"
        shift
    done
    echo "setpriv ${user} $*" >> "${STUB_DIR}/calls.log"
    exec "$@"
    """
)

RECORDER = textwrap.dedent(
    """\
    #!/bin/bash
    echo "$(basename "$0") $*" >> "${STUB_DIR}/calls.log"
    """
)

LONG_RUNNING = textwrap.dedent(
    """\
    #!/bin/bash
    echo "$(basename "$0") $*" >> "${STUB_DIR}/calls.log"
    [[ -f "${STUB_DIR}/$(basename "$0")-fails" ]] && exit 1
    exec sleep 30
    """
)

UNAME = textwrap.dedent(
    """\
    #!/bin/bash
    cat "${STUB_DIR}/kernel"
    """
)


class Harness:
    """A temporary directory holding the stubs, their state, and the files start.sh reads and writes."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="shell-test-"))
        self.stub = self.root / "stub"
        self.bin = self.root / "bin"
        self.app = self.root / "app"
        self.state = self.root / "state"
        for directory in (self.stub, self.bin, self.state):
            directory.mkdir()
        shutil.copytree(FILES, self.app)
        stubs = {
            "expressvpnctl": EXPRESSVPNCTL,
            "iptables": IPTABLES,
            "ip": IP,
            "setpriv": SETPRIV,
            "service": RECORDER,
            "microsocks": LONG_RUNNING,
            "busybox": LONG_RUNNING,
            "socat": LONG_RUNNING,
            "uname": UNAME,
        }
        for name, content in stubs.items():
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        self.set_ctl(connectionstate="Connected", region="smart", protocol="lightwayudp")
        self.set_iptables({"INPUT": [], "OUTPUT": []})
        (self.stub / "calls.log").write_text("")
        (self.stub / "kernel").write_text("6.1.0-test\n")
        (self.root / "unprivileged_port_start").write_text("0\n")
        self.user = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def set_ctl(self, **state):
        (self.stub / "ctl.json").write_text(json.dumps(state))

    def ctl(self):
        return json.loads((self.stub / "ctl.json").read_text())

    def set_iptables(self, chains):
        (self.stub / "iptables.json").write_text(json.dumps(chains))

    def iptables(self):
        return json.loads((self.stub / "iptables.json").read_text())

    def calls(self, prefix=""):
        lines = (self.stub / "calls.log").read_text().splitlines()
        return [line for line in lines if line.startswith(prefix)]

    def env(self, extra=None):
        env = {
            "PATH": f"{self.bin}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.root),
            "STUB_DIR": str(self.stub),
            "LANG": "C.UTF-8",
        }
        env.update(extra or {})
        return env

    def run_script(self, args, env=None, stdin="", timeout=30):
        """Run a command in its own process group and kill anything it left running in the background.

        Output goes to a file rather than a pipe, so background stubs that inherit it can't hold the test
        open, and it's read back untranslated so HTTP's \\r\\n line endings survive.
        """
        with tempfile.TemporaryFile("w+", newline="") as output:
            process = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=subprocess.STDOUT,
                text=True,
                env=self.env(env),
                cwd=self.root,
                start_new_session=True,
            )
            try:
                process.communicate(stdin, timeout=timeout)
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            output.seek(0)
            return process.returncode, output.read()

    def start_sh(self, snippet, env=None, timeout=30):
        """Source files/start.sh, point its paths into the harness, then run `snippet` in the same shell."""
        script = textwrap.dedent(
            f"""\
            source {self.app}/start.sh
            APP_DIR={self.app}
            PAUSE_FLAG={self.state}/paused
            REGION_FILE={self.state}/region
            FAILURE_FLAG={self.state}/reconnect-failure.flag
            DEFAULT_CODE_FILE={self.state}/expressvpn_code
            METRICS_STATE_FILE={self.state}/metrics.state
            METRICS_STATE_LOCK={self.state}/metrics.lock
            VPN_INTERFACE_DIR={self.state}/tun0
            UNPRIVILEGED_PORT_FILE={self.root}/unprivileged_port_start
            CONTROL_USER={self.user}
            SOCKS_RUN_USER={self.user}
            METRICS_RUN_USER={self.user}
            """
        ) + textwrap.dedent(snippet)
        return self.run_script(["bash", "-c", script], env=env, timeout=timeout)
