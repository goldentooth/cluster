"""Tests for the ssh_ca role: `python3 -m pytest ansible/roles/ssh_ca/files`.

Touch nothing but temp directories: templates are rendered by ansible-playbook against localhost (connection
local), checked by a real unprivileged sshd (-t, -T and one login on a loopback port), and the plain-key
removal guard is run against fake ledgers and fake authorized_keys files under tmp_path. A fake `systemctl`
is first in PATH wherever a task would call it. Needs ansible-playbook (~/.local/bin is added to PATH),
ssh, sshd, ssh-keygen, and for the removal tests the ansible.posix collection (installed into a temp dir if
the machine lacks it; skipped when it cannot be).
"""

import importlib.util
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
ROLE = HERE.parent
ANSIBLE = ROLE.parent.parent
PATH = f"{Path.home()}/.local/bin:{os.environ['PATH']}"
FAKE_VARS = {
    "ssh_ca_url": "https://ca.example.test:9443",
    "ssh_ca_root_fingerprint": "ab" * 32,
    "ssh_ca_user_ca_pubkey": "ecdsa-sha2-nistp256 AAAAFAKE user-ca",
    "ssh_ca_hosts_jwk_path": "/nonexistent/ssh-hosts.json",
}

spec = importlib.util.spec_from_file_location("ssh_ca_filters", ROLE / "filter_plugins" / "ssh_ca.py")
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def have(cmd):
    return shutil.which(cmd, path=PATH) is not None


needs_ansible = pytest.mark.skipif(not have("ansible-playbook"), reason="ansible-playbook not found")
needs_sshd = pytest.mark.skipif(not (Path("/usr/sbin/sshd").exists() and have("ssh-keygen")), reason="no sshd")


def run(cmd, **kw):
    env = {**os.environ, "PATH": kw.pop("path", PATH), "ANSIBLE_NOCOLOR": "1", **kw.pop("env", {})}
    return subprocess.run(cmd, capture_output=True, text=True, env=env, **kw)


# ---------------------------------------------------------------- a throwaway ansible setup


def ansible_setup(tmp, hosts=None, collections=None, extra_path=None):
    """inventory + ansible.cfg in tmp; returns the env for ansible-playbook."""
    hosts = hosts or {
        "pi5": {"manderly": "10.4.0.22"},
        "pi4": {"dalt": "10.4.0.13"},
        "k3s": {"dalt": "10.4.0.13", "jast": "10.4.0.19"},
        "other": {"stranger": "10.4.0.99"},
    }
    inv = {"all": {"vars": {"ansible_connection": "local", "ansible_become": False,
                            "ansible_python_interpreter": "/usr/bin/python3"}, "children": {}}}
    for group, members in hosts.items():
        inv["all"]["children"][group] = {"hosts": {h: {"ansible_host": ip} for h, ip in members.items()}}
    (tmp / "inv.yml").write_text(yaml.safe_dump(inv))
    (tmp / "ansible.cfg").write_text(
        f"[defaults]\ninventory = {tmp}/inv.yml\nfilter_plugins = {ROLE}/filter_plugins\nroles_path = {ROLE.parent}\n"
        f"host_key_checking = False\nretry_files_enabled = False\nlocal_tmp = {tmp}/atmp\n")
    env = {"ANSIBLE_CONFIG": str(tmp / "ansible.cfg"), "HOME": str(tmp)}
    if collections:
        env["ANSIBLE_COLLECTIONS_PATH"] = str(collections)
    return env, extra_path


def playbook(tmp, name, text, extra_vars=None, args=(), env=None, path=PATH):
    pb = tmp / name
    pb.write_text(text)
    cmd = ["ansible-playbook", str(pb), *args]
    if extra_vars is not None:
        (tmp / "extra.json").write_text(json.dumps(extra_vars))
        cmd += ["-e", f"@{tmp}/extra.json"]
    return run(cmd, env=env, path=path, cwd=str(tmp))


@pytest.fixture(scope="session")
def collections(tmp_path_factory):
    """A collections path that has ansible.posix."""
    if not have("ansible-doc"):
        pytest.skip("no ansible")
    doc = run(["ansible-doc", "ansible.posix.authorized_key"])
    if doc.returncode == 0 and "was not found" not in doc.stdout + doc.stderr:
        return None
    d = tmp_path_factory.mktemp("collections")
    r = run(["ansible-galaxy", "collection", "install", "ansible.posix", "-p", str(d)])
    if r.returncode != 0:
        pytest.skip("ansible.posix is not installed and cannot be fetched: " + r.stderr[-200:])
    return d


# ---------------------------------------------------------------- the filters

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)


def iso(days_ago, z=False):
    t = NOW - timedelta(days=days_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if z else t.isoformat()


HOSTS = ["dalt", "harlton", "jast", "manderly"]


def wire_blob(keytype, seed, extra=b""):
    """A base64 public key blob with the right wire format (type string first), for key lines in tests."""
    import base64
    import struct
    def string(b):  # noqa: E306
        return struct.pack(">I", len(b)) + b
    return base64.b64encode(string(keytype.encode()) + string((seed.encode() * 32)[:32]) + extra).decode()


def key_line(keytype, seed, comment="c", options=""):
    extra = struct.pack(">I", 4) + b"ssh:" if keytype.startswith("sk-") else b""
    return f"{options + ' ' if options else ''}{keytype} {wire_blob(keytype, seed, extra)} {comment}".strip()


def ledger(hosts, age=1, drill=1, drill_hosts=None, **extra):
    d = {"nodes": {h: {"cert_login_ok": iso(age), "serial": 1, "principal": "agent-rook"} for h in hosts},
         "ca_down_drill_hosts": list(HOSTS if drill_hosts is None else drill_hosts)}
    if drill is not None:
        d["ca_down_drill"] = iso(drill)
    d.update(extra)
    return json.dumps(d)


def problems(text, hosts=HOSTS, age=7):
    return F.ssh_ca_proof_problems(text, hosts, age, now=NOW.timestamp())


def test_proof_fresh_passes():
    assert problems(ledger(HOSTS)) == []
    assert problems(ledger(HOSTS, age=6.9, drill=6.9)) == []


def test_proof_z_suffix_and_naive_time():
    d = json.loads(ledger(HOSTS))
    d["ca_down_drill"] = iso(1, z=True)
    d["nodes"]["dalt"]["cert_login_ok"] = (NOW - timedelta(days=1)).replace(tzinfo=None).isoformat()
    assert problems(json.dumps(d)) == []


def test_proof_stale_host_refused():
    d = json.loads(ledger(HOSTS))
    d["nodes"]["jast"]["cert_login_ok"] = iso(8)
    p = problems(json.dumps(d))
    assert len(p) == 1 and "jast" in p[0] and "older than 7" in p[0]


def test_proof_missing_host_refused():
    p = problems(ledger(["dalt", "harlton", "manderly"]))
    assert len(p) == 1 and "jast: no entry" in p[0]


def test_proof_missing_or_stale_drill_refused():
    assert "ca_down_drill: missing" in problems(ledger(HOSTS, drill=None))[0]
    assert "ca_down_drill" in problems(ledger(HOSTS, drill=9))[0]
    d = json.loads(ledger(HOSTS))
    d["ca_down_drill"] = None
    assert problems(json.dumps(d))


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}", '{"nodes": []}', '{"nodes": "x"}', "null"])
def test_proof_wrong_json_refused(text):
    assert problems(text)


def test_proof_garbage_values_refused():
    d = json.loads(ledger(HOSTS))
    d["nodes"]["dalt"]["cert_login_ok"] = "yesterday"
    d["nodes"]["harlton"] = "ok"
    d["nodes"]["jast"]["cert_login_ok"] = iso(-3)  # the future
    assert len(problems(json.dumps(d))) == 3


def test_proof_failed_attempt_is_not_a_proof():
    d = json.loads(ledger(HOSTS))
    d["nodes"]["jast"] = {"failed": iso(0), "reason": "ssh failed"}
    p = problems(json.dumps(d))
    assert len(p) == 1 and "jast" in p[0] and "did not prove" in p[0] and "ssh failed" in p[0]


@pytest.mark.parametrize("serial", [None, "7", True, [7], {}, 7.0, 7.5, float("nan"), float("inf")])
def test_proof_serial_must_be_a_number(serial):
    d = json.loads(ledger(HOSTS))
    if serial is None:
        del d["nodes"]["jast"]["serial"]
    else:
        d["nodes"]["jast"]["serial"] = serial
    p = problems(json.dumps(d))
    assert len(p) == 1 and "jast: serial" in p[0]
    d["nodes"]["jast"]["serial"] = 12345678901234567890  # CA serials are 64-bit: a number is a number
    assert problems(json.dumps(d)) == []


@pytest.mark.parametrize("principal", [None, "", "nathan", "rook", 7, "xagent-rook"])
def test_proof_principal_must_be_an_agent(principal):
    d = json.loads(ledger(HOSTS))
    if principal is None:
        del d["nodes"]["jast"]["principal"]
    else:
        d["nodes"]["jast"]["principal"] = principal
    p = problems(json.dumps(d))
    assert len(p) == 1 and "jast: principal" in p[0]


def test_proof_drill_must_cover_every_host():
    p = problems(ledger(HOSTS, drill_hosts=["dalt", "jast"]))
    assert len(p) == 1 and "did not cover harlton, manderly" in p[0]
    d = json.loads(ledger(HOSTS))
    del d["ca_down_drill_hosts"]
    p = problems(json.dumps(d))
    assert len(p) == 1 and "ca_down_drill_hosts: missing" in p[0]
    d["ca_down_drill_hosts"] = "dalt,harlton,jast,manderly"  # not a list
    assert "ca_down_drill_hosts: missing" in problems(json.dumps(d))[0]
    assert problems(ledger(HOSTS, drill_hosts=HOSTS + ["extra"])) == []


def test_ledger_file_problems():
    good = {"exists": True, "isreg": True, "uid": 1000, "mode": "0600"}
    f = lambda st, uid=1000: F.ssh_ca_ledger_file_problems(st, "/l.json", uid)  # noqa: E731
    assert f(good) == [] and f({**good, "mode": "0400"}) == []
    assert "cannot read the proof ledger /l.json" in f({"exists": False})[0]
    assert "cannot read the proof ledger" in f(None)[0]
    assert "not a regular file" in f({**good, "isreg": False})[0]
    assert "owned by uid 0" in f({**good, "uid": 0})[0]
    for mode in ("0640", "0604", "0644", "0660", "0666", "0602"):
        assert "mode" in f({**good, "mode": mode})[0], mode
    assert len(f({"exists": True, "isreg": False, "uid": 0, "mode": "0777"})) == 3


def test_keys_present_in():
    a = key_line("ssh-ed25519", "a")
    b = key_line("sk-ssh-ed25519@openssh.com", "b", options="verify-required")
    text = f"# {a}\n\nsomething else\n{b} comment\n"
    assert F.ssh_ca_keys_present_in([a, b], text) == [b], "a commented-out line is not a key"
    assert F.ssh_ca_keys_present_in([a, b], f"{a} x\n{b}\n") == [a, b]
    assert F.ssh_ca_keys_present_in([a], f"{a.split()[0]} {a.split()[1]}\n") == [a], "no comment is fine"
    assert F.ssh_ca_keys_present_in([a], key_line("ssh-ed25519", "a", comment="another comment")) == [a]
    assert F.ssh_ca_keys_present_in([], text) == [] and F.ssh_ca_keys_present_in([a], "") == []
    assert F.ssh_ca_keys_present_in(["not a key"], text) == []
    assert F.ssh_ca_keys_present_in([a], a[:-5] + "\n") == [], "a prefix of the blob is not the blob"
    # the supplied key may carry verify-required, the node's line may or may not
    assert F.ssh_ca_keys_present_in([b], key_line("sk-ssh-ed25519@openssh.com", "b")) == [b]


def test_keys_present_in_refuses_what_is_not_the_key_usable_from_anywhere():
    a = key_line("ssh-ed25519", "a")
    blob = a.split()[1]
    other = key_line("ssh-ed25519", "z")
    present = lambda line: F.ssh_ca_keys_present_in([a], line + "\n")   # noqa: E731
    assert present(a) == [a]
    # the blob only appears in somebody else's comment or in an option value
    assert present(f"{other.rsplit(' ', 1)[0]} {blob}") == []
    assert present(f'command="echo {blob}" {other}') == []
    assert F.ssh_ca_keys_present_in([f'from="{blob}" {a.split(" ", 1)[0]} {a.split()[1]}'], other) == []
    # restricted or special lines are not a break-glass key
    for opts in ('restrict,command="/bin/false"', 'from="10.0.0.0/8"', "cert-authority", "restrict", "no-touch-required",
                 'command="/bin/true"', "no-pty", 'principals="x"', 'environment="A=b"', 'permitopen="h:1"',
                 'from="1.2.3.4",verify-required', "verify-required,cert-authority"):
        assert present(f"{opts} {a}") == [], opts
    assert present(f"verify-required {a}") == [a], "verify-required is allowed"
    # a quoted option holding spaces and commas is one option, not the key
    assert present(f'command="a b, {a.split()[0]} {blob}" {other}') == []
    # the declared type must be the type written in the blob, and the supplied key's type must match
    assert present(f"ssh-rsa {blob}") == []
    assert F.ssh_ca_keys_present_in([f"ssh-rsa {blob}"], a) == []
    assert F.ssh_ca_keys_present_in([a], f"ssh-rsa {blob} c") == []
    assert present(f"ssh-ed25519 {blob[:-4]}") == [] and present(f'"{a}') == []


def test_keys_overlap():
    a, b = key_line("ssh-ed25519", "a", comment="x"), key_line("ssh-ed25519", "b")
    assert F.ssh_ca_keys_overlap([a, b], [key_line("ssh-ed25519", "a", comment="other", options="restrict")]) == [a]
    assert F.ssh_ca_keys_overlap([a], [b]) == [] and F.ssh_ca_keys_overlap([], [a]) == []


def test_ledger_gate_problems(tmp_path):
    path = tmp_path / "l.json"
    path.write_text(ledger(HOSTS))
    path.chmod(0o600)
    gate = lambda play=HOSTS, days=7, proof=HOSTS, p=path: F.ssh_ca_ledger_gate_problems(str(p), proof, play, days)  # noqa: E731
    assert gate() == []
    assert gate(play=["jast"]) == []                                  # a subset of the proven hosts
    assert "stranger" in gate(play=["jast", "stranger"])[0]
    assert "no hosts" in gate(proof=[], play=[])[0]
    for days in (0, -1, 31, 3650, "x", None, float("nan"), float("inf")):
        assert "ssh_ca_proof_max_age_days" in gate(days=days)[0], days
    assert gate(days=30) == []                                        # the ledger is 1 day old: fine at 30 ...
    assert gate(days=0.5) and "older than" in gate(days=0.5)[0]       # ... not at half a day
    path.chmod(0o644)
    assert "must be 0600" in gate()[0]
    path.chmod(0)
    assert "cannot read the proof ledger" in gate()[0]
    assert "no such file" in gate(p=tmp_path / "nope")[0]
    link = tmp_path / "link"
    link.symlink_to(path)
    assert "not a regular file" in gate(p=link)[0]


def test_login_problems():
    ok = ["192.168.1.5", "10.4.0.1", "100.64.0.1", "::1", "fe80::1%eth0", "fd7a:115c:a1e0::5"]
    cidrs = ["192.168.1.0/24", "10.4.0.0/24", "100.64.0.0/10", "::1", "fe80::/10", "fd7a:115c:a1e0::/48"]
    assert F.ssh_ca_login_problems("\n".join(f"nathan {a}" for a in ok), cidrs, "nathan") == []
    assert len(F.ssh_ca_login_problems("root 10.4.0.1\nnathan 8.8.8.8\n", cidrs, "nathan")) == 2
    assert not F.ssh_ca_addr_allowed("garbage", cidrs)
    assert not F.ssh_ca_addr_allowed("", cidrs)


def test_principals_for():
    p = {"a": {"nodes": ["pi5"]}, "b": {"nodes": ["k3s", "pi4"]}, "c": {"nodes": []}, "d": {}}
    assert F.ssh_ca_principals_for(p, ["pi5"]) == ["a"]
    assert F.ssh_ca_principals_for(p, ["pi4", "k3s"]) == ["b"]
    assert F.ssh_ca_principals_for(p, ["other"]) == []


# ---------------------------------------------------------------- rendering with ansible

RENDER = """
- hosts: all
  gather_facts: false
  vars_files: ["{role}/defaults/main.yml"]
  tasks:
    - ansible.builtin.file: {{path: "{out}/{{{{ inventory_hostname }}}}", state: directory}}
    - ansible.builtin.template: {{src: "{role}/templates/10-ssh-ca.conf.j2", dest: "{out}/{{{{ inventory_hostname }}}}/10-ssh-ca.conf"}}
    - ansible.builtin.template: {{src: "{role}/templates/auth_principals.j2", dest: "{out}/{{{{ inventory_hostname }}}}/nathan"}}
    - ansible.builtin.template: {{src: "{role}/templates/ssh-host-cert-renew.sh.j2", dest: "{out}/{{{{ inventory_hostname }}}}/renew.sh", mode: "0755"}}
    - ansible.builtin.template: {{src: "{role}/templates/ssh-ca-revert.sh.j2", dest: "{out}/{{{{ inventory_hostname }}}}/revert.sh", mode: "0755"}}
    - ansible.builtin.template: {{src: "{role}/templates/ssh-host-cert-renew.service.j2", dest: "{out}/{{{{ inventory_hostname }}}}/renew.service"}}
    - ansible.builtin.template: {{src: "{role}/templates/ssh-host-cert-renew.timer.j2", dest: "{out}/{{{{ inventory_hostname }}}}/renew.timer"}}
"""


def real_principals():
    return yaml.safe_load((ANSIBLE / "group_vars" / "all.yml").read_text())["ssh_ca_principals_for_nathan"]


def render(tmp, **over):
    out = tmp / "out"
    env, _ = ansible_setup(tmp)
    v = {**FAKE_VARS, "ssh_ca_principals_for_nathan": real_principals(), **over}
    r = playbook(tmp, "render.yml", RENDER.format(role=ROLE, out=out), v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    return out


def active(path):
    return [l.strip() for l in Path(path).read_text().splitlines() if l.strip() and not l.strip().startswith("#")]


@needs_ansible
def test_dropin_is_additive_by_default(tmp_path):
    out = render(tmp_path)
    for host in ("manderly", "dalt", "stranger"):
        lines = active(out / host / "10-ssh-ca.conf")
        keys = [l.split()[0] for l in lines]
        assert keys == ["HostCertificate", "TrustedUserCAKeys", "AuthorizedPrincipalsFile", "LogLevel", "ExposeAuthInfo"]
        assert "LogLevel VERBOSE" in lines and "ExposeAuthInfo yes" in lines
        text = (out / host / "10-ssh-ca.conf").read_text()
        for word in ("PasswordAuthentication", "AllowUsers", "PermitRootLogin", "KbdInteractive", "AuthorizedKeysFile", "PubkeyAuthentication"):
            assert not any(l.startswith(word) for l in lines), word
        assert "/etc/ssh/ssh_host_ed25519_key-cert.pub" in text and "%u" in text


@needs_ansible
def test_dropin_lockdown_only_on_request(tmp_path):
    out = render(tmp_path, ssh_ca_lockdown=True)
    lines = active(out / "manderly" / "10-ssh-ca.conf")
    assert "PasswordAuthentication no" in lines and "KbdInteractiveAuthentication no" in lines
    allow = [l for l in lines if l.startswith("AllowUsers")]
    assert len(allow) == 1
    assert "nathan@192.168.1.0/24" in allow[0] and "nathan@10.4.0.0/24" in allow[0] and "nathan@::1" in allow[0]
    assert all(w.startswith("nathan@") for w in allow[0].split()[1:])


@needs_ansible
def test_principals_only_for_the_hosts_groups(tmp_path):
    principals = {
        "nathan": {"nodes": ["pi5", "pi4", "k3s"]},
        "agent-rook": {"nodes": ["pi5", "pi4", "k3s"]},
        "agent-pi5-only": {"nodes": ["pi5"]},
        "agent-k3s-only": {"nodes": ["k3s"]},
        "agent-nowhere": {"nodes": ["flashers"]},
    }
    out = render(tmp_path, ssh_ca_principals_for_nathan=principals)
    assert active(out / "manderly" / "nathan") == ["agent-pi5-only", "agent-rook", "nathan"]
    assert active(out / "dalt" / "nathan") == ["agent-k3s-only", "agent-rook", "nathan"]
    assert active(out / "jast" / "nathan") == ["agent-k3s-only", "agent-rook", "nathan"]
    assert active(out / "stranger" / "nathan") == []


@needs_ansible
def test_shipped_principals_match_agents_yml_shape(tmp_path):
    p = real_principals()
    assert {"nathan", "agent-rook", "agent-works-queue"} <= set(p)
    for name, spec in p.items():
        assert set(spec["nodes"]) <= {"pi5", "pi4", "k3s"}, name
    out = render(tmp_path)
    assert active(out / "manderly" / "nathan") == sorted(p)


@needs_ansible
def test_units_and_scripts_render(tmp_path):
    out = render(tmp_path, ssh_ca_notify_script="/usr/local/sbin/notify.sh")
    d = out / "manderly"
    assert subprocess.run(["sh", "-n", str(d / "renew.sh")]).returncode == 0
    assert subprocess.run(["sh", "-n", str(d / "revert.sh")]).returncode == 0
    script = (d / "renew.sh").read_text()
    assert "https://ca.example.test:9443" in script and "/usr/local/sbin/notify.sh" in script
    assert "--expires-in" in script and "66%" in script
    assert "{{" not in script and "{%" not in script
    assert "ExecStart=/usr/local/sbin/ssh-host-cert-renew.sh" in (d / "renew.service").read_text()
    assert "OnCalendar=*-*-* 05:50" in (d / "renew.timer").read_text()
    if have("systemd-analyze"):
        r = run(["systemd-analyze", "calendar", "*-*-* 05:50"])
        assert r.returncode == 0


# ---------------------------------------------------------------- the renewal script's exit-code handling


def fake_bin(tmp, **scripts):
    b = tmp / "fakebin"
    b.mkdir(exist_ok=True)
    for name, body in scripts.items():
        (b / name).write_text("#!/bin/sh\n" + body)
        (b / name).chmod(0o755)
    return b


@needs_ansible
@pytest.mark.parametrize("needs, renew_rc, alarm, expect_rc, expect", [
    (0, 0, 1, 0, "renewed"),
    (1, 0, 1, 0, "not due"),
    (2, 0, 1, 3, "failed (exit 2)"),
    (255, 0, 1, 3, "failed (exit 255)"),
    (0, 1, 1, 1, ""),            # renewal fails with slack: quiet
    (0, 1, 0, 1, "NOTIFY"),      # renewal fails and under the alarm window: phone
])
def test_renew_script_exit_codes(tmp_path, needs, renew_rc, alarm, expect_rc, expect):
    cert = tmp_path / "cert.pub"
    cert.write_text("fake\n")
    calls = tmp_path / "calls"
    notify = fake_bin(tmp_path, **{"notify.sh": f'echo "NOTIFY $*" >> {calls}\n'})
    stepbody = f"""echo "step $*" >> {calls}
case "$2" in
  needs-renewal)
    # --expires-in 66% is the renewal check, 120h the alarm check
    case "$*" in *66%*) exit {needs};; *) exit {alarm};; esac;;
  renew) exit {renew_rc};;
esac
"""
    fb = fake_bin(tmp_path, step=stepbody, sshd="exit 0\n", systemctl=f'echo "systemctl $*" >> {calls}\n',
                  **{"ssh-keygen": 'echo "        Valid: from a to b"\n'})
    out = render(tmp_path, ssh_ca_step_bin=str(fb / "step"), ssh_ca_host_cert_path=str(cert),
                 ssh_ca_notify_script=str(notify / "notify.sh"), ssh_ca_host_key_path=str(tmp_path / "key"))
    r = run(["sh", str(out / "manderly" / "renew.sh")], path=f"{fb}:{os.environ['PATH']}")
    assert r.returncode == expect_rc, r.stdout + r.stderr
    assert expect in (r.stdout + r.stderr + calls.read_text())
    log = calls.read_text()
    if needs == 0 and renew_rc == 0:
        assert "systemctl reload ssh" in log and "step ssh renew" in log
    if needs in (1, 2, 255):
        assert "step ssh renew" not in log
        assert "systemctl" not in log
    if needs == 0 and renew_rc == 1:
        assert "systemctl" not in log
        assert ("NOTIFY" in log) == (alarm == 0)
    if needs in (2, 255):
        assert "NOTIFY" in log


@needs_ansible
@pytest.mark.parametrize("sshd_body, ok", [
    ("exit 0\n", True),
    ("echo 'sshd: No matching private key for certificate' >&2; exit 0\n", False),   # sshd -t exits 0 on this
    ("echo 'Bad configuration option' >&2; exit 255\n", False),
    ("echo 'a note' >&2; exit 0\n", True),
])
def test_renew_script_checks_sshd_t_stderr_for_the_certificate(tmp_path, sshd_body, ok):
    cert = tmp_path / "cert.pub"
    cert.write_text("old\n")
    calls = tmp_path / "calls"
    notify = fake_bin(tmp_path, **{"notify.sh": f'echo "NOTIFY $*" >> {calls}\n'})
    stepbody = f"""echo "step $*" >> {calls}
case "$2" in
  needs-renewal) case "$*" in *66%*) exit 0;; *) exit 1;; esac;;
  renew) echo new > "$3";;
esac
"""
    fb = fake_bin(tmp_path, step=stepbody, sshd=sshd_body, systemctl=f'echo "systemctl $*" >> {calls}\n',
                  **{"ssh-keygen": 'echo "        Valid: from a to b"\n'})
    out = render(tmp_path, ssh_ca_step_bin=str(fb / "step"), ssh_ca_host_cert_path=str(cert),
                 ssh_ca_notify_script=str(notify / "notify.sh"), ssh_ca_host_key_path=str(tmp_path / "key"))
    r = run(["sh", str(out / "manderly" / "renew.sh")], path=f"{fb}:{os.environ['PATH']}")
    log = calls.read_text()
    if ok:
        assert r.returncode == 0 and cert.read_text() == "new\n" and "systemctl reload ssh" in log, r.stdout + r.stderr
    else:
        assert r.returncode == 1, r.stdout + r.stderr
        assert cert.read_text() == "old\n", "the previous certificate is put back"
        assert "systemctl" not in log, "and sshd is not reloaded"
        assert "NOTIFY" in log and "sshd -t refused the renewed certificate" in r.stderr


@needs_ansible
def test_revert_script_restores_or_removes(tmp_path):
    calls = tmp_path / "calls"
    fb = fake_bin(tmp_path, sshd=f'echo sshd "$@" >> {calls}\n', systemctl=f'echo systemctl "$@" >> {calls}\n')
    conf, backup = tmp_path / "10-ssh-ca.conf", tmp_path / "bk"
    backup.mkdir()
    out = render(tmp_path, ssh_ca_dropin_path=str(conf), ssh_ca_backup_dir=str(backup))
    script = out / "manderly" / "revert.sh"
    conf.write_text("new\n")
    (backup / "10-ssh-ca.conf.prev").write_text("old\n")
    assert run(["sh", str(script)], path=f"{fb}:{os.environ['PATH']}").returncode == 0
    assert conf.read_text() == "old\n"
    (backup / "10-ssh-ca.conf.prev").unlink()
    assert run(["sh", str(script)], path=f"{fb}:{os.environ['PATH']}").returncode == 0
    assert not conf.exists()
    assert calls.read_text().count("systemctl reload ssh") == 2


# ---------------------------------------------------------------- a real, unprivileged sshd


def keygen(path, comment="k"):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)


class Pki:
    """host key + host cert (host CA), user CA, one agent user key and cert (principal agent-rook)."""

    def __init__(self, tmp, fqdn="manderly.goldentooth.net"):
        self.tmp = tmp
        self.fqdn = fqdn
        for n in ("host_key", "host_ca", "user_ca", "agent", "other_key", "other_agent_key"):
            keygen(tmp / n, n)
        sign = ["ssh-keygen", "-q", "-s"]
        subprocess.run([*sign, str(tmp / "host_ca"), "-I", "host-id", "-h", "-n", f"{fqdn},manderly,127.0.0.1",
                        "-V", "+30d", str(tmp / "host_key.pub")], check=True)
        subprocess.run([*sign, str(tmp / "user_ca"), "-I", "agent-rook:1", "-n", "agent-rook", "-V", "+4h",
                        str(tmp / "agent.pub")], check=True)
        # a certificate for a principal nobody listed, and a cert from another CA
        subprocess.run([*sign, str(tmp / "user_ca"), "-I", "agent-evil:1", "-n", "agent-evil", "-V", "+4h",
                        str(tmp / "other_agent_key.pub")], check=True)
        self.host_cert = tmp / "host_key-cert.pub"
        self.host_ca_line = (tmp / "host_ca.pub").read_text().strip()

    def paths(self):
        return {"ssh_ca_host_key_path": str(self.tmp / "host_key"), "ssh_ca_host_cert_path": str(self.host_cert),
                "ssh_ca_user_ca_path": str(self.tmp / "user_ca.pub"), "ssh_ca_principals_dir": str(self.tmp / "principals")}


def sshd_config(tmp, pki):
    (tmp / "sshd_config.d").mkdir(exist_ok=True)
    cfg = tmp / "sshd_config"
    cfg.write_text(f"Include {tmp}/sshd_config.d/*.conf\nHostKey {pki.tmp}/host_key\nPidFile {tmp}/sshd.pid\n")
    return cfg


def install_dropin(tmp, pki, **over):
    out = render(tmp, **pki.paths(), **over)
    (tmp / "principals").mkdir(exist_ok=True)
    shutil.copy(out / "manderly" / "nathan", tmp / "principals" / "nathan")
    shutil.copy(out / "manderly" / "10-ssh-ca.conf", tmp / "sshd_config.d" / "10-ssh-ca.conf")


def sshd_T(cfg):
    r = run(["/usr/sbin/sshd", "-T", "-f", str(cfg), "-C", "user=nathan,host=h,addr=192.168.1.5"])
    assert r.returncode == 0, r.stderr
    out = {}
    for l in r.stdout.splitlines():  # sshd -T prints a multi-valued keyword (allowusers) once per value
        k, _, v = l.partition(" ")
        out[k] = f"{out[k]} {v}" if k in out else v
    return out


@needs_ansible
@needs_sshd
def test_sshd_accepts_and_applies_the_dropin(tmp_path):
    pki = Pki(tmp_path)
    cfg = sshd_config(tmp_path, pki)
    base = sshd_T(cfg)
    install_dropin(tmp_path, pki)
    assert run(["/usr/sbin/sshd", "-t", "-f", str(cfg)]).returncode == 0
    t = sshd_T(cfg)
    assert t["hostcertificate"] == str(pki.host_cert)
    assert t["trustedusercakeys"] == str(tmp_path / "user_ca.pub")
    assert t["authorizedprincipalsfile"] == f"{tmp_path}/principals/%u"
    assert t["loglevel"] == "VERBOSE" and t["exposeauthinfo"] == "yes"
    # additive: nothing else differs from the config without the drop-in
    for k in set(base) | set(t):
        if k not in ("hostcertificate", "trustedusercakeys", "authorizedprincipalsfile", "loglevel", "exposeauthinfo"):
            assert base.get(k) == t.get(k), k
    assert t["passwordauthentication"] == "yes" and "allowusers" not in t


@needs_ansible
@needs_sshd
def test_sshd_lockdown_changes_only_when_asked(tmp_path):
    pki = Pki(tmp_path)
    cfg = sshd_config(tmp_path, pki)
    install_dropin(tmp_path, pki, ssh_ca_lockdown=True)
    assert run(["/usr/sbin/sshd", "-t", "-f", str(cfg)]).returncode == 0
    t = sshd_T(cfg)
    assert t["passwordauthentication"] == "no" and t["permitrootlogin"] == "no"
    assert "nathan@192.168.1.0/24" in t["allowusers"].split()


@needs_ansible
@needs_sshd
def test_sshd_t_reports_a_certificate_for_another_key(tmp_path):
    pki = Pki(tmp_path)
    cfg = sshd_config(tmp_path, pki)
    install_dropin(tmp_path, pki)
    assert run(["/usr/sbin/sshd", "-t", "-f", str(cfg)]).returncode == 0
    shutil.copy(tmp_path / "agent-cert.pub", tmp_path / "host_key-cert.pub")  # a user cert in the host slot
    r = run(["/usr/sbin/sshd", "-t", "-f", str(cfg)])
    # sshd -t does not fail on it (exit 0), it only says so on stderr: the role's task checks that text
    assert "certificate" in r.stderr.lower(), r.stderr


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_sshd(tmp_path, authorized=None):
    """sshd as this user on a loopback port with the role's drop-in; returns (pki, port, user, stop).
    authorized: names of generated keys (e.g. "other_agent_key") whose PLAIN public key goes into the login user's
    authorized_keys; None = no plain-key logins at all."""
    pki = Pki(tmp_path)
    cfg = sshd_config(tmp_path, pki)
    port = free_port()
    if authorized is None:
        ak_line = "AuthorizedKeysFile none"
    else:
        (tmp_path / "authorized_keys").write_text("".join((tmp_path / f"{n}.pub").read_text() for n in authorized))
        ak_line = f"AuthorizedKeysFile {tmp_path}/authorized_keys"
    with open(cfg, "a") as f:
        f.write(f"Port {port}\nListenAddress 127.0.0.1\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
                f"{ak_line}\nLogLevel VERBOSE\n")
    install_dropin(tmp_path, pki)
    # principals for the login user: what the role would write for nathan, under this user's name
    me = os.environ.get("USER") or subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    (tmp_path / "principals" / me).write_text("agent-rook\n")
    log = open(tmp_path / "sshd.log", "w")
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(cfg)], stderr=log, stdout=log)

    def stop():
        p.send_signal(signal.SIGTERM)
        p.wait(5)

    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        p.kill()
        pytest.skip("could not start an unprivileged sshd: " + (tmp_path / "sshd.log").read_text()[-300:])
    return pki, port, me, stop


@pytest.fixture
def live_sshd(tmp_path):
    """sshd with the role's drop-in and no plain-key logins; yields (pki, port, user)."""
    pki, port, me, stop = start_sshd(tmp_path)
    yield pki, port, me
    stop()


VERIFY = """
- hosts: target
  gather_facts: false
  vars_files: ["{role}/defaults/main.yml"]
  tasks:
    - ansible.builtin.include_tasks: "{role}/tasks/verify.yml"
"""


def verify_run(tmp, pki, port, me, cert, key, host_ca=None, **over):
    env, _ = ansible_setup(tmp, hosts={"target": {"manderly": "127.0.0.1"}})
    calls = tmp / "systemctl.log"
    fb = fake_bin(tmp, systemctl=f'echo "$@" >> {calls}\n')
    v = {"ssh_ca_verify_cert_path": str(cert), "ssh_ca_verify_key_path": str(key), "ssh_ca_verify_port": port,
         "ssh_ca_verify_user": me, "ssh_ca_host_fqdn": pki.fqdn,
         "ssh_ca_host_ca_pubkey": host_ca or pki.host_ca_line, "ssh_ca_host_cert_path": str(pki.host_cert), **over}
    r = playbook(tmp, "verify.yml", VERIFY.format(role=ROLE), v, env=env, path=f"{fb}:{PATH}")
    return r, (calls.read_text() if calls.exists() else "")


@needs_ansible
@needs_sshd
def test_verify_logs_in_with_only_the_certificate(live_sshd):
    pki, port, me = live_sshd
    tmp = pki.tmp
    r, calls = verify_run(tmp, pki, port, me, tmp / "agent-cert.pub", tmp / "agent")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "stop ssh-ca-revert.timer" in calls
    log = (tmp / "sshd.log").read_text()
    assert "agent-rook:1" in log and "agent-rook" in log  # key id and principal are logged (LogLevel VERBOSE)


@needs_ansible
@needs_sshd
def test_verify_fails_and_leaves_the_timer_alone(live_sshd):
    pki, port, me = live_sshd
    tmp = pki.tmp
    # a certificate whose principal is not in the principals file
    r, calls = verify_run(tmp, pki, port, me, tmp / "other_agent_key-cert.pub", tmp / "other_agent_key")
    assert r.returncode != 0 and calls == ""
    # the right certificate, a host CA that did not sign the host's certificate
    keygen(tmp / "wrong_ca")
    r, calls = verify_run(tmp, pki, port, me, tmp / "agent-cert.pub", tmp / "agent",
                          host_ca=(tmp / "wrong_ca.pub").read_text().strip())
    assert r.returncode != 0 and calls == ""
    # a key that is not certified at all: the certificate file is missing, and the sshd has no plain-key logins
    r, calls = verify_run(tmp, pki, port, me, tmp / "nonexistent-cert.pub", tmp / "other_key")
    assert r.returncode != 0 and calls == "" and "do not exist on the controller" in r.stdout + r.stderr


@needs_ansible
@needs_sshd
def test_verify_refuses_a_login_that_only_worked_through_the_plain_key(tmp_path):
    """The certificate is refused (its principal is not allowed) but the SAME key is in authorized_keys, so ssh gets in
    with the plain key. That login proves nothing about certificates: the -CERT assert must fail it."""
    pki, port, me, stop = start_sshd(tmp_path, authorized=["other_agent_key"])
    try:
        r, calls = verify_run(tmp_path, pki, port, me, tmp_path / "other_agent_key-cert.pub", tmp_path / "other_agent_key")
        out = r.stdout + r.stderr
        assert r.returncode != 0 and calls == "", out
        assert "ssh logged in but not with the certificate" in out, out
        # the sshd really let the plain key in (the failure is the assert's, not ssh's)
        assert "Accepted publickey for " + me in (tmp_path / "sshd.log").read_text()
        # and the same sshd takes the right certificate: the check is not simply failing everything
        r, calls = verify_run(tmp_path, pki, port, me, tmp_path / "agent-cert.pub", tmp_path / "agent")
        assert r.returncode == 0 and "stop ssh-ca-revert.timer" in calls, r.stdout + r.stderr
    finally:
        stop()


@needs_ansible
@needs_sshd
def test_verify_checks_the_host_certificate_served_is_the_installed_one(live_sshd):
    pki, port, me = live_sshd
    tmp = pki.tmp
    # a newer certificate for the same host key is on disk, but sshd was never reloaded: it serves the old one
    (tmp / "newer").mkdir()
    shutil.copy(tmp / "host_key.pub", tmp / "newer" / "host_key.pub")
    subprocess.run(["ssh-keygen", "-q", "-s", str(tmp / "host_ca"), "-I", "host-id-2", "-z", "99", "-h",
                    "-n", f"{pki.fqdn},manderly,127.0.0.1", "-V", "+30d", str(tmp / "newer" / "host_key.pub")], check=True)
    r, calls = verify_run(tmp, pki, port, me, tmp / "agent-cert.pub", tmp / "agent",
                          ssh_ca_host_cert_path=str(tmp / "newer" / "host_key-cert.pub"))
    assert r.returncode != 0 and calls == ""
    assert "sshd serves a host certificate other than" in r.stdout + r.stderr


@needs_ansible
@needs_sshd
def test_verify_skipped_is_loud_and_keeps_the_timer(tmp_path):
    env, _ = ansible_setup(tmp_path, hosts={"target": {"manderly": "127.0.0.1"}})
    fb = fake_bin(tmp_path, systemctl=f'echo "$@" >> {tmp_path}/systemctl.log\n')
    pb = VERIFY.format(role=ROLE)
    r = playbook(tmp_path, "v.yml", pb, {"ssh_ca_host_fqdn": "x", "ssh_ca_revert_minutes": 5}, env=env, path=f"{fb}:{PATH}")
    assert r.returncode == 0 and "NOT VERIFIED" in r.stdout and "stays armed" in r.stdout
    assert not (tmp_path / "systemctl.log").exists()
    r = playbook(tmp_path, "v.yml", pb, {"ssh_ca_host_fqdn": "x", "ssh_ca_unverified_keep": True}, env=env, path=f"{fb}:{PATH}")
    assert r.returncode == 0 and "NOT VERIFIED" in r.stdout
    assert "stop ssh-ca-revert.timer" in (tmp_path / "systemctl.log").read_text()


# ---------------------------------------------------------------- tasks/sshd.yml against a local fake node

SSHD_PLAY = """
- hosts: manderly
  gather_facts: false
  vars: {{ssh_ca_cert_needed: false, ssh_ca_cert_changed: {changed}}}
  tasks:
    - ansible.builtin.include_role: {{name: ssh_ca, tasks_from: sshd}}
"""


class FakeNode:
    """Everything sshd.yml touches lives under tmp: drop-in dir, backups, revert script, a fake systemctl and
    systemd-run that only log, and an `sshd` that is the real unprivileged sshd on a private config."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.pki = Pki(tmp)
        self.cfg = sshd_config(tmp, self.pki)
        self.dropin = tmp / "sshd_config.d" / "10-ssh-ca.conf"
        self.backup = tmp / "backups"
        self.log = tmp / "calls.log"
        self.me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        (tmp / "principals").mkdir(exist_ok=True)
        self.fb = fake_bin(
            tmp,
            systemctl=f'echo "systemctl $*" >> {self.log}\ncase "$1" in is-active) exit "${{ACTIVE_RC:-3}}";; esac\n',
            **{"systemd-run": f'echo "systemd-run $*" >> {self.log}\n[ -z "$SYSTEMD_RUN_FAIL" ] || exit 1\n',
               "sshd": f'exec /usr/sbin/sshd -f {self.cfg} "$@"\n'})

    def calls(self):
        return self.log.read_text() if self.log.exists() else ""

    def run(self, changed=False, env=None, **over):
        env_, _ = ansible_setup(self.tmp, hosts={"manderly": {"manderly": "127.0.0.1"}})
        env_.update(env or {})
        v = {**FAKE_VARS, **self.pki.paths(), "ssh_ca_dropin_path": str(self.dropin), "ssh_ca_backup_dir": str(self.backup),
             "ssh_ca_revert_script_path": str(self.tmp / "ssh-ca-revert.sh"), "ssh_ca_privsep_dir": str(self.tmp / "privsep"),
             "ssh_ca_owner": self.me, "ssh_ca_group": subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip(),
             "ssh_ca_unverified_keep": True, "ssh_ca_host_fqdn": self.pki.fqdn, **over}
        return playbook(self.tmp, "sshd.yml", SSHD_PLAY.format(changed=str(changed).lower()), v,
                        env=env_, path=f"{self.fb}:{PATH}")


def recap(r):
    return r.stdout + r.stderr


def last(lines, prefix):
    """Index of the last line starting with prefix (fails the test when there is none)."""
    hits = [i for i, c in enumerate(lines) if c.startswith(prefix)]
    assert hits, f"no {prefix!r} in {lines}"
    return hits[-1]


@needs_ansible
@needs_sshd
def test_sshd_first_enrollment_has_no_previous_dropin_to_back_up(tmp_path):
    n = FakeNode(tmp_path)
    assert not n.dropin.exists()
    r = n.run()
    assert r.returncode == 0, recap(r)
    text = n.dropin.read_text()
    assert f"HostCertificate {n.pki.host_cert}" in text and "TrustedUserCAKeys" in text
    assert not (n.backup / "10-ssh-ca.conf.prev").exists(), "nothing to back up on a first enrollment"
    calls = n.calls().splitlines()
    arm = [c for c in calls if c.startswith("systemd-run")]
    assert arm == [f"systemd-run --quiet --unit=ssh-ca-revert --on-active=5min {tmp_path}/ssh-ca-revert.sh"]
    # the order: armed, then reloaded, then the timer stopped
    idx = lambda prefix: next(i for i, c in enumerate(calls) if c.startswith(prefix))  # noqa: E731
    last_stop = max(i for i, c in enumerate(calls) if c.startswith("systemctl stop ssh-ca-revert.timer"))
    assert idx("systemd-run") < idx("systemctl reload ssh") < last_stop
    assert "NOT VERIFIED" in r.stdout


@needs_ansible
@needs_sshd
def test_sshd_rerun_with_an_unchanged_dropin_changes_nothing(tmp_path):
    n = FakeNode(tmp_path)
    assert n.run().returncode == 0
    before = n.dropin.read_text()
    n.log.unlink()
    r = n.run()
    assert r.returncode == 0 and "changed=0" in r.stdout, recap(r)
    assert n.dropin.read_text() == before
    assert n.calls() == "", "no timer armed, no reload"


@needs_ansible
@needs_sshd
def test_sshd_a_changed_dropin_is_backed_up_and_a_pending_revert_keeps_the_older_backup(tmp_path):
    n = FakeNode(tmp_path)
    n.dropin.write_text("# an older drop-in\n")
    r = n.run()
    assert r.returncode == 0, recap(r)
    assert (n.backup / "10-ssh-ca.conf.prev").read_text() == "# an older drop-in\n"
    # a revert still pending (is-active rc 0): the live file never passed a login, so the earlier backup stays
    n.dropin.write_text("# not yet verified\n")
    r = n.run(env={"ACTIVE_RC": "0"})
    assert r.returncode == 0, recap(r)
    assert (n.backup / "10-ssh-ca.conf.prev").read_text() == "# an older drop-in\n"


@needs_ansible
@needs_sshd
def test_sshd_a_new_host_certificate_alone_reloads_sshd(tmp_path):
    n = FakeNode(tmp_path)
    assert n.run().returncode == 0
    n.log.unlink()
    before = n.dropin.read_text()
    r = n.run(changed=True)   # the drop-in is as it should be, but hostcert.yml installed a new certificate
    assert r.returncode == 0, recap(r)
    lines = n.calls().splitlines()
    arm, reload_ = last(lines, "systemd-run --quiet --unit=ssh-ca-revert"), last(lines, "systemctl reload ssh")
    stops = [i for i, c in enumerate(lines) if c.startswith("systemctl stop ssh-ca-revert.timer")]
    assert stops[0] < arm < reload_ < stops[-1], lines   # the first stop clears an old timer; the last ends the guard
    assert n.dropin.read_text() == before
    # and with no change at all there is no reload (the test above would otherwise pass for any run)
    n.log.unlink()
    assert n.run(changed=False).returncode == 0 and n.calls() == ""


@needs_ansible
@needs_sshd
@pytest.mark.parametrize("previous", [None, "# the drop-in before\n"])
@pytest.mark.parametrize("breakage", ["rc", "certificate-on-stderr"])
def test_sshd_a_failing_sshd_t_puts_the_previous_state_back(tmp_path, previous, breakage):
    n = FakeNode(tmp_path)
    if previous is not None:
        n.dropin.write_text(previous)
    if breakage == "rc":   # an unknown keyword in the drop-in: sshd -t exits 255
        over = {"ssh_ca_principals_dir": str(tmp_path / "principals") + "\nNoSuchKeyword 1"}
    else:                  # sshd -t exits 0 and only says "certificate" on stderr: a user cert in the host slot
        over = {"ssh_ca_host_cert_path": str(tmp_path / "agent-cert.pub")}
    r = n.run(**over)
    out = recap(r)
    assert r.returncode != 0, out
    assert "the previous drop-in (and host certificate" in out and "was put back" in out, out
    assert "BEFORE the revert timer was armed" not in out
    if previous is None:
        assert not n.dropin.exists(), "no previous drop-in: the new one is removed"
    else:
        assert n.dropin.read_text() == previous
    lines = n.calls().splitlines()
    assert sum(c.startswith("systemctl reload ssh") for c in lines) == 1, "only the revert script's reload (the new one never loaded)"
    # the first stop only clears an old timer, before arming; the revert reloads, and only then is the timer stopped
    stops = [i for i, c in enumerate(lines) if c.startswith("systemctl stop ssh-ca-revert.timer")]
    arm, reload_ = last(lines, "systemd-run --quiet --unit=ssh-ca-revert"), last(lines, "systemctl reload ssh")
    assert len(stops) == 2 and stops[0] < arm < reload_ < stops[1], lines


@needs_ansible
@needs_sshd
def test_sshd_failure_before_the_timer_is_armed_does_not_claim_one(tmp_path):
    n = FakeNode(tmp_path)
    r = n.run(env={"SYSTEMD_RUN_FAIL": "1"})
    out = recap(r)
    assert r.returncode != 0
    assert "BEFORE the revert timer was armed" in out and "no revert timer exists" in out, out
    assert "undoes it within" not in out, "the message must not promise a timer that was never armed"
    assert not n.dropin.exists(), "nothing was written"
    assert "systemctl reload ssh" not in n.calls()


def other_host_cert(pki, name="newer"):
    """A second, different certificate for the node's host key (the one a failed run must put back)."""
    d = pki.tmp / name
    d.mkdir(exist_ok=True)
    shutil.copy(pki.tmp / "host_key.pub", d / "host_key.pub")
    subprocess.run(["ssh-keygen", "-q", "-s", str(pki.tmp / "host_ca"), "-I", name, "-z", "77", "-h",
                    "-n", f"{pki.fqdn},manderly,127.0.0.1", "-V", "+30d", str(d / "host_key.pub")], check=True)
    return d / "host_key-cert.pub"


def mark_unverified(n, previous_cert):
    """What hostcert.yml leaves after installing a new certificate over `previous_cert`."""
    n.backup.mkdir(exist_ok=True)
    shutil.copy(previous_cert, n.backup / "host-cert.prev")
    (n.backup / "host-cert.unverified").write_text("marker\n")


@needs_ansible
@needs_sshd
def test_sshd_a_never_verified_certificate_is_verified_again_and_a_failure_puts_the_old_one_back(tmp_path):
    """A cert-only change whose verification failed must not turn green on the next run (the cert is no longer due and
    the drop-in is unchanged): the marker forces the guarded block, and the rescue restores the previous certificate."""
    n = FakeNode(tmp_path)
    assert n.run().returncode == 0                     # drop-in in place, nothing pending
    new_cert = n.pki.host_cert.read_text()
    old_cert = other_host_cert(n.pki)
    mark_unverified(n, old_cert)
    n.log.unlink()
    # nothing changed in this run, but the marker is there: the guarded block runs, and verification (broken here) fails
    r = n.run(ssh_ca_unverified_keep=False, ssh_ca_verify_cert_path=str(tmp_path / "nonexistent-cert.pub"),
              ssh_ca_verify_key_path=str(tmp_path / "nonexistent"), ssh_ca_host_ca_pubkey=n.pki.host_ca_line)
    out = recap(r)
    assert r.returncode != 0 and "do not exist on the controller" in out, out
    lines = n.calls().splitlines()
    assert any(c.startswith("systemd-run") for c in lines), "the guard was armed again"
    assert n.pki.host_cert.read_text() == old_cert.read_text() != new_cert, "the previous host certificate is back"
    assert not (n.backup / "host-cert.unverified").exists()
    assert "the previous drop-in (and host certificate" in out


@needs_ansible
@needs_sshd
def test_sshd_a_verified_certificate_clears_the_marker(tmp_path):
    n = FakeNode(tmp_path)
    assert n.run().returncode == 0
    mark_unverified(n, other_host_cert(n.pki))
    r = n.run()                                        # verification skipped, unverified_keep: the operator keeps it
    assert r.returncode == 0, recap(r)
    assert not (n.backup / "host-cert.unverified").exists()
    n.log.unlink()
    r = n.run()
    assert r.returncode == 0 and "changed=0" in r.stdout and n.calls() == "", recap(r)


@needs_ansible
def test_revert_script_puts_an_unverified_host_certificate_back(tmp_path):
    calls = tmp_path / "calls"
    fb = fake_bin(tmp_path, sshd=f'echo sshd "$@" >> {calls}\n', systemctl=f'echo systemctl "$@" >> {calls}\n')
    conf, backup, cert = tmp_path / "10-ssh-ca.conf", tmp_path / "bk", tmp_path / "host-cert.pub"
    backup.mkdir()
    out = render(tmp_path, ssh_ca_dropin_path=str(conf), ssh_ca_backup_dir=str(backup), ssh_ca_host_cert_path=str(cert))
    script = out / "manderly" / "revert.sh"
    conf.write_text("new\n")
    cert.write_text("new cert\n")
    (backup / "host-cert.prev").write_text("old cert\n")
    # no marker: the certificate is a verified one and stays
    assert run(["sh", str(script)], path=f"{fb}:{os.environ['PATH']}").returncode == 0
    assert cert.read_text() == "new cert\n"
    (backup / "host-cert.unverified").write_text("m\n")
    assert run(["sh", str(script)], path=f"{fb}:{os.environ['PATH']}").returncode == 0
    assert cert.read_text() == "old cert\n" and not (backup / "host-cert.unverified").exists()


# ---------------------------------------------------------------- tasks/preflight.yml: the CA must be reachable

PREFLIGHT = """
- hosts: manderly
  gather_facts: false
  vars_files: ["{role}/defaults/main.yml"]
  tasks:
    - ansible.builtin.import_tasks: "{role}/tasks/preflight.yml"
"""


def preflight_run(tmp, port):
    env, _ = ansible_setup(tmp, hosts={"manderly": {"manderly": "127.0.0.1"}})
    env["SSH_CONNECTION"] = "127.0.0.1 40000 127.0.0.1 22"
    fb = fake_bin(tmp, journalctl="exit 0\n")
    (tmp / "host.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE host\n")
    (tmp / "ak").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHER k\n")
    v = {"ssh_ca_url": f"https://127.0.0.1:{port}", "ssh_ca_host_key_path": str(tmp / "host"),
         "ssh_ca_authorized_keys_path": str(tmp / "ak")}
    return playbook(tmp, "pre.yml", PREFLIGHT.format(role=ROLE), v, env=env, path=f"{fb}:{PATH}")


@needs_ansible
def test_preflight_passes_with_a_reachable_ca_and_refuses_an_unreachable_one(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    try:
        r = preflight_run(tmp_path, srv.getsockname()[1])
        assert r.returncode == 0 and "Preflight ok on manderly" in r.stdout, recap(r)
    finally:
        srv.close()
    port = free_port()   # nothing listens there
    r = preflight_run(tmp_path, port)
    out = recap(r)
    assert r.returncode != 0, out
    assert f"the CA at https://127.0.0.1:{port} is not reachable from the node" in out.replace("\n", " ").replace("  ", " "), out


# ---------------------------------------------------------------- tasks/step.yml: pinned tarball, step_ok after the install

STEP_PLAY = """
- hosts: manderly
  gather_facts: true
  gather_subset: [min]
  tasks:
    - ansible.builtin.include_role: {{name: ssh_ca, tasks_from: step}}
    - ansible.builtin.debug: {{msg: "RESULT step_ok={{{{ ssh_ca_step_ok }}}}"}}
"""

FAKE_STEP_BIN = """#!/bin/sh
case "$1 $2" in
  "version "*) echo "Smallstep CLI/0.31.0 (linux/amd64)";;
  "certificate fingerprint") [ -f "$3" ] || exit 1; echo %(fp)s;;
  "ca root") echo fake-root > "$3";;
esac
"""


def release_dir(tmp, bad_tarball=False, tamper_sums=False):
    """A file:// "release" of step 0.31.0 holding a fake step, for this machine's architecture and the other one."""
    import hashlib
    import tarfile
    rel = tmp / "release"
    rel.mkdir()
    pins, sums = {}, []
    for arch in ("amd64", "arm64"):
        src = tmp / f"pkg_{arch}" / "step_0.31.0" / "bin"
        src.mkdir(parents=True)
        (src / "step").write_text(FAKE_STEP_BIN % {"fp": "ab" * 32})
        (src / "step").chmod(0o755)
        name = f"step_linux_0.31.0_{arch}.tar.gz"
        with tarfile.open(rel / name, "w:gz") as t:
            t.add(tmp / f"pkg_{arch}" / "step_0.31.0", arcname="step_0.31.0")
        digest = hashlib.sha256((rel / name).read_bytes()).hexdigest()
        pins[arch] = digest
        sums.append(f"{('0' * 64) if tamper_sums else digest}  {name}")
    (rel / "checksums.txt").write_text("\n".join(sums) + "\n")
    if bad_tarball:   # the pin and checksums.txt agree, the tarball served is something else
        for arch in ("amd64", "arm64"):
            (rel / f"step_linux_0.31.0_{arch}.tar.gz").write_bytes(b"not the release")
    return rel, pins


def step_run(tmp, pins, rel, version_pins=None, **over):
    env, _ = ansible_setup(tmp)
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    v = {**FAKE_VARS, "ssh_ca_principals_for_nathan": real_principals(), "ssh_ca_owner": me,
         "ssh_ca_group": subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip(),
         "ssh_ca_step_base_url": f"file://{rel}", "ssh_ca_step_bin": str(tmp / "bin" / "step"),
         "ssh_ca_root_cert_path": str(tmp / "etc" / "step" / "root_ca.crt"), "ssh_ca_user_ca_path": str(tmp / "ssh_user_ca.pub"),
         "ssh_ca_principals_dir": str(tmp / "principals"),
         "ssh_ca_step_sha256": {"0.31.0": pins} if version_pins is None else version_pins, **over}
    (tmp / "bin").mkdir(exist_ok=True)
    pb = STEP_PLAY.format(role=ROLE)
    return playbook(tmp, "step.yml", pb, v, env=env)


@needs_ansible
def test_step_install_is_pinned_and_step_ok_is_true_afterwards(tmp_path):
    rel, pins = release_dir(tmp_path)
    r = step_run(tmp_path, pins, rel)
    assert r.returncode == 0, recap(r)
    assert "RESULT step_ok=True" in r.stdout, "step_ok is recomputed after the install"
    assert os.access(tmp_path / "bin" / "step", os.X_OK) and (tmp_path / "etc" / "step" / "root_ca.crt").exists()
    # nothing left to do on a second run: step is there, the root is the pinned one
    r = step_run(tmp_path, pins, rel)
    assert r.returncode == 0 and "changed=0" in r.stdout and "RESULT step_ok=True" in r.stdout, recap(r)


@needs_ansible
@pytest.mark.parametrize("case", ["wrong pin", "no pin for version", "no pin for arch", "checksums.txt differs from the pin",
                                  "tarball differs from the checksum"])
def test_step_install_refuses_what_is_not_pinned(tmp_path, case):
    rel, pins = release_dir(tmp_path, bad_tarball=(case == "tarball differs from the checksum"),
                            tamper_sums=(case == "checksums.txt differs from the pin"))
    vp = None
    if case == "wrong pin":
        vp = {"0.31.0": {a: "1" * 64 for a in pins}}
    elif case == "no pin for version":
        vp = {"0.30.0": pins}
    elif case == "no pin for arch":
        vp = {"0.31.0": {}}
    elif case == "tarball differs from the checksum":
        import hashlib
        pins = {a: hashlib.sha256(b"not the release").hexdigest() for a in pins}
        (rel / "checksums.txt").write_text("".join(f"{pins[a]}  step_linux_0.31.0_{a}.tar.gz\n" for a in pins))
    r = step_run(tmp_path, pins, rel, version_pins=vp)
    out = recap(r)
    assert r.returncode != 0 and not (tmp_path / "bin" / "step").exists(), out
    expect = {"wrong pin": "the pin in ssh_ca_step_sha256 is", "no pin for version": "has no pin for step",
              "no pin for arch": "has no pin for step", "checksums.txt differs from the pin": "the pin in ssh_ca_step_sha256 is",
              "tarball differs from the checksum": "checksum"}[case]
    assert expect in out, out


# ---------------------------------------------------------------- host certificate issuing (fake step, real ssh-keygen)

FAKE_STEP = r"""#!/bin/sh
echo "$@" >> "$FAKE_DIR/step.log"
case "$1 $2" in
  "ca root") cp "${FAKE_ROOT:-$FAKE_DIR/ca.pem}" "$3";;
  "ca token") echo TOKEN123;;
  "ssh certificate") echo "the role must not call step ssh certificate" >&2; exit 99;;
  "ssh needs-renewal") exit "$(cat "$FAKE_DIR/needs_rc")";;
esac
"""

HOSTCERT = """
- hosts: manderly
  gather_facts: false
  vars_files: ["{role}/defaults/main.yml"]
  vars: {{ssh_ca_step_ok: {step_ok}}}
  tasks:
    - ansible.builtin.import_tasks: "{role}/tasks/hostcert.yml"
    - ansible.builtin.debug: {{msg: "RESULT needed={{{{ ssh_ca_cert_needed }}}} changed={{{{ ssh_ca_cert_changed }}}}"}}
"""


class FakeCA:
    """An HTTPS server (self-signed, 127.0.0.1) that answers POST /1.0/ssh/sign the way step-ca does
    (SSHSignRequest: publicKey, ott, certType, keyID, principals -> {"crt": base64 wire-format certificate}),
    signing with a host CA key. It records every request body."""

    def __init__(self, tmp, host_ca):
        import http.server
        import ssl
        import threading
        self.requests, self.refuse, outer = [], None, self
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", str(tmp / "ca.key"), "-out", str(tmp / "ca.pem"), "-days", "2", "-subj", "/CN=fake-ca",
                        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"], check=True, capture_output=True)

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append({"path": self.path, "body": body})
                if self.path != "/1.0/ssh/sign":
                    return self.reply(404, {"message": "not found"})
                if outer.refuse:
                    return self.reply(403, {"status": 403, "message": outer.refuse})
                if body.get("ott") != "TOKEN123" or body.get("certType") != "host":
                    return self.reply(401, {"status": 401, "message": "unauthorized"})
                d = tmp / f"sign{len(outer.requests)}"
                d.mkdir()
                (d / "k.pub").write_text("ssh-ed25519 " + body["publicKey"] + "\n")
                subprocess.run(["ssh-keygen", "-q", "-s", str(host_ca), "-I", body["keyID"], "-h", "-n", ",".join(body["principals"]),
                                "-V", "+30d", str(d / "k.pub")], check=True)
                crt = (d / "k-cert.pub").read_text().split()[1]
                self.reply(201, {"crt": crt})

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp / "ca.pem", tmp / "ca.key")
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def hostcert_run(tmp, ca, needs_rc, step_ok=True, args=(), env_extra=None, **over):
    env, _ = ansible_setup(tmp)
    env["FAKE_DIR"] = str(tmp)
    env.update(env_extra or {})
    (tmp / "needs_rc").write_text(f"{needs_rc}\n")
    fb = tmp / "fakebin"
    fb.mkdir(exist_ok=True)
    (fb / "step").write_text(FAKE_STEP)
    (fb / "step").chmod(0o755)
    jwk = tmp / "ssh-hosts.json"
    if not jwk.exists():
        jwk.write_text("{}")
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    v = {**FAKE_VARS, "ssh_ca_url": ca.url, "ssh_ca_hosts_jwk_path": str(jwk), "ssh_ca_step_bin": str(fb / "step"),
         "ssh_ca_host_key_path": str(tmp / "host_key"), "ssh_ca_host_cert_path": str(tmp / "installed-cert.pub"),
         "ssh_ca_host_ca_pubkey": (tmp / "host_ca.pub").read_text().strip(), "ssh_ca_backup_dir": str(tmp / "backup"),
         "ssh_ca_owner": me, "ssh_ca_group": subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip(), **over}
    return playbook(tmp, "hc.yml", HOSTCERT.format(role=ROLE, step_ok=str(step_ok).lower()), v, args=args, env=env,
                    path=f"{fb}:{PATH}")


@pytest.fixture
def fake_ca(tmp_path):
    keygen(tmp_path / "host_key")
    keygen(tmp_path / "host_ca")
    ca = FakeCA(tmp_path, tmp_path / "host_ca")
    yield ca
    ca.close()


def cert_info(tmp):
    return run(["ssh-keygen", "-L", "-f", str(tmp / "installed-cert.pub")]).stdout


@needs_ansible
@needs_sshd
def test_hostcert_issue_skip_and_failure(tmp_path, fake_ca):
    ca = fake_ca
    # no certificate yet: issued through the CA's API, installed, step called as designed. -vvv shows every task's
    # result and arguments unless the task has no_log, so a token in the output means a missing no_log.
    r = hostcert_run(tmp_path, ca, needs_rc=1, args=["-vvv"])
    assert r.returncode == 0, recap(r)
    assert "needed=True changed=True" in r.stdout
    info = cert_info(tmp_path)
    assert "host certificate" in info
    princ = info.split("Principals:")[1].split("Critical")[0].split()
    assert princ == ["manderly.goldentooth.net", "10.4.0.22"], princ
    log = (tmp_path / "step.log").read_text()
    tok = [l for l in log.splitlines() if l.startswith("ca token")][0]
    assert "--ssh" in tok and "--host" in tok and "--issuer ssh-hosts" in tok and f"--key {tmp_path}/ssh-hosts.json" in tok
    assert "--principal=manderly.goldentooth.net" in tok and "--principal=10.4.0.22" in tok
    assert "--principal=manderly " not in tok + " "
    assert "--fingerprint " + "ab" * 32 in log
    # the token is never on a command line: step is never asked to redeem it, and it is in no argv we logged
    assert "--token" not in log and "ssh certificate" not in log and "TOKEN123" not in log
    assert "TOKEN123" not in r.stdout + r.stderr, "the token is never printed (even at -vvv)"
    assert "no_log" in r.stdout + r.stderr or "output has been hidden" in r.stdout + r.stderr
    # it reached the CA in the request body, with the shape of SSHSignRequest
    (req,) = ca.requests
    assert req["path"] == "/1.0/ssh/sign"
    b = req["body"]
    assert b["ott"] == "TOKEN123" and b["certType"] == "host" and b["keyID"] == "manderly.goldentooth.net"
    assert b["principals"] == ["manderly.goldentooth.net", "10.4.0.22"]
    assert b["publicKey"] == (tmp_path / "host_key.pub").read_text().split()[1]
    # a valid certificate with more than a third left: nothing is issued
    (tmp_path / "step.log").unlink()
    r = hostcert_run(tmp_path, ca, needs_rc=1)
    assert r.returncode == 0 and "needed=False" in r.stdout and "ca token" not in (tmp_path / "step.log").read_text()
    assert len(ca.requests) == 1
    # due (needs-renewal exit 0): reissued
    r = hostcert_run(tmp_path, ca, needs_rc=0)
    assert "needed=True changed=True" in r.stdout and len(ca.requests) == 2
    # step not installed/pinned (step_ok false): the due check cannot be answered, so it is reissued, not trusted
    r = hostcert_run(tmp_path, ca, needs_rc=1, step_ok=False)
    assert "needed=True changed=True" in r.stdout and len(ca.requests) == 3
    # needs-renewal exits 2 or 255: a failure, not an answer
    for rc in (2, 255):
        r = hostcert_run(tmp_path, ca, needs_rc=rc)
        assert r.returncode != 0, rc
    assert len(ca.requests) == 3
    # a certificate for another key is replaced even though it is "not due"
    keygen(tmp_path / "other_host_key")
    subprocess.run(["ssh-keygen", "-q", "-s", str(tmp_path / "host_ca"), "-I", "x", "-h", "-n", "manderly.goldentooth.net,10.4.0.22",
                    "-V", "+30d", str(tmp_path / "other_host_key.pub")], check=True)
    shutil.copy(tmp_path / "other_host_key-cert.pub", tmp_path / "installed-cert.pub")
    r = hostcert_run(tmp_path, ca, needs_rc=1)
    assert "needed=True changed=True" in r.stdout
    # missing JWK
    r = hostcert_run(tmp_path, ca, needs_rc=0, ssh_ca_hosts_jwk_path=str(tmp_path / "nope.json"))
    assert r.returncode != 0 and "does not exist on the controller" in r.stdout + r.stderr


@needs_ansible
@needs_sshd
def test_hostcert_is_reissued_when_the_signing_ca_is_not_the_configured_one(tmp_path, fake_ca):
    ca = fake_ca
    host_ca_line = (tmp_path / "host_ca.pub").read_text().strip()
    assert hostcert_run(tmp_path, ca, needs_rc=1, ssh_ca_host_ca_pubkey=host_ca_line).returncode == 0
    # same CA configured: left alone
    r = hostcert_run(tmp_path, ca, needs_rc=1, ssh_ca_host_ca_pubkey=host_ca_line)
    assert "needed=False" in r.stdout and len(ca.requests) == 1
    # a certificate signed by some other CA, valid, right key and names: reissued once the CA is configured
    keygen(tmp_path / "rogue_ca")
    subprocess.run(["ssh-keygen", "-q", "-s", str(tmp_path / "rogue_ca"), "-I", "x", "-h", "-n", "manderly.goldentooth.net,10.4.0.22",
                    "-V", "+30d", str(tmp_path / "host_key.pub")], check=True)
    shutil.copy(tmp_path / "host_key-cert.pub", tmp_path / "installed-cert.pub")
    # no CA configured while a certificate exists: the role cannot tell which CA signed it, so it refuses
    r = hostcert_run(tmp_path, ca, needs_rc=1, ssh_ca_host_ca_pubkey="")
    assert r.returncode != 0 and "ssh_ca_host_ca_pubkey is not set" in recap(r) and len(ca.requests) == 1
    r = hostcert_run(tmp_path, ca, needs_rc=1, ssh_ca_host_ca_pubkey=host_ca_line)
    assert "needed=True changed=True" in r.stdout and len(ca.requests) == 2
    fp = run(["ssh-keygen", "-lf", str(tmp_path / "host_ca.pub")]).stdout.split()[1]
    assert f"Signing CA: ED25519 {fp}" in cert_info(tmp_path)


@needs_ansible
@needs_sshd
def test_hostcert_ca_refusal_is_reported_without_the_token(tmp_path, fake_ca):
    fake_ca.refuse = "ip name \"10.4.0.22\" not allowed"
    r = hostcert_run(tmp_path, fake_ca, needs_rc=1, args=["-vvv"])
    out = recap(r)
    assert r.returncode != 0 and "did not sign (HTTP 403)" in out and "not allowed" in out
    assert "TOKEN123" not in out and not (tmp_path / "installed-cert.pub").exists()


@needs_ansible
@needs_sshd
def test_hostcert_never_prompts_for_an_encrypted_jwk(tmp_path, fake_ca):
    (tmp_path / "ssh-hosts.json").write_text(json.dumps({"protected": "eyJ", "encrypted_key": "x", "iv": "y", "ciphertext": "z", "tag": "t"}))
    r = hostcert_run(tmp_path, fake_ca, needs_rc=1)
    out = recap(r)
    assert r.returncode != 0 and "is encrypted" in out and "ssh_ca_hosts_jwk_password_file is not set" in out
    assert "ca token" not in ((tmp_path / "step.log").read_text() if (tmp_path / "step.log").exists() else "")
    assert not fake_ca.requests
    # a password file that is not there is as bad
    r = hostcert_run(tmp_path, fake_ca, needs_rc=1, ssh_ca_hosts_jwk_password_file=str(tmp_path / "pw"))
    assert r.returncode != 0 and "does not exist on the controller" in recap(r)
    # with the password file the token is made with --provisioner-password-file (a path, not the password)
    (tmp_path / "pw").write_text("hunter2\n")
    r = hostcert_run(tmp_path, fake_ca, needs_rc=1, ssh_ca_hosts_jwk_password_file=str(tmp_path / "pw"))
    assert r.returncode == 0, recap(r)
    tok = [l for l in (tmp_path / "step.log").read_text().splitlines() if l.startswith("ca token")][0]
    assert f"--provisioner-password-file {tmp_path}/pw" in tok and "hunter2" not in tok


# ---------------------------------------------------------------- the plain-key removal guard

@needs_ansible
@needs_sshd
def test_hostcert_keeps_the_replaced_certificate_and_marks_the_new_one_unverified(tmp_path, fake_ca):
    ca = fake_ca
    bk = tmp_path / "backup"
    assert hostcert_run(tmp_path, ca, needs_rc=1).returncode == 0
    first = (tmp_path / "installed-cert.pub").read_text()
    assert (bk / "host-cert.unverified").exists() and not (bk / "host-cert.prev").exists(), "nothing was replaced"
    (bk / "host-cert.unverified").unlink()      # a login verified it
    assert hostcert_run(tmp_path, ca, needs_rc=0).returncode == 0
    second = (tmp_path / "installed-cert.pub").read_text()
    assert second != first and (bk / "host-cert.prev").read_text() == first and (bk / "host-cert.unverified").exists()
    # the second was never verified: a third certificate must not push it over the last verified one
    assert hostcert_run(tmp_path, ca, needs_rc=0).returncode == 0
    assert (tmp_path / "installed-cert.pub").read_text() not in (first, second)
    assert (bk / "host-cert.prev").read_text() == first


@needs_ansible
@needs_sshd
def test_hostcert_trusts_only_the_root_it_fetched(tmp_path, fake_ca):
    """The uri call is pinned to the root from `step ca root`: a CA presenting any other certificate gets no token."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(tmp_path / "rogue.key"), "-out", str(tmp_path / "rogue.pem"), "-days", "2",
                    "-subj", "/CN=rogue", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    r = hostcert_run(tmp_path, fake_ca, needs_rc=1, env_extra={"FAKE_ROOT": str(tmp_path / "rogue.pem")})
    out = recap(r)
    assert r.returncode != 0 and "did not sign" in out and "CERTIFICATE_VERIFY_FAILED" in out, out
    assert not fake_ca.requests, "the TLS handshake failed: the request (and the token) never went out"
    assert not (tmp_path / "installed-cert.pub").exists()


def test_hostcert_signing_task_is_pinned_and_hides_secrets():
    """Static: what the dynamic tests cannot see. validate_certs stays on, ca_path is the fetched root, the token
    never goes on a command line, and the token and signing tasks have no_log."""
    text = (ROLE / "tasks" / "hostcert.yml").read_text()
    tasks = yaml.safe_load(text)
    flat = []

    def walk(items):
        for t in items:
            flat.append(t)
            for k in ("block", "rescue", "always"):
                walk(t.get(k, []))
    walk(tasks)
    (uri,) = [t for t in flat if "ansible.builtin.uri" in t]
    args = uri["ansible.builtin.uri"]
    assert args.get("validate_certs") is True, "TLS verification must not be switched off"
    assert str(args["ca_path"]).endswith("/root_ca.crt") and "ssh_ca_ctl_tmp" in str(args["ca_path"])
    assert args["url"].startswith("{{ ssh_ca_url") and "/1.0/ssh/sign" in args["url"]
    assert uri.get("no_log") is True and "ott" in args["body"]
    (token,) = [t for t in flat if t.get("register") == "ssh_ca_token"]
    assert token.get("no_log") is True
    for t in flat:
        assert "--token" not in json.dumps(t), t.get("name")
    assert "step ssh certificate" not in "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


GUARD = """
- hosts: pi5:pi4:k3s
  gather_facts: false
  serial: 1
  roles: [ssh_ca]
"""
PLAIN = key_line("ssh-ed25519", "plain", "old-plain")
KEEP = key_line("ssh-ed25519", "keep", "keep-me")
BREAK = key_line("sk-ssh-ed25519@openssh.com", "break", "break-glass", options="verify-required")
INV_HOSTS = ["manderly", "dalt", "jast"]  # as ansible_setup's inventory: pi5, pi4+k3s, k3s
CERT_AUTH = "publickey ssh-ed25519-cert-v01@openssh.com AAAAFAKE\n"   # what sshd's ExposeAuthInfo writes
PLAIN_AUTH = "publickey ssh-ed25519 AAAAFAKE\n"


def guard_run(tmp, collections, led, *, limit=None, play_hosts=None, ak_text=None, mode=0o600, auth=CERT_AUTH,
              per_host=None, down=(), **over):
    """per_host: {host: authorized_keys text}, one file per host (ssh_ca_removal_target differs per host).
    down: hosts reached through ssh to a closed port. auth: the SSH_USER_AUTH file content (None: no such variable)."""
    env, _ = ansible_setup(tmp, collections=collections)
    if auth is not None:
        (tmp / "user_auth").write_text(auth)
        env["SSH_USER_AUTH"] = str(tmp / "user_auth")
    if down:
        inv = yaml.safe_load((tmp / "inv.yml").read_text())
        for g in inv["all"]["children"].values():
            for h in down:
                if h in g["hosts"]:
                    g["hosts"][h].update(ansible_connection="ssh", ansible_host="127.0.0.1", ansible_port=free_port(),
                                         ansible_ssh_common_args="-o StrictHostKeyChecking=no -o ConnectTimeout=3")
        (tmp / "inv.yml").write_text(yaml.safe_dump(inv))
    ak = tmp / "authorized_keys"
    ak.write_text(f"{KEEP}\n{PLAIN}\n{BREAK}\n" if ak_text is None else ak_text)
    for h, text in (per_host or {}).items():
        (tmp / f"ak_{h}").write_text(text)
    ledger_path = tmp / "ledger.json"
    if led is not None:
        ledger_path.write_text(led if isinstance(led, str) else json.dumps(led))
        ledger_path.chmod(mode)
    v = {"ssh_ca_remove_plain_keys": True, "ssh_ca_plain_keys_to_remove": [PLAIN], "ssh_ca_breakglass_keys": [BREAK],
         "ssh_ca_proof_ledger": str(ledger_path),
         "ssh_ca_removal_target": f"{tmp}/ak_{{{{ inventory_hostname }}}}" if per_host else str(ak),
         "ssh_ca_remove_confirm_controller_cert": True,
         "ssh_ca_login_user": subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip(), **over}
    args = ["--tags", "ssh_ca_remove_plain_keys"] + (["--limit", limit] if limit else [])
    r = playbook(tmp, "guard.yml", GUARD.replace("pi5:pi4:k3s", play_hosts or "pi5:pi4:k3s"), v, args=args, env=env)
    return r, ak.read_text()


def fresh(hosts=INV_HOSTS, age=1, drill=1):
    return json.loads(ledger_at_now(hosts, age, drill))


def ledger_at_now(hosts, age, drill):
    now = datetime.now(timezone.utc)
    d = {"nodes": {h: {"cert_login_ok": (now - timedelta(days=age)).isoformat(), "serial": 7, "principal": "agent-rook"} for h in hosts},
         "ca_down_drill_hosts": list(INV_HOSTS)}
    if drill is not None:
        d["ca_down_drill"] = (now - timedelta(days=drill)).isoformat()
    return json.dumps(d)


@needs_ansible
def test_removal_allowed_when_everything_is_fresh(tmp_path, collections):
    r, ak = guard_run(tmp_path, collections, fresh())
    assert r.returncode == 0, r.stdout + r.stderr
    assert PLAIN.split()[1] not in ak and KEEP in ak and BREAK in ak, "only the listed key goes"
    assert "The ledger allows the removal" in r.stdout
    assert "Preflight" not in r.stdout, "the removal tag must not run the enrollment"


def _later(d, key, days):
    d["nodes"]["dalt"][key] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


REFUSALS = {
    "stale host": lambda d: d["nodes"]["jast"].update(cert_login_ok=(datetime.now(timezone.utc) - timedelta(days=8)).isoformat()),
    "missing host": lambda d: d["nodes"].pop("jast"),
    "no drill": lambda d: d.pop("ca_down_drill"),
    "stale drill": lambda d: d.update(ca_down_drill=(datetime.now(timezone.utc) - timedelta(days=30)).isoformat()),
    "future": lambda d: _later(d, "cert_login_ok", 3),
    "no serial": lambda d: d["nodes"]["jast"].pop("serial"),
    "string serial": lambda d: d["nodes"]["jast"].update(serial="7"),
    "non-agent principal": lambda d: d["nodes"]["jast"].update(principal="nathan"),
    "no principal": lambda d: d["nodes"]["jast"].pop("principal"),
    "drill missed a host": lambda d: d.update(ca_down_drill_hosts=["manderly", "dalt"]),
    "drill hosts missing": lambda d: d.pop("ca_down_drill_hosts"),
    "failed attempt": lambda d: d["nodes"].update(jast={"failed": "2026-12-23T00:00:00+00:00", "reason": "ssh failed"}),
}


@needs_ansible
@pytest.mark.parametrize("what", [*REFUSALS, "not json", "no nodes"])
def test_removal_refused(tmp_path, collections, what):
    d = fresh()
    led = d
    if what in REFUSALS:
        REFUSALS[what](d)
    elif what == "not json":
        led = "{nope"
    elif what == "no nodes":
        led = {"ca_down_drill": d["ca_down_drill"]}
    r, ak = guard_run(tmp_path, collections, led)
    assert r.returncode != 0
    assert "Plain keys are NOT removed" in r.stdout + r.stderr
    assert PLAIN in ak and KEEP in ak, "nothing was removed"


@needs_ansible
def test_removal_refused_when_the_ledger_cannot_be_read(tmp_path, collections):
    # no file: the read-error path, not the JSON-error one
    r, ak = guard_run(tmp_path, collections, None)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and PLAIN in ak
    assert "cannot read the proof ledger" in out and "no such file" in out and "not valid JSON" not in out
    # a file that is ours, 0000 (so the mode is fine) but cannot be opened: slurp itself fails
    (tmp_path / "x").mkdir()
    r, ak = guard_run(tmp_path / "x", collections, fresh(), mode=0o000)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and PLAIN in ak
    assert "cannot read the proof ledger" in out and "not valid JSON" not in out


@needs_ansible
@pytest.mark.parametrize("mode", [0o644, 0o660, 0o640, 0o606])
def test_removal_refused_for_a_ledger_others_can_touch(tmp_path, collections, mode):
    r, ak = guard_run(tmp_path, collections, fresh(), mode=mode)
    assert r.returncode != 0 and PLAIN in ak
    assert "must be 0600 or stricter" in r.stdout + r.stderr


@needs_ansible
def test_removal_refused_for_a_symlinked_ledger(tmp_path, collections):
    env, _ = ansible_setup(tmp_path, collections=collections)
    real = tmp_path / "real.json"
    real.write_text(json.dumps(fresh()))
    real.chmod(0o600)
    link = tmp_path / "ledger.json"
    link.symlink_to(real)
    ak = tmp_path / "authorized_keys"
    ak.write_text(f"{KEEP}\n{PLAIN}\n{BREAK}\n")
    v = {"ssh_ca_remove_plain_keys": True, "ssh_ca_plain_keys_to_remove": [PLAIN], "ssh_ca_breakglass_keys": [BREAK],
         "ssh_ca_proof_ledger": str(link), "ssh_ca_removal_target": str(ak), "ssh_ca_remove_confirm_controller_cert": True,
         "ssh_ca_login_user": subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()}
    r = playbook(tmp_path, "guard.yml", GUARD, v, args=["--tags", "ssh_ca_remove_plain_keys"], env=env)
    assert r.returncode != 0 and PLAIN in ak.read_text() and "not a regular file" in r.stdout + r.stderr


@needs_ansible
def test_removal_cannot_be_dodged_with_limit(tmp_path, collections):
    d = fresh(hosts=["manderly"])  # proven for the one limited host only
    r, ak = guard_run(tmp_path, collections, d, limit="manderly")
    assert r.returncode != 0 and PLAIN in ak
    assert "dalt: no entry" in r.stdout + r.stderr and "jast: no entry" in r.stdout + r.stderr
    r, ak = guard_run(tmp_path, collections, fresh(), limit="manderly")
    assert r.returncode == 0 and PLAIN.split()[1] not in ak


@needs_ansible
def test_removal_cannot_be_dodged_with_extra_vars(tmp_path, collections):
    """-e beats set_fact, so nothing the gate decides on may live in a variable. These are the names the role used to
    set (and similar ones): none of them changes the verdict. The ledger only covers manderly."""
    overrides = {"ssh_ca_proof_hosts": ["manderly"], "ssh_ca_ledger_problems": [], "ssh_ca_proof_ok": True,
                 "ssh_ca_proof_groups": ["pi5"], "ssh_ca_ledger_file_problems": [], "ssh_ca_unproven_play_hosts": []}
    r, ak = guard_run(tmp_path, collections, fresh(hosts=["manderly"]), **overrides)
    assert r.returncode != 0 and PLAIN in ak
    assert "dalt: no entry" in r.stdout + r.stderr and "jast: no entry" in r.stdout + r.stderr


@needs_ansible
@pytest.mark.parametrize("days", [3650, 31, 0, -1, "forever"])
def test_removal_refuses_an_unreasonable_proof_age_limit(tmp_path, collections, days):
    d = fresh()
    d["nodes"]["jast"]["cert_login_ok"] = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()   # stale
    r, ak = guard_run(tmp_path, collections, d, ssh_ca_proof_max_age_days=days)
    assert r.returncode != 0 and PLAIN in ak and "ssh_ca_proof_max_age_days" in r.stdout + r.stderr


@needs_ansible
def test_removal_refused_for_hosts_outside_the_proven_groups(tmp_path, collections):
    r, ak = guard_run(tmp_path, collections, fresh(), play_hosts="all")  # "stranger" is in no node group
    assert r.returncode != 0 and PLAIN in ak
    assert "stranger" in r.stdout + r.stderr and "not in pi5, pi4 or k3s" in r.stdout + r.stderr


@needs_ansible
def test_removal_needs_the_attestation_that_the_controller_uses_a_certificate(tmp_path, collections):
    for value in (False, None):
        r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_remove_confirm_controller_cert=value)
        assert r.returncode != 0 and PLAIN in ak
        assert "ssh_ca_remove_confirm_controller_cert" in r.stdout + r.stderr and "cuts Ansible off" in r.stdout + r.stderr
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_remove_confirm_controller_cert="no")
    assert r.returncode != 0 and PLAIN in ak


@needs_ansible
def test_removal_needs_a_breakglass_key_in_the_nodes_file(tmp_path, collections):
    # the variable is set, but the key never reached authorized_keys
    r, ak = guard_run(tmp_path, collections, fresh(), ak_text=f"{KEEP}\n{PLAIN}\n")
    assert r.returncode != 0 and PLAIN in ak
    assert "A break-glass key is in each node's authorized_keys" in r.stdout + r.stderr
    # only commented out
    r, ak = guard_run(tmp_path, collections, fresh(), ak_text=f"{KEEP}\n{PLAIN}\n# {BREAK}\n")
    assert r.returncode != 0 and PLAIN in ak
    # an unreadable target
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_removal_target=str(tmp_path / "nowhere"))
    assert r.returncode != 0 and PLAIN in ak and "A break-glass key is in each node" in r.stdout + r.stderr
    # one of two listed break-glass keys present is enough
    other = key_line("sk-ssh-ed25519@openssh.com", "brook", options="verify-required")
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_breakglass_keys=[other, BREAK])
    assert r.returncode == 0 and PLAIN.split()[1] not in ak and BREAK in ak


@needs_ansible
@pytest.mark.parametrize("options", ['from="10.0.0.0/8"', 'restrict,command="/bin/false"', "cert-authority", "no-touch-required"])
def test_a_restricted_copy_of_the_breakglass_key_is_not_a_way_back_in(tmp_path, collections, options):
    restricted = BREAK.replace("verify-required", options, 1)
    r, ak = guard_run(tmp_path, collections, fresh(), ak_text=f"{KEEP}\n{PLAIN}\n{restricted}\n")
    assert r.returncode != 0 and PLAIN in ak


@needs_ansible
def test_removal_needs_every_node_to_have_the_breakglass_key_before_any_loses_its_plain_key(tmp_path, collections):
    """site.yml runs the play with serial: 1. The third host lacks the break-glass key: nobody may lose anything."""
    has = f"{KEEP}\n{PLAIN}\n{BREAK}\n"
    lacks = f"{KEEP}\n{PLAIN}\n"
    files = {"manderly": has, "dalt": has, "jast": lacks}
    r, _ = guard_run(tmp_path, collections, fresh(), per_host=files)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "A break-glass key is in each node's authorized_keys" in out, out
    for h, text in files.items():
        assert (tmp_path / f"ak_{h}").read_text() == text, f"{h} was changed although the gate failed on another host"
    # with the key everywhere, every host loses exactly the plain key, host by host
    files["jast"] = has
    r, _ = guard_run(tmp_path, collections, fresh(), per_host=files)
    assert r.returncode == 0, r.stdout + r.stderr
    for h in files:
        text = (tmp_path / f"ak_{h}").read_text()
        assert PLAIN.split()[1] not in text and KEEP in text and BREAK in text, h


@needs_ansible
def test_removal_stops_before_any_removal_when_a_host_cannot_be_reached(tmp_path, collections):
    has = f"{KEEP}\n{PLAIN}\n{BREAK}\n"
    files = {"manderly": has, "dalt": has, "jast": has}
    r, _ = guard_run(tmp_path, collections, fresh(), per_host=files, down=("jast",))
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "UNREACHABLE" in out.upper(), out
    for h, text in files.items():
        assert (tmp_path / f"ak_{h}").read_text() == text, h


@needs_ansible
@pytest.mark.parametrize("auth", [None, PLAIN_AUTH, "", "publickey ssh-ed25519-cert-v01@openssh.com", "# publickey x-cert-v01@openssh.com AA\n"])
def test_removal_needs_ansibles_own_connection_to_use_a_certificate(tmp_path, collections, auth):
    r, ak = guard_run(tmp_path, collections, fresh(), auth=auth)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and PLAIN in ak, out
    assert "authenticated with a certificate" in out, out
    # one node whose connection is not certificate-authenticated is enough (here: all share the variable, so all)
    r, ak = guard_run(tmp_path, collections, fresh(), auth=f"{PLAIN_AUTH}{CERT_AUTH}")
    assert r.returncode == 0 and PLAIN.split()[1] not in ak, "a certificate line among others is what counts"


@needs_ansible
def test_removal_needs_the_var_and_a_way_back_in(tmp_path, collections):
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_remove_plain_keys=False)
    assert r.returncode == 0 and PLAIN in ak, "default: nothing is removed"
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_breakglass_keys=[])
    assert r.returncode != 0 and PLAIN in ak
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_breakglass_keys=[PLAIN])
    assert r.returncode != 0 and PLAIN in ak, "the same key may not be both removed and break-glass"
    r, ak = guard_run(tmp_path, collections, fresh(), ssh_ca_plain_keys_to_remove=[])
    assert r.returncode != 0 and PLAIN in ak


@needs_ansible
def test_breakglass_adds_and_never_removes(tmp_path, collections):
    env, _ = ansible_setup(tmp_path, collections=collections)
    ak = tmp_path / "authorized_keys"
    ak.write_text(f"{KEEP}\n{PLAIN}\n")
    pb = f"""
- hosts: manderly
  gather_facts: false
  vars_files: ["{ROLE}/defaults/main.yml"]
  tasks:
    - ansible.builtin.include_tasks: "{ROLE}/tasks/breakglass.yml"
"""
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    v = {"ssh_ca_breakglass_keys": [BREAK], "ssh_ca_login_user": me, "ssh_ca_authorized_keys_path": str(ak)}
    for _ in range(2):  # the second run changes nothing
        r = playbook(tmp_path, "bg.yml", pb, v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
    lines = ak.read_text().splitlines()
    assert KEEP in lines and PLAIN in lines, "no other key is removed"
    assert lines.count(BREAK) == 1, "the line is kept whole (verify-required included), once"
    assert "changed=0" in r.stdout


# ---------------------------------------------------------------- the whole playbook

EXTRA = ["-e", "ntfy_topic=x", "-e", "k3s_token=x"]


@needs_ansible
def test_site_syntax_check_and_task_listing():
    r = run(["ansible-playbook", "site.yml", "--syntax-check", *EXTRA], cwd=str(ANSIBLE))
    assert r.returncode == 0, r.stdout + r.stderr
    r = run(["ansible-playbook", "site.yml", "--tags", "ssh_ca", "--list-tasks", *EXTRA], cwd=str(ANSIBLE))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "ssh_ca : Preflight" in r.stdout and "ssh_ca : Sign the host certificate" in r.stdout
    assert "ssh_ca : Arm the revert timer (before anything is changed)" in r.stdout
    # the removal has its own tag and does not re-run the enrollment
    r = run(["ansible-playbook", "site.yml", "--tags", "ssh_ca_remove_plain_keys", "--list-tasks", *EXTRA], cwd=str(ANSIBLE))
    assert r.returncode == 0 and "Plain-key removal" in r.stdout and "Preflight" not in r.stdout, r.stdout + r.stderr
    r = run(["ansible-playbook", "site.yml", "--list-tasks", *EXTRA], cwd=str(ANSIBLE))
    assert r.returncode == 0 and "ssh_ca :" not in r.stdout, "a plain run must not include the ssh_ca play"
    r = run(["ansible-playbook", "site.yml", "--tags", "ssh_ca", "--list-hosts", *EXTRA], cwd=str(ANSIBLE))
    assert r.returncode == 0 and "hosts (7)" in r.stdout


@needs_ansible
def test_required_vars_have_no_default(tmp_path):
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    for name in FAKE_VARS:
        assert name not in defaults, name
    env, _ = ansible_setup(tmp_path)
    pb = f"""
- hosts: manderly
  gather_facts: false
  vars_files: ["{ROLE}/defaults/main.yml"]
  tasks:
    - ansible.builtin.import_tasks: "{ROLE}/tasks/assert_vars.yml"
"""
    # gather_facts is off, so the architecture assert fails after the variable asserts: the variable ones come first
    for missing in FAKE_VARS:
        v = {k: x for k, x in FAKE_VARS.items() if k != missing}
        r = playbook(tmp_path, "av.yml", pb, {**v, "ssh_ca_principals_for_nathan": real_principals()}, env=env)
        assert r.returncode != 0 and f"{missing} is required" in r.stdout + r.stderr
    r = playbook(tmp_path, "av.yml", pb, {**FAKE_VARS, "ssh_ca_url": "", "ssh_ca_principals_for_nathan": real_principals()}, env=env)
    assert "ssh_ca_url is required" in r.stdout + r.stderr
