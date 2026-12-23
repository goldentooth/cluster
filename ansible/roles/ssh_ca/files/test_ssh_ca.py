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


def ledger(hosts, age=1, drill=1, **extra):
    d = {"nodes": {h: {"cert_login_ok": iso(age), "serial": 1, "principal": "agent-rook"} for h in hosts}}
    if drill is not None:
        d["ca_down_drill"] = iso(drill)
    d.update(extra)
    return json.dumps(d)


HOSTS = ["dalt", "harlton", "jast", "manderly"]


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
    (tmp_path / "user_ca.pub").exists()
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


@pytest.fixture
def live_sshd(tmp_path):
    """sshd as this user on a loopback port with the role's drop-in; yields (pki, port)."""
    pki = Pki(tmp_path)
    cfg = sshd_config(tmp_path, pki)
    port = free_port()
    with open(cfg, "a") as f:
        f.write(f"Port {port}\nListenAddress 127.0.0.1\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
                f"AuthorizedKeysFile none\nLogLevel VERBOSE\n")
    install_dropin(tmp_path, pki)
    # principals for the login user: what the role would write for nathan, under this user's name
    me = os.environ.get("USER") or subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    (tmp_path / "principals" / me).write_text("agent-rook\n")
    log = open(tmp_path / "sshd.log", "w")
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(cfg)], stderr=log, stdout=log)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        p.kill()
        pytest.skip("could not start an unprivileged sshd: " + (tmp_path / "sshd.log").read_text()[-300:])
    yield pki, port, me
    p.send_signal(signal.SIGTERM)
    p.wait(5)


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
         "ssh_ca_host_ca_pubkey": host_ca or pki.host_ca_line, **over}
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
    # a plain key that is not a certificate is not accepted (no authorized_keys at all)
    r, calls = verify_run(tmp, pki, port, me, tmp / "nonexistent-cert.pub", tmp / "other_key")
    assert r.returncode != 0 and calls == ""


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


# ---------------------------------------------------------------- host certificate issuing (fake step, real ssh-keygen)

FAKE_STEP = r"""#!/bin/sh
echo "$@" >> "$FAKE_DIR/step.log"
case "$1 $2" in
  "ca root") echo fake-root > "$3";;
  "ca token") echo TOKEN123; for a in "$@"; do case "$a" in --principal=*) echo "${a#--principal=}" >> "$FAKE_DIR/principals.tmp";; esac; done
              mv "$FAKE_DIR/principals.tmp" "$FAKE_DIR/principals";;
  "ssh certificate") pub="$4"; names=$(paste -sd, "$FAKE_DIR/principals")
              ssh-keygen -q -s "$FAKE_DIR/host_ca" -I "$3" -h -n "$names" -V +30d "$pub"
              mv "${pub%.pub}-cert.pub" "${pub%.pub}-cert.pub.x" && mv "${pub%.pub}-cert.pub.x" "${pub%.pub}-cert.pub";;
  "ssh needs-renewal") exit "$(cat "$FAKE_DIR/needs_rc")";;
esac
"""

HOSTCERT = """
- hosts: manderly
  gather_facts: false
  vars_files: ["{role}/defaults/main.yml"]
  vars: {{ssh_ca_step_ok: true}}
  tasks:
    - ansible.builtin.import_tasks: "{role}/tasks/hostcert.yml"
    - ansible.builtin.debug: {{msg: "RESULT needed={{{{ ssh_ca_cert_needed }}}} changed={{{{ ssh_ca_cert_changed }}}}"}}
"""


def hostcert_run(tmp, needs_rc, **over):
    env, _ = ansible_setup(tmp)
    (tmp / "needs_rc").write_text(f"{needs_rc}\n")
    fb = tmp / "fakebin"
    fb.mkdir(exist_ok=True)
    (fb / "step").write_text(FAKE_STEP)
    (fb / "step").chmod(0o755)
    jwk = tmp / "ssh-hosts.json"
    jwk.write_text("{}")
    v = {**FAKE_VARS, "ssh_ca_hosts_jwk_path": str(jwk), "ssh_ca_step_bin": str(fb / "step"),
         "ssh_ca_host_key_path": str(tmp / "host_key"), "ssh_ca_host_cert_path": str(tmp / "installed-cert.pub"), **over}
    r = playbook(tmp, "hc.yml", HOSTCERT.format(role=ROLE), v, env=env, path=f"{fb}:{PATH}", )
    return r


@needs_ansible
@needs_sshd
def test_hostcert_issue_skip_and_failure(tmp_path):
    keygen(tmp_path / "host_key")
    keygen(tmp_path / "host_ca")
    (tmp_path / "fakedir").mkdir()
    env_fake = {"FAKE_DIR": str(tmp_path)}
    os.environ.update(env_fake)  # inherited by ansible-playbook and the fake step
    try:
        # no certificate yet: issued on the "controller", installed, step called as designed
        r = hostcert_run(tmp_path, needs_rc=1)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "needed=True changed=True" in r.stdout
        info = run(["ssh-keygen", "-L", "-f", str(tmp_path / "installed-cert.pub")]).stdout
        assert "host certificate" in info
        princ = info.split("Principals:")[1].split("Critical")[0].split()
        assert princ == ["manderly.goldentooth.net", "10.4.0.22"], princ
        log = (tmp_path / "step.log").read_text()
        tok = [l for l in log.splitlines() if l.startswith("ca token")][0]
        assert "--ssh" in tok and "--host" in tok and "--issuer ssh-hosts" in tok and f"--key {tmp_path}/ssh-hosts.json" in tok
        assert "--principal=manderly.goldentooth.net" in tok and "--principal=10.4.0.22" in tok
        assert "--principal=manderly " not in tok + " "
        assert "--fingerprint " + "ab" * 32 in log
        assert "TOKEN123" not in r.stdout + r.stderr, "the token is never printed"
        # a valid certificate with more than a third left: nothing is issued
        (tmp_path / "step.log").unlink()
        r = hostcert_run(tmp_path, needs_rc=1)
        assert r.returncode == 0 and "needed=False" in r.stdout and not (tmp_path / "step.log").read_text().count("ca token")
        # due (needs-renewal exit 0): reissued
        r = hostcert_run(tmp_path, needs_rc=0)
        assert "needed=True changed=True" in r.stdout
        # needs-renewal exits 2 or 255: a failure, not an answer
        for rc in (2, 255):
            r = hostcert_run(tmp_path, needs_rc=rc)
            assert r.returncode != 0, rc
        # a certificate for another key is replaced even though it is "not due"
        keygen(tmp_path / "other_host_key")
        subprocess.run(["ssh-keygen", "-q", "-s", str(tmp_path / "host_ca"), "-I", "x", "-h", "-n", "manderly.goldentooth.net,10.4.0.22",
                        "-V", "+30d", str(tmp_path / "other_host_key.pub")], check=True)
        shutil.copy(tmp_path / "other_host_key-cert.pub", tmp_path / "installed-cert.pub")
        r = hostcert_run(tmp_path, needs_rc=1)
        assert "needed=True changed=True" in r.stdout
        # missing JWK
        r = hostcert_run(tmp_path, needs_rc=0, ssh_ca_hosts_jwk_path=str(tmp_path / "nope.json"))
        assert r.returncode != 0 and "does not exist on the controller" in r.stdout + r.stderr
    finally:
        os.environ.pop("FAKE_DIR", None)


# ---------------------------------------------------------------- the plain-key removal guard

GUARD = """
- hosts: pi5:pi4:k3s
  gather_facts: false
  roles: [ssh_ca]
"""
PLAIN = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlainKeyPlainKeyPlainKeyPlainKeyPlainKeyPlainKey0 old-plain"
KEEP = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeepKeepKeepKeepKeepKeepKeepKeepKeepKeepKeepKeep1 keep-me"
BREAK = ("verify-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBreakBreakBreakBreakBreakBreakBreak"
         "BreakBreakAAAABHNzaDo= break-glass")
INV_HOSTS = ["manderly", "dalt", "jast"]  # as ansible_setup's inventory: pi5, pi4+k3s, k3s


def guard_run(tmp, collections, led, *, limit=None, **over):
    env, _ = ansible_setup(tmp, collections=collections)
    ak = tmp / "authorized_keys"
    ak.write_text(f"{KEEP}\n{PLAIN}\n")
    ledger_path = tmp / "ledger.json"
    if led is not None:
        ledger_path.write_text(led if isinstance(led, str) else json.dumps(led))
    v = {"ssh_ca_remove_plain_keys": True, "ssh_ca_plain_keys_to_remove": [PLAIN], "ssh_ca_breakglass_keys": [BREAK],
         "ssh_ca_proof_ledger": str(ledger_path), "ssh_ca_removal_target": str(ak),
         "ssh_ca_login_user": subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip(), **over}
    args = ["--tags", "ssh_ca_remove_plain_keys"] + (["--limit", limit] if limit else [])
    r = playbook(tmp, "guard.yml", GUARD, v, args=args, env=env)
    return r, ak.read_text()


def fresh(hosts=INV_HOSTS, age=1, drill=1):
    return json.loads(ledger_at_now(hosts, age, drill))


def ledger_at_now(hosts, age, drill):
    now = datetime.now(timezone.utc)
    d = {"nodes": {h: {"cert_login_ok": (now - timedelta(days=age)).isoformat(), "serial": 7, "principal": "agent-rook"} for h in hosts}}
    if drill is not None:
        d["ca_down_drill"] = (now - timedelta(days=drill)).isoformat()
    return json.dumps(d)


@needs_ansible
def test_removal_allowed_when_everything_is_fresh(tmp_path, collections):
    r, ak = guard_run(tmp_path, collections, fresh())
    assert r.returncode == 0, r.stdout + r.stderr
    assert PLAIN.split()[1] not in ak and KEEP in ak, "only the listed key goes"
    assert "Proof ledger ok" in r.stdout
    assert "Preflight" not in r.stdout, "the removal tag must not run the enrollment"


@needs_ansible
@pytest.mark.parametrize("what", ["stale host", "missing host", "no drill", "stale drill", "not json", "no nodes", "no file", "future"])
def test_removal_refused(tmp_path, collections, what):
    d = fresh()
    led = d
    if what == "stale host":
        d["nodes"]["jast"]["cert_login_ok"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    elif what == "missing host":
        del d["nodes"]["jast"]
    elif what == "no drill":
        del d["ca_down_drill"]
    elif what == "stale drill":
        d["ca_down_drill"] = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    elif what == "not json":
        led = "{nope"
    elif what == "no nodes":
        led = {"ca_down_drill": d["ca_down_drill"]}
    elif what == "no file":
        led = None
    elif what == "future":
        d["nodes"]["dalt"]["cert_login_ok"] = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
    r, ak = guard_run(tmp_path, collections, led)
    assert r.returncode != 0
    assert "Plain keys are NOT removed" in r.stdout + r.stderr
    assert PLAIN in ak and KEEP in ak, "nothing was removed"


@needs_ansible
def test_removal_cannot_be_dodged_with_limit(tmp_path, collections):
    d = fresh(hosts=["manderly"])  # proven for the one limited host only
    r, ak = guard_run(tmp_path, collections, d, limit="manderly")
    assert r.returncode != 0 and PLAIN in ak
    assert "dalt: no entry" in r.stdout + r.stderr and "jast: no entry" in r.stdout + r.stderr
    r, ak = guard_run(tmp_path, collections, fresh(), limit="manderly")
    assert r.returncode == 0 and PLAIN.split()[1] not in ak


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
