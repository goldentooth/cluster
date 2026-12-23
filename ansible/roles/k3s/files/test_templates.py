"""Template contract tests (need jinja2: `uv run --with pytest --with jinja2 pytest`)."""
import pathlib
import pytest

jinja2 = pytest.importorskip("jinja2")
T = pathlib.Path(__file__).resolve().parent.parent / "templates"


def render(name, **kw):
    t = jinja2.Template((T / name).read_text(), trim_blocks=True, keep_trailing_newline=True)
    return t.render(**kw)


UNIT = dict(k3s_role="server", k3s_version="v1.36.8+k3s1")


def test_default_data_dir_has_no_mount_requirement():
    assert "RequiresMountsFor" not in render("k3s.service.j2", k3s_data_dir="/var/lib/rancher/k3s", **UNIT)


def test_custom_data_dir_requires_its_mount():
    out = render("k3s.service.j2", k3s_data_dir="/var/lib/longhorn/k3s", **UNIT)
    assert "RequiresMountsFor=/var/lib/longhorn/k3s\n" in out
    # inside [Unit], before [Service]
    assert out.index("RequiresMountsFor") < out.index("[Service]")


def test_agent_config_has_server_and_no_cluster_init():
    out = render("config.yaml.j2", k3s_role="agent", k3s_data_dir="/var/lib/rancher/k3s", inventory_hostname="karstark",
                 ansible_host="10.4.0.20", k3s_api_vip="10.4.0.6", k3s_api_name="k3s.example", k3s_cluster_init=False,
                 k3s_disable=["servicelb"])
    assert "server: https://10.4.0.6:6443" in out
    assert "cluster-init" not in out and "tls-san" not in out and "secrets-encryption" not in out
    assert "node-name: karstark" in out and "token-file: /etc/rancher/k3s/token" in out
