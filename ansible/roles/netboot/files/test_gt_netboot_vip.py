import importlib.machinery, importlib.util, os
L = importlib.machinery.SourceFileLoader("v", os.path.join(os.path.dirname(__file__), "gt-netboot-vip.py"))
sp = importlib.util.spec_from_loader("v", L); V = importlib.util.module_from_spec(sp); L.exec_module(V)


def test_primary_holds_when_healthy_only():
    assert V.decide("primary", True, True, 0)
    assert not V.decide("primary", False, True, 0)


def test_backup_waits_for_misses_and_own_health():
    assert not V.decide("backup", True, True, 0)
    assert not V.decide("backup", True, False, V.FAILS - 1)
    assert V.decide("backup", True, False, V.FAILS)
    assert not V.decide("backup", False, False, 99)


def test_services_ok_needs_every_unit(monkeypatch):
    calls = []
    def fake(*a):
        calls.append(a[-1])
        class R: returncode = 0 if a[-1] == "gt-netboot-tftp" else 3
        return R()
    monkeypatch.setattr(V, "sh", fake)
    assert not V.services_ok() and set(calls) == {"gt-netboot-tftp", "gt-netboot-http"}
