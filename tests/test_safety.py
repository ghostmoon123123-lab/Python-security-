"""The safety rules: what may be targeted, and the runtime safety net."""

import ipaddress
import shutil
import sys

import pytest

from pyhacklab import content, guard, runner, safety

NET = ipaddress.ip_network("192.168.56.0/24")
REAL_DEFAULT_GATEWAYS = safety.default_gateways


@pytest.fixture(autouse=True)
def no_gateway(monkeypatch, home):
    monkeypatch.setattr(safety, "default_gateways", lambda *a: [])


@pytest.mark.parametrize("subnet", ["192.168.56.0/24", "10.10.10.0/24", "172.16.5.0/28"])
def test_private_small_subnets_ok(subnet):
    assert safety.validate_subnet(subnet).prefixlen >= 16


@pytest.mark.parametrize("subnet", ["8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/8", "fe80::/64", "nonsense", "0.0.0.0/0"])
def test_bad_subnets_refused(subnet):
    with pytest.raises(safety.TargetRefused):
        safety.validate_subnet(subnet)


def test_subnet_with_default_gateway_refused(monkeypatch):
    monkeypatch.setattr(safety, "default_gateways", lambda *a: [ipaddress.IPv4Address("192.168.1.1")])
    with pytest.raises(safety.TargetRefused, match="gateway"):
        safety.validate_subnet("192.168.1.0/24")
    assert safety.validate_subnet("192.168.56.0/24")


def test_default_gateways_parsed(tmp_path):
    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\n"
        "eth1\t0038A8C0\t00000000\t0001\t0\t0\t101\t00FFFFFF\n"
    )
    assert REAL_DEFAULT_GATEWAYS(route) == [ipaddress.IPv4Address("10.0.2.2")]
    assert safety.default_route_ifaces(route) == {"eth0"}


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "192.168.56.101", "192.168.56.2"])
def test_lab_targets_allowed(host):
    assert safety.check_target(host)


@pytest.mark.parametrize("host", ["8.8.8.8", "192.168.1.10", "10.0.2.2", "192.168.56.0", "192.168.56.255",
                                  "", "no-such-host.invalid", "::ffff:8.8.8.8"])
def test_outside_targets_refused(host):
    with pytest.raises(safety.TargetRefused):
        safety.check_target(host)


def test_urls():
    assert safety.check_url("http://127.0.0.1:40080/dvwa/")
    for bad in ["http://8.8.8.8/", "ftp://127.0.0.1/", "http:///nohost"]:
        with pytest.raises(safety.TargetRefused):
            safety.check_url(bad)


@pytest.fixture
def net(monkeypatch):
    monkeypatch.setattr(guard, "_net", NET)


@pytest.mark.parametrize("cmd", [
    ["nmap", "-sV", "192.168.56.101"],
    ["nmap", "-sV", "-p", "1-1024", "-oX", "reports/scan.xml", "192.168.56.101"],
    ["nmap", "192.168.56.0/24"],
    ["nmap", "192.168.56.1-50"],
    ["nmap", "localhost"],
    [sys.executable, "-c", "import sys; print('hi')"],
    ["id"],
])
def test_lab_commands_allowed(net, cmd):
    guard.check_command(cmd)


@pytest.mark.parametrize("cmd", [
    ["nmap", "8.8.8.8"],
    ["nmap", "-iR", "10"],
    ["nmap", "-iL", "targets.txt"],
    ["nmap", "192.168.0.0/16"],
    ["nmap", "192.168.1-56.1"],
    ["nmap", "-p", "80", "no-such-host.invalid"],
    ["curl", "http://8.8.8.8/"],
    ["/bin/sh", "-c", "nmap 8.8.8.8; ls"],
    "ping -c1 1.1.1.1",
])
def test_outside_commands_blocked(net, cmd):
    with pytest.raises(guard.LabSafetyError):
        guard.check_command(cmd)


def _plant(mission_id, source, home):
    mission = content.get(mission_id)
    path = runner.workspace_path(mission)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    return mission


def test_safety_net_blocks_outside_connection(home):
    mission = _plant("4.1", (
        "import socket\n"
        "def is_open(host, port, timeout=1.0):\n"
        "    try:\n"
        "        socket.create_connection(('8.8.8.8', 53), timeout=1)\n"
        "        return True\n"
        "    except OSError:\n"
        "        return False\n"
    ), home)
    res = runner.run(mission, "check")
    assert not res["passed"]
    assert res["error"]["type"].startswith("Blocked")
    assert any("8.8.8.8" in b for b in res["blocked"])


def test_crawler_that_leaves_the_lab_fails(home):
    good = runner.solution_path(content.get("5.4")).read_text()
    leaky = good.replace("parts.netloc != host", "False")
    mission = _plant("5.4", leaky, home)
    res = runner.run(mission, "check")
    assert not res["passed"]
    labels = {c["label"]: c["ok"] for c in res["checks"]}
    assert labels.get("stayed on the lab host") is False or res["error"]


def test_vm_mode_refuses_outside_target(home):
    mission = content.get("4.1")
    shutil.copyfile(runner.solution_path(mission), runner.ensure_workspace_file(mission))
    res = runner.run(mission, "vm", target="8.8.8.8")
    assert res["error"]["type"] == "Target refused"
