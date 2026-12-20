import subprocess
import sys
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest

from netra.tools.passive import interfaces, route

HEADER = b"Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
DEFAULT = b"eth0 00000000 00000000 0001 0 0 0 00000000 0 0 0\n"


def test_only_aggregate_active_non_loopback_counters(monkeypatch: pytest.MonkeyPatch) -> None:
    up = SimpleNamespace(isup=True, flags="up,running")
    down = SimpleNamespace(isup=False, flags="")
    loopback = SimpleNamespace(isup=True, flags="up,loopback,running")
    stats = {"lo": up, "lo0": up, "custom": loopback, "en0": up, "en1": down, "tun1": up}
    counters = Mock(
        return_value={
            "en0": SimpleNamespace(bytes_sent=42, bytes_recv=12),
            "en1": SimpleNamespace(bytes_sent=10, bytes_recv=10),
            "tun1": SimpleNamespace(bytes_sent=17, bytes_recv=14),
        }
    )
    monkeypatch.setattr(psutil, "net_if_stats", lambda: stats)
    monkeypatch.setattr(psutil, "net_io_counters", counters)
    assert interfaces().model_dump(exclude_none=True) == {
        "interfaces_total": 3,
        "interfaces_up": 2,
        "bytes_sent": 59,
        "bytes_received": 26,
    }
    counters.assert_called_once_with(pernic=True, nowrap=False)


def test_interface_errors_do_not_fabricate_data(monkeypatch: pytest.MonkeyPatch) -> None:
    stats = {"en0": SimpleNamespace(isup=True, flags="up")}
    monkeypatch.setattr(psutil, "net_if_stats", lambda: stats)
    monkeypatch.setattr(psutil, "net_io_counters", Mock(return_value={}))
    with pytest.raises(OSError):
        interfaces()
    stats.clear()
    with pytest.raises(OSError):
        interfaces()
    monkeypatch.setattr(psutil, "net_if_stats", Mock(side_effect=psutil.AccessDenied()))
    with pytest.raises(OSError):
        interfaces()


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (HEADER, False),
        (HEADER + DEFAULT, True),
        (HEADER + DEFAULT.replace(b" 0001 ", b" 0201 "), False),
        (HEADER + DEFAULT.replace(b" 0001 ", b" 0000 "), False),
        (HEADER + DEFAULT.replace(b"00000000 0 0 0", b"00FFFFFF 0 0 0"), False),
        (HEADER + DEFAULT.replace(b"eth0", b"*"), False),
        (b"", None),
        (HEADER + b"damaged\n", None),
        (HEADER + DEFAULT * 1500, None),
    ],
)
def test_linux_default(data: bytes, expected: bool | None, monkeypatch: pytest.MonkeyPatch) -> None:
    def read(path: Path, mode: str) -> BytesIO:
        assert str(path) == "/proc/net/route" and mode == "rb"
        return BytesIO(data)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Path, "open", read)
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=AssertionError))
    if expected is None:
        with pytest.raises(OSError):
            route()
    else:
        assert route().model_dump(exclude_none=True) == {"default_route": expected}


@pytest.mark.parametrize(
    ("out", "err", "expected"),
    [
        (b"destination: default\ninterface: en0\nflags: <UP,GATEWAY,DONE>\n", b"", True),
        (b"destination: 0.0.0.0\nmask: default\nflags: <UP,REJECT>", b"", False),
        (b"", b"route: writing to routing socket: not in table\n", False),
        (b"", b"route: permission denied", None),
        (b"destination: default", b"", None),
        (b"x" * 8193, b"", None),
    ],
)
def test_mac_default(
    out: bytes, err: bytes, expected: bool | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr=err))
    monkeypatch.setattr(subprocess, "run", runner)
    if expected is None:
        with pytest.raises(OSError):
            route()
    else:
        assert route().model_dump(exclude_none=True) == {"default_route": expected}
    runner.assert_called_once_with(
        ("/sbin/route", "-n", "get", "-inet", "default"),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        shell=False,
        env={"LC_ALL": "C"},
        timeout=2,
        check=False,
    )


def test_mac_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=subprocess.TimeoutExpired("route", 2)))
    with pytest.raises(OSError):
        route()
