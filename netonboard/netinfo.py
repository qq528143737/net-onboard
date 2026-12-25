"""本机网络环境探测：拿到"我在哪个网段"，作为默认发现范围。

优先用 psutil 直接枚举网卡（无子进程、无本地化解析问题）；
psutil 缺失时退回到 PowerShell / ip 命令。
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
from typing import List, Tuple

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

Network = Tuple[str, str, int, ipaddress.IPv4Network]  # (ifname, ip, prefix, network)


def _run(cmd: List[str]) -> str:
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=20,
        encoding="utf-8", errors="ignore",
    ).stdout


def _valid(ip: str) -> bool:
    if not ip or ip.startswith("127.") or ip.startswith("169.254."):
        return False
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return True


def local_networks() -> List[Network]:
    """返回本机所有活动 IPv4 网卡：(网卡名, IP, 前缀长度, 网段)。"""
    out: List[Network] = []

    if psutil is not None:
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            st = stats.get(name)
            if st is not None and not st.isup:
                continue
            for a in addrs:
                if a.family != socket.AF_INET:
                    continue
                if not _valid(a.address) or not a.netmask:
                    continue
                try:
                    net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                except ValueError:
                    continue
                out.append((name, a.address, net.prefixlen, net))
    elif os.name == "nt":
        ps = ("Get-NetIPAddress -AddressFamily IPv4 | "
              "Select-Object IPAddress,PrefixLength,InterfaceAlias | ConvertTo-Json -Compress")
        try:
            raw = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
            data = json.loads(raw) if raw.strip() else []
        except Exception:
            data = []
        if isinstance(data, dict):
            data = [data]
        for d in data:
            ip, pl = d.get("IPAddress"), d.get("PrefixLength")
            if not _valid(ip or "") or pl is None:
                continue
            net = ipaddress.ip_network(f"{ip}/{int(pl)}", strict=False)
            out.append((d.get("InterfaceAlias") or "-", ip, int(pl), net))
    else:
        try:
            for item in json.loads(_run(["ip", "-4", "-j", "addr"])):
                for a in item.get("addr_info", []):
                    ip, pl = a.get("local", ""), int(a.get("prefixlen", 24))
                    if not _valid(ip):
                        continue
                    net = ipaddress.ip_network(f"{ip}/{pl}", strict=False)
                    out.append((item.get("ifname", "-"), ip, pl, net))
        except Exception:
            pass

    # 同一网段挂在多块网卡上时只保留一条
    seen, uniq = set(), []
    for item in out:
        if item[3] in seen:
            continue
        seen.add(item[3])
        uniq.append(item)
    return uniq


def default_gateway() -> str:
    if psutil is not None and os.name == "nt":
        try:
            raw = _run([
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                "Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ])
            if raw.strip():
                return raw.strip().splitlines()[0]
        except Exception:
            pass
    if os.name != "nt":
        try:
            for tok in _run(["ip", "-4", "route", "show", "default"]).split():
                try:
                    ipaddress.IPv4Address(tok)
                    return tok
                except ValueError:
                    continue
        except Exception:
            pass
    return ""


def resolve_subnets(spec: List[str]) -> List[ipaddress.IPv4Network]:
    """把配置里的 subnets 解析成网段对象，'auto' 表示取本机网段。"""
    nets: List[ipaddress.IPv4Network] = []
    for item in spec:
        if str(item).lower() == "auto":
            for _, _, _, net in local_networks():
                if net.version == 4 and net not in nets:
                    nets.append(net)
        else:
            try:
                net = ipaddress.ip_network(str(item), strict=False)
                if net.version == 4 and net not in nets:
                    nets.append(net)
            except ValueError:
                continue
    return nets


def self_ips() -> set:
    return {ip for _, ip, _, _ in local_networks()}
