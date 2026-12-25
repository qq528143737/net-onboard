"""设备发现：ARP 缓存 + ICMP + 端口探测，尽量少发包、少误报。

三路信号合并去重：
  1) 本机 ARP 缓存（零额外流量，能拿到 MAC——纳管的去重主键）
  2) ICMP（判断主机存活）
  3) TCP 22/23/161 探测（判断是不是可管理网络设备，22 顺便读 SSH banner）
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterable, List, Optional

MAC_RE = re.compile(r"([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})")


def arp_table() -> Dict[str, str]:
    """返回 {mac: ip}。Windows/Linux 都用 arp -a，按 MAC 正则抓，绕开本地化输出。"""
    out: Dict[str, str] = {}
    try:
        raw = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=15,
            encoding="utf-8", errors="ignore",
        ).stdout
    except Exception:
        return out
    for line in raw.splitlines():
        m = MAC_RE.search(line)
        if not m:
            continue
        for tok in line.replace("\t", " ").split():
            try:
                addr = ipaddress.IPv4Address(tok)
            except ValueError:
                continue
            # 跳过组播/广播地址，它们不是真实设备
            if addr.is_multicast or str(addr).startswith("255."):
                break
            mac = m.group(1).replace("-", ":").lower()
            if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                break
            if mac.startswith("01:00:5e") or mac.startswith("33:33"):
                break  # IPv4/IPv6 组播 MAC
            out.setdefault(mac, tok)
            break
    return out


def icmp_alive(ip: str, timeout_ms: int = 300) -> bool:
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=3,
                           encoding="utf-8", errors="ignore")
        return r.returncode == 0
    except Exception:
        return False


def read_banner(sock: socket.socket) -> str:
    """SSH 服务握手前会主动发 'SSH-2.0-xxxx'，不登录也能读到，用于辅助识别。"""
    try:
        sock.settimeout(1.2)
        data = sock.recv(255)
        return data.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def tcp_probe(ip: str, ports: Iterable[int], timeout: float = 0.6) -> Dict[int, str]:
    """返回 {开放端口: banner}。"""
    open_ports: Dict[int, str] = {}
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, port)) == 0:
                banner = read_banner(s) if port == 22 else ""
                open_ports[port] = banner
        except Exception:
            pass
        finally:
            s.close()
    return open_ports


def _probe_one(ip: str, cfg: dict, mac: Optional[str]) -> Optional[dict]:
    if cfg.get("icmp", True) and not icmp_alive(ip):
        # ICMP 不通也继续做 TCP 探测：部分设备禁 ping 但开了管理端口
        pass
    mgmt_ports = [int(p) for p in cfg.get("ports", [22, 23, 161])]
    all_ports = mgmt_ports + [int(p) for p in cfg.get("extra_ports", [])]
    found = tcp_probe(ip, all_ports, float(cfg.get("timeout", 0.6)))
    if not found:
        return None
    open_mgmt = sorted(p for p in found if p in mgmt_ports)
    return {
        "ip": ip,
        "mac": mac or "",
        "open_ports": sorted(found.keys()),
        "mgmt_ports": open_mgmt,
        # 只有 Web 端口、没有 SSH/Telnet/SNMP：可能是家用路由或打印机，优先级排在后面
        "web_only": not open_mgmt,
        "ssh_banner": found.get(22, ""),
    }


def scan(subnets: List[ipaddress.IPv4Network], cfg: dict,
         skip_ips: Optional[set] = None) -> List[dict]:
    skip = set(skip_ips or set())
    skip |= {"0.0.0.0", "255.255.255.255"}

    mac_by_ip: Dict[str, str] = {ip: mac for mac, ip in arp_table().items()}

    targets: List[str] = []
    budget = int(cfg.get("max_hosts", 1024))
    for net in subnets:
        for host in net.hosts():
            ip = str(host)
            if ip in skip or ip.endswith(".255"):
                continue
            targets.append(ip)
            if len(targets) >= budget:
                break
        if len(targets) >= budget:
            break

    results: List[dict] = []
    workers = max(1, int(cfg.get("workers", 64)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_probe_one, ip, cfg, mac_by_ip.get(ip)): ip for ip in targets
        }
        for fut in as_completed(futures):
            try:
                item = fut.result()
            except Exception:
                continue
            if item:
                results.append(item)

    results.sort(key=lambda d: (d.get("web_only", False),
                                tuple(int(x) for x in d["ip"].split("."))))
    return results
