"""设备指纹识别：判断"这台是什么厂商、什么型号、什么系统版本"。

三级 fallback（可靠性从高到低）：
  L1  SNMP sysObjectID  —— 最准，不用登录，能定到厂商（部分能定型号）
  L2  SSH banner / sysDescr 文本特征 —— 不用登录，能定厂商+型号+版本
  L3  netmiko SSHDetect —— 需要账号，登录后按回显特征比对（最后兜底）
"""
from __future__ import annotations

import json
import os
import re
from typing import Dict, Optional, Tuple

from . import snmp

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data", "oid_vendors.json")


def load_oid_map(path: str = _DATA) -> Dict[str, dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        return {k: v for k, v in raw.items() if not k.startswith("_")}
    except Exception:
        return {}


OID_MAP = load_oid_map()

# SSH banner / sysDescr 关键词 -> 厂商
BANNER_RULES = [
    ("huawei_vrpv8", ["vrpv8", "vrp (r) software, version 8", "ce系列", "cloudengine"]),
    ("huawei", ["huaweissh", "huawei", "versatile routing platform", "vrp (r)"]),
    ("hp_comware", ["comware", "new h3c", "h3c"]),
    ("ruijie_os", ["ruijie", "r g o s", "rgos"]),
    ("cisco_ios", ["cisco", "ios software", "ios-xe"]),
    ("zte_zxros", ["zte", "zxros"]),
]

MODEL_RULES = {
    "huawei": [
        r"\b(S\d{4}[A-Z0-9\-]*(?:-[A-Z0-9\-]+)*)\b",       # S5720-28X-SI-AC
        r"\b(CE\d{4}[A-Z0-9\-]*)\b",                        # CloudEngine
        r"\b(AR\d{4}[A-Z0-9\-]*)\b",                        # AR 路由器
        r"\b(NE\d{2,4}[A-Z0-9\-]*)\b",
    ],
    "h3c": [
        r"\b(S\d{4}[A-Z0-9\-]*(?:-[A-Z0-9\-]+)*)\b",
        r"\b(MSR\d{4}[A-Z0-9\-]*)\b",
        r"\b(LS-\d{4}[A-Z0-9\-]*)\b",
    ],
    "ruijie": [
        r"\b(RG-[A-Z0-9\-]+)\b",
        r"\b(S\d{4}[A-Z0-9\-]*)\b",
    ],
}

VERSION_RULES = [
    r"Version\s+([\w\.]+(?:\s*\([^)]*\))?)",
    r"Release\s+([\w\.]+)",
    r"VRP\s*\(R\)\s*software,\s*Version\s+([\w\.\(\)]+)",
    r"RGOS\s*(?:Software)?,?\s*Version\s+([\w\.\(\)]+)",
]


def vendor_from_oid(oid: Optional[str]) -> Optional[dict]:
    """最长前缀匹配。"""
    if not oid:
        return None
    best, best_len = None, -1
    for prefix, meta in OID_MAP.items():
        if oid == prefix or oid.startswith(prefix + "."):
            if len(prefix) > best_len:
                best, best_len = meta, len(prefix)
    return best


def vendor_from_text(*texts: Optional[str]) -> Optional[Tuple[str, str]]:
    """返回 (device_type, 命中关键词)。"""
    blob = " ".join(t.lower() for t in texts if t)
    if not blob.strip():
        return None
    for device_type, keys in BANNER_RULES:
        for k in keys:
            if k in blob:
                return device_type, k
    return None


def parse_model(device_type: str, *texts: Optional[str]) -> Tuple[str, str]:
    blob = "\n".join(t for t in texts if t)
    key = "ruijie" if device_type.startswith("ruijie") else (
        "h3c" if device_type.startswith("hp") else (
            "huawei" if device_type.startswith("huawei") else ""))
    # 型号取"最长命中"：同一段回显里常同时出现 S5720 和 S5720-28X-SI-AC，
    # 后者才是完整型号。
    candidates = []
    for pat in MODEL_RULES.get(key, []):
        for m in re.finditer(pat, blob, re.IGNORECASE):
            candidates.append(m.group(1).strip())
    model = max(candidates, key=len) if candidates else ""
    version = ""
    for pat in VERSION_RULES:
        m = re.search(pat, blob, re.IGNORECASE)
        if m:
            version = m.group(1).strip()
            break
    return model, version


def ssh_detect(host: str, username: str, password: str, port: int = 22,
               timeout: float = 25.0) -> Optional[str]:
    """netmiko SSHDetect：真登录一次，按命令回显特征判定 device_type。"""
    try:
        from netmiko.ssh_autodetect import SSHDetect
    except Exception:
        return None
    try:
        probe = SSHDetect(
            device_type="autodetect", host=host, username=username,
            password=password, port=port, timeout=timeout,
            fast_cli=False, global_delay_factor=1,
        )
        guess = probe.autodetect()
        probe.cleanup()
        return guess
    except Exception:
        return None


def identify(dev: dict, snmp_cfg: dict, creds: dict,
             allow_login: bool = False) -> dict:
    """给一条发现结果补上指纹信息，返回增强后的 dict。"""
    ip = dev["ip"]
    out = dict(dev)
    out.update({"vendor": "", "device_type": "", "display": "",
                "model": "", "os_version": "", "sys_name": "", "confidence": "none"})
    evidence = []

    # L1: SNMP
    sf = snmp.facts(ip, snmp_cfg.get("community", "public"),
                    snmp_cfg.get("timeout", 1.0), snmp_cfg.get("retries", 1))
    out["sys_descr"] = sf.get("sys_descr") or ""
    out["sys_name"] = sf.get("sys_name") or ""
    out["sys_objectid"] = sf.get("sys_objectid") or ""

    hit = vendor_from_oid(sf.get("sys_objectid"))
    if hit:
        out.update({"vendor": hit["vendor"], "device_type": hit["device_type"],
                    "display": hit.get("display", hit["vendor"]),
                    "confidence": "high"})
        evidence.append(f"sysObjectID={sf.get('sys_objectid')}")

    # L2: 文本特征（banner + sysDescr）
    if not out["device_type"]:
        text_hit = vendor_from_text(dev.get("ssh_banner"), sf.get("sys_descr"))
        if text_hit:
            out["device_type"] = text_hit[0]
            meta = next((v for v in OID_MAP.values()
                         if v.get("device_type") == text_hit[0]), None)
            out["vendor"] = meta["vendor"] if meta else text_hit[0]
            out["display"] = meta.get("display", out["vendor"]) if meta else out["vendor"]
            out["confidence"] = "medium"
            evidence.append(f"文本特征命中 '{text_hit[1]}'")

    # L3: 登录探测
    if not out["device_type"] and allow_login and 22 in dev.get("open_ports", []):
        guessed = ssh_detect(ip, creds.get("username", ""),
                             creds.get("password", ""),
                             creds.get("port", 22))
        if guessed:
            out["device_type"] = guessed
            meta = next((v for v in OID_MAP.values()
                         if v.get("device_type") == guessed), None)
            out["vendor"] = meta["vendor"] if meta else guessed
            out["display"] = meta.get("display", out["vendor"]) if meta else out["vendor"]
            out["confidence"] = "medium"
            evidence.append(f"SSHDetect={guessed}")

    model, version = parse_model(out["device_type"], sf.get("sys_descr"),
                                 dev.get("ssh_banner"))
    out["model"] = model
    out["os_version"] = version
    out["evidence"] = "; ".join(evidence)
    return out
