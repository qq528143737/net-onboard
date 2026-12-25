"""台账：本地 JSON 兜底，可选同步 NetBox。

以 MAC 为主键做 upsert —— MAC 比 IP 稳定，换 IP 不会重复建档。
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
INVENTORY = os.path.join(_DATA, "inventory.json")


def load(path: str = INVENTORY) -> List[dict]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save(items: List[dict], path: str = INVENTORY) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)


def _key(item: dict) -> str:
    mac = (item.get("mac") or "").lower()
    return mac if mac else f"ip:{item.get('ip')}"


def upsert(items: List[dict], path: str = INVENTORY) -> int:
    known = {_key(x): x for x in load(path)}
    added = 0
    for it in items:
        k = _key(it)
        if k in known:
            known[k].update({kk: vv for kk, vv in it.items() if vv})
        else:
            it = dict(it)
            it["first_seen"] = it.get("first_seen") or time.strftime("%Y-%m-%d %H:%M:%S")
            known[k] = it
            added += 1
        known[k]["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S")
    save(list(known.values()), path)
    return added


def known_macs(path: str = INVENTORY) -> set:
    return {(x.get("mac") or "").lower() for x in load(path) if x.get("mac")}


# ---------- NetBox 同步（可选） ----------
def netbox_upsert(devices: List[dict], netbox_cfg: dict) -> Optional[str]:
    if not netbox_cfg.get("enabled"):
        return None
    url = (netbox_cfg.get("url") or "").rstrip("/")
    token = netbox_cfg.get("token") or ""
    if not url or not token:
        return "NetBox 配置不完整，已跳过"
    headers = {"Authorization": f"Token {token}", "Content-Type": "application/json",
               "Accept": "application/json"}
    msgs = []
    for d in devices:
        payload = {
            "name": d.get("hostname") or d.get("ip"),
            "device_type": None,  # 需先在建好 device_type 后填 slug
            "role": None,
            "site": None,
            "status": "active",
            "custom_fields": {
                "mgmt_ip": d.get("ip"),
                "vendor": d.get("vendor"),
                "model": d.get("model"),
                "os_version": d.get("os_version"),
                "serial_source": "netonboard",
            },
        }
        req = urllib.request.Request(
            f"{url}/api/dcim/devices/", method="POST",
            data=json.dumps(payload).encode("utf-8"), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                msgs.append(f"{d.get('ip')}: HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            msgs.append(f"{d.get('ip')}: HTTP {exc.code} {exc.reason}")
        except Exception as exc:  # noqa: BLE001
            msgs.append(f"{d.get('ip')}: {exc}")
    return "; ".join(msgs)
