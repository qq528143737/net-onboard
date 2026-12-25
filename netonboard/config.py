"""配置加载：config.yaml -> dict，带默认值兜底。"""
from __future__ import annotations

import os
from typing import Any, Dict

DEFAULTS: Dict[str, Any] = {
    "scan": {
        "subnets": ["auto"],
        "ports": [22, 23, 161],
        "extra_ports": [80, 443],
        "timeout": 0.6,
        "workers": 64,
        "icmp": True,
        "include_gateway": True,
        "max_hosts": 1024,
    },
    "snmp": {"community": "public", "timeout": 1.0, "retries": 1},
    "credentials": {"username": "admin", "password": "", "port": 22},
    "baseline": {
        "ntp_server": "",
        "syslog_server": "",
        "snmp_location": "",
        "mgmt_vlan": 100,
        "admin_user": "",
        "admin_password": "",
        "domain_name": "",
    },
    "safety": {"max_devices_per_run": 50, "require_confirm": True},
    "netbox": {"enabled": False, "url": "", "token": ""},
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _parse_simple_yaml(text: str) -> Dict[str, Any]:
    """极简 YAML 解析，避免为了读配置再引一个依赖。

    只支持本项目的配置形态：两级 key、标量、行内 list。复杂结构请改用 PyYAML。
    """
    root: Dict[str, Any] = {}
    cur = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0 and line.strip().endswith(":"):
            cur = line.strip()[:-1]
            root[cur] = {}
            continue
        if ":" not in line or cur is None:
            continue
        k, v = line.strip().split(":", 1)
        v = v.strip()
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            if not inner:
                root[cur][k] = []
            else:
                items = []
                for p in inner.split(","):
                    p = p.strip().strip('"').strip("'")
                    if p.lower() in ("true", "false"):
                        items.append(p.lower() == "true")
                    elif p.isdigit():
                        items.append(int(p))
                    else:
                        items.append(p)
                root[cur][k] = items
        elif v.lower() in ("true", "false"):
            root[cur][k] = v.lower() == "true"
        elif v.isdigit():
            root[cur][k] = int(v)
        elif v.startswith('"') and v.endswith('"'):
            root[cur][k] = v[1:-1]
        else:
            try:
                root[cur][k] = float(v)   # 0.6 这类浮点必须转，否则下游类型报错
            except ValueError:
                root[cur][k] = v
    return root


def load(path: str = "config.yaml") -> Dict[str, Any]:
    if not os.path.exists(path):
        return _deep_merge(DEFAULTS, {})
    with open(path, "r", encoding="utf-8") as f:
        user = _parse_simple_yaml(f.read())
    # 凭据优先取环境变量，避免明文留在磁盘
    merged = _deep_merge(DEFAULTS, user)
    env_user = os.environ.get("NETONBOARD_USER")
    env_pass = os.environ.get("NETONBOARD_PASS")
    if env_user:
        merged["credentials"]["username"] = env_user
    if env_pass:
        merged["credentials"]["password"] = env_pass
    return merged


def _fmt(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(str(x) for x in v) + "]"
    if v is None:
        return '""'
    return str(v)


def dump(cfg: Dict[str, Any], path: str = "config.yaml") -> None:
    """把配置写回 YAML（只覆盖本项目认识的两层结构）。"""
    header = ("# NetOnboard 配置（由 Web 界面写回）\n"
              "# 账号建议用环境变量 NETONBOARD_USER / NETONBOARD_PASS 注入，避免明文落盘\n\n")
    order = ["scan", "snmp", "credentials", "baseline", "safety", "netbox"]
    blocks = []
    for section in order:
        data = cfg.get(section, {})
        if not isinstance(data, dict):
            continue
        blocks.append(f"{section}:")
        for k, v in data.items():
            val = _fmt(v)
            if isinstance(val, str) and val and not val.replace(".", "").isdigit():
                if not (val.startswith("[") or val in ("true", "false")):
                    val = f'"{val}"' if val == "" or " " in val else val
            blocks.append(f"  {k}: {val}")
        blocks.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write(header + "\n".join(blocks))
