"""把设备信息 + 基线参数渲染成可下发的配置命令列表。"""
from __future__ import annotations

import os
from typing import Dict, List

from jinja2 import Environment, FileSystemLoader, StrictUndefined

_TPL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

# device_type -> 模板文件
TEMPLATE_BY_DRIVER = {
    "huawei": "huawei.j2",
    "huawei_vrpv8": "huawei.j2",
    "hp_comware": "h3c.j2",
    "ruijie_os": "ruijie.j2",
}


def mask_from_prefix(prefix: int) -> str:
    return str(__import__("ipaddress").ip_network(f"0.0.0.0/{prefix}", strict=False).netmask)


def build_vars(dev: dict, cfg: dict) -> Dict[str, str]:
    base = cfg.get("baseline", {})
    ip = dev["ip"]
    prefix = int(dev.get("prefix", 24))
    return {
        "hostname": dev.get("hostname") or dev.get("sys_name") or f"SW-{ip.split('.')[-1]}",
        "mgmt_ip": ip,
        "mgmt_mask": dev.get("netmask") or mask_from_prefix(prefix),
        "mgmt_vlan": base.get("mgmt_vlan", 100),
        "admin_user": base.get("admin_user", ""),
        "admin_password": base.get("admin_password", ""),
        "ntp_server": base.get("ntp_server", ""),
        "syslog_server": base.get("syslog_server", ""),
        "snmp_location": base.get("snmp_location", ""),
        "domain_name": base.get("domain_name", ""),
    }


def render(dev: dict, cfg: dict) -> List[str]:
    driver = dev.get("device_type", "")
    tpl_name = TEMPLATE_BY_DRIVER.get(driver)
    if not tpl_name:
        raise ValueError(f"不支持的设备驱动: {driver!r}（IP {dev.get('ip')}）")

    env = Environment(
        loader=FileSystemLoader(_TPL_DIR),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    text = env.get_template(tpl_name).render(**build_vars(dev, cfg))
    lines = [ln.rstrip() for ln in text.splitlines()]
    # 去掉空行与注释行，避免被当成命令下发
    lines = [ln for ln in lines if ln.strip() and not ln.strip().startswith(("#", "!"))]
    return lines
