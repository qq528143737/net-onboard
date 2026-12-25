"""演示模式：现场没有交换机时，用三家虚拟设备把完整流程走通。

所有演示数据都带 demo=True 标记，前端会显著提示"模拟数据"，
也不会往 data/backups 写任何假备份文件。
"""
from __future__ import annotations

import json
import os
import time
from typing import Dict, List

from . import render, safety

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DEMO_FILE = os.path.join(DATA, "discovered-demo.json")

# 出厂态的最小配置样本，用来做"改前"对比，让 diff 有真实含义
FACTORY_CONFIG = {
    "huawei": """#
!Software Version V200R019C10SPC500
sysname HUAWEI
#
 vlan 1
#
interface Vlanif1
 ip address dhcp-alloc
#
interface GigabitEthernet0/0/1
 port link-type trunk
""",
    "hp_comware": """#
 version 7.1.070, Release 3506P11
#
 sysname H3C
#
 vlan 1
#
interface Vlan-interface1
 ip address dhcp-alloc
#
interface GigabitEthernet1/0/1
 port link-type trunk
""",
    "ruijie_os": """Building configuration...
!
hostname Ruijie
!
vlan 1
!
interface VLAN 1
 ip address dhcp
!
interface GigabitEthernet 0/1
 switchport mode trunk
""",
}


def load_demo_devices() -> List[dict]:
    if not os.path.isfile(DEMO_FILE):
        return []
    try:
        with open(DEMO_FILE, "r", encoding="utf-8") as f:
            devices = json.load(f)
    except Exception:
        return []
    for d in devices:
        d["demo"] = True
        d["is_new"] = True
        d["sys_descr"] = d.get("sys_descr") or "（演示数据，非真实设备回显）"
    return devices


def simulate_onboard(job, dev: dict, cfg: dict, apply: bool) -> Dict:
    """模拟一台设备的纳管过程：步骤、耗时、日志都贴近真实。"""
    ip = dev["ip"]
    driver = dev.get("device_type", "")
    label = f"{ip} [{dev.get('display', '')} {dev.get('model', '')}]"

    job.log(f"{label} 开始连接（模拟）")
    time.sleep(0.35)

    job.log(f"{label} 读取现网配置（模拟）")
    time.sleep(0.3)
    current = FACTORY_CONFIG.get(driver, "")

    try:
        commands = render.render(dev, cfg)
        safety.check(commands)
    except safety.SafetyError as exc:
        job.log(f"{ip} 安全拦截: {exc}")
        return {"ip": ip, "vendor": dev.get("vendor"), "model": dev.get("model"),
                "device_type": driver, "status": "blocked", "detail": str(exc),
                "diff": {}, "backup": "", "verify": "-", "demo": True}
    except Exception as exc:  # noqa: BLE001
        job.log(f"{ip} 渲染失败: {exc}")
        return {"ip": ip, "vendor": dev.get("vendor"), "model": dev.get("model"),
                "device_type": driver, "status": "failed", "detail": f"渲染失败: {exc}",
                "diff": {}, "backup": "", "verify": "-", "demo": True}

    d = safety.diff(commands, current)

    if not apply:
        job.log(f"{ip} 预检完成：{safety.summary(d)}")
        return {"ip": ip, "vendor": dev.get("vendor"), "model": dev.get("model"),
                "device_type": driver, "status": "planned", "detail": safety.summary(d),
                "diff": d, "backup": "（预检不备份）", "verify": "-", "demo": True}

    job.log(f"{ip} 下发 {len(commands)} 行命令（模拟）")
    time.sleep(0.5)
    job.log(f"{ip} 保存配置（模拟）")
    time.sleep(0.25)
    job.log(f"{ip} 回读验证 hostname（模拟）")
    time.sleep(0.25)

    return {"ip": ip, "vendor": dev.get("vendor"), "model": dev.get("model"),
            "device_type": driver, "status": "applied", "detail": safety.summary(d),
            "diff": d, "backup": "（演示模式不落盘）", "verify": "通过（模拟）", "demo": True}
