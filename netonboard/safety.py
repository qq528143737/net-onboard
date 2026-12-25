"""安全闸门：危险命令拦截 + 配置 diff。

这是"自用脚本"和"能给同事用的工具"之间的分界线。任何一条命中黑名单，
整台设备直接拒绍下发，不做"只跳过那一行"的妥协。
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

# 绕对禁止下发的命令（不分厂商，命中即拦截）
FORBIDDEN = [
    (r"^\s*(reload|reboot|reset\s+(system|saved-configuration))\b", "重启/重置设备"),
    (r"^\s*(format|erase|delete\s+/unreserved|rm\s)", "格式化/删除文件"),
    (r"^\s*undo\s+startup\s+saved-configuration", "清除启动配置"),
    (r"^\s*(write\s+erase|erase\s+startup-config)", "清除启动配置"),
    (r"^\s*factory[- ]?reset", "恢复出厂"),
    (r"^\s*(shutdown)\s*$", "全局 shutdown（应为端口级）"),
    (r"^\s*(undo|no)\s+interface\b", "删除接口"),
    (r"^\s*(undo|no)\s+vlan\b", "删除 VLAN"),
    (r"^\s*acl\s+number\s+\d{4}\s*$", "覆盖默认 ACL 风险写法"),
    (r"^\s*snmp-agent\s+community\s+\S+\s+(simple|cipher)", "SNMP 团体名明文写入（改用 v3）"),
]

MAX_CMDS = 200


class SafetyError(RuntimeError):
    pass


def check(commands: List[str]) -> None:
    if len(commands) > MAX_CMDS:
        raise SafetyError(f"单台设备命令数 {len(commands)} 超过上限 {MAX_CMDS}，疑似模板异常")
    for cmd in commands:
        for pat, reason in FORBIDDEN:
            if re.search(pat, cmd, re.IGNORECASE):
                raise SafetyError(f"拦截危险命令：{cmd!r}（{reason}）")


def _norm(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def diff(rendered: List[str], running: str) -> Dict[str, List[str]]:
    """粗粒度 diff：按行比对（不做上下文匹配）。

    交换机配置存在大量默认配置与顺序差异，这里只回答"我这条命令在现网有没有"。
    """
    have = {_norm(l) for l in (running or "").splitlines() if l.strip()}
    missing, present = [], []
    for cmd in rendered:
        n = _norm(cmd)
        if n in have:
            present.append(cmd)
        else:
            missing.append(cmd)
    return {"to_add": missing, "already": present}


def summary(d: Dict[str, List[str]]) -> str:
    return (f"需新增 {len(d['to_add'])} 行，已存在 {len(d['already'])} 行")
