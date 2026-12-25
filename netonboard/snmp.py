"""极简 SNMPv2c GET 客户端（纯标准库实现，不依赖 pysnmp）。

只用它读 4 个 OID：sysDescr / sysObjectID / sysName / sysUpTime。
sysObjectID 是最准的厂商指纹，很多设备即使关了 SSH/Telnet 也开着 SNMP。
"""
from __future__ import annotations

import socket
from typing import Optional, Tuple

_OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
_OID_SYS_OBJECTID = "1.3.6.1.2.1.1.2.0"
_OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
_OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"


# ---------- BER 编码 ----------
def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(payload)) + payload


def _enc_uint(v: int) -> bytes:
    if v == 0:
        return b"\x00"
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def _enc_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            body += bytes([p])
            continue
        stack = []
        while p:
            stack.insert(0, p & 0x7F)
            p >>= 7
        for i, v in enumerate(stack):
            body += bytes([v | (0x80 if i < len(stack) - 1 else 0)])
    return _tlv(0x06, body)


def build_get(community: str, oid: str, req_id: int = 1) -> bytes:
    varbind = _tlv(0x30, _enc_oid(oid) + b"\x05\x00")
    varbinds = _tlv(0x30, varbind)
    pdu_body = (
        _tlv(0x02, _enc_uint(req_id))
        + _tlv(0x02, b"\x00")
        + _tlv(0x02, b"\x00")
        + varbinds
    )
    pdu = _tlv(0xA0, pdu_body)  # GetRequest
    msg = _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu
    return _tlv(0x30, msg)


# ---------- BER 解码 ----------
def _read_tlv(data: bytes, off: int) -> Tuple[int, bytes, int]:
    tag = data[off]
    off += 1
    ln = data[off]
    off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[off:off + n], "big")
        off += n
    return tag, data[off:off + ln], off + ln


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def parse_response(data: bytes) -> Optional[Tuple[int, object]]:
    """返回 (error_status, value)；value 为 str。解析失败返回 None。"""
    try:
        _, msg, _ = _read_tlv(data, 0)          # 外层 SEQUENCE
        off = 0
        _, _, off = _read_tlv(msg, off)          # version
        _, _, off = _read_tlv(msg, off)          # community
        tag, pdu, _ = _read_tlv(msg, off)        # PDU
        if tag != 0xA2:                          # 只认 GetResponse
            return None
        p = 0
        _, _, p = _read_tlv(pdu, p)              # request-id
        _, err_raw, p = _read_tlv(pdu, p)        # error-status
        _, _, p = _read_tlv(pdu, p)              # error-index
        _, vbl, _ = _read_tlv(pdu, p)            # varbind list
        _, vb, _ = _read_tlv(vbl, 0)             # 第一个 varbind
        _, _, q = _read_tlv(vb, 0)               # OID
        vtag, vraw, _ = _read_tlv(vb, q)         # value
        err = int.from_bytes(err_raw, "big") if err_raw else 0
        if vtag == 0x06:
            return err, _decode_oid(vraw)
        if vtag == 0x04:
            return err, vraw.decode("utf-8", errors="replace").strip()
        if vtag == 0x43:  # TimeTicks
            return err, int.from_bytes(vraw, "big")
        return err, vraw
    except Exception:
        return None


def get(host: str, oid: str, community: str = "public",
        timeout: float = 1.0, retries: int = 1) -> Optional[str]:
    pkt = build_get(community, oid)
    for _ in range(max(1, retries + 1)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (host, 161))
            data, _ = s.recvfrom(8192)
        except (socket.timeout, OSError):
            continue
        finally:
            s.close()
        res = parse_response(data)
        if res is None:
            continue
        err, val = res
        if err != 0:
            return None
        return str(val)
    return None


def facts(host: str, community: str = "public",
          timeout: float = 1.0, retries: int = 1) -> dict:
    """一次拿全 4 个基础 OID。任一成功即认为 SNMP 可达。"""
    res = {
        "sys_descr": get(host, _OID_SYS_DESCR, community, timeout, retries),
        "sys_objectid": get(host, _OID_SYS_OBJECTID, community, timeout, retries),
        "sys_name": get(host, _OID_SYS_NAME, community, timeout, retries),
        "sys_uptime": get(host, _OID_SYS_UPTIME, community, timeout, retries),
    }
    res["snmp_reachable"] = any(v is not None for v in res.values())
    return res
