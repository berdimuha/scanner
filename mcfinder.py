#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mcfinder.py — сканер Minecraft-серверов (Java) на стандартной библиотеке Python.

Умеет:
  * сканировать ноды хостингов (Aurorix пресет + любые свои ноды/диапазоны портов);
  * сканировать произвольные CIDR-диапазоны;
  * сканировать случайные публичные IPv4 (default port 25565);
  * проверять готовый список host:port;
  * перебирать имена серверов на Aternos (*.aternos.me) через их же прокси;
  * фильтровать по версии/протоколу, онлайну, слотам, MOTD, стране/организации;
  * сортировать по онлайну/слотам/пингу/MOTD/версии/стране;
  * сохранять всё в SQLite и потом делать query без повторного скана.

Зависимостей нет — только Python 3.10+.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import html
import ipaddress
import json
import os
import random
import re
import socket
import sqlite3
import struct
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import AsyncIterator, Iterable, Iterator, Optional

APP_VERSION = "1.1"

# Ноды Aurorix (те, что были в открытых DNS-записях/CT). Хост резолвится при запуске.
DEFAULT_AURORIX_NODES = [f"d{i}.aurorix.net" for i in range(1, 25)] + [
    "e1.aurorix.net",
    "e2.aurorix.net",
    "f1.aurorix.net",
]

DEFAULT_PROVIDERS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcfinder_providers.json")
DEFAULT_MENU_CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcfinder_config.json")


def load_providers(path: Optional[str] = None) -> dict[str, dict]:
    fpath = path or DEFAULT_PROVIDERS_FILE
    if fpath and os.path.isfile(fpath):
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception as e:
            eprint(f"[!] не прочитал {fpath}: {e}")
    return {
        "aurorix": {
            "description": "Aurorix shared Minecraft nodes",
            "type": "nodes",
            "ports": "25000-25999",
            "hosts": list(DEFAULT_AURORIX_NODES),
        }
    }

# Прокси-IP Aternos (fallback, если DNS не ответит).
ATERNOS_FALLBACK_IPS = ["185.107.192.163", "185.107.193.163", "185.107.194.163"]

# ---------------------------------------------------------------------------
# Minecraft status ping
# ---------------------------------------------------------------------------

class NeedMore(Exception):
    pass


def enc_varint(n: int) -> bytes:
    n &= 0xFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def dec_varint(buf: bytes | bytearray, i: int = 0) -> tuple[int, int]:
    n = 0
    shift = 0
    while True:
        if i >= len(buf):
            raise NeedMore()
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not (b & 0x80):
            if n & 0x80000000:
                n -= 0x100000000
            return n, i
        shift += 7
        if shift > 35:
            raise ValueError("varint too long")


def flatten_desc(desc) -> str:
    """Плоский текст MOTD из JSON description (без цветовых кодов компонентов)."""
    if desc is None:
        return ""
    if isinstance(desc, str):
        return desc
    if isinstance(desc, list):
        return "".join(flatten_desc(x) for x in desc)
    if isinstance(desc, dict):
        s = desc.get("text", "") or ""
        for e in desc.get("extra") or []:
            s += flatten_desc(e)
        return s
    return str(desc)


_SECTION_RE = re.compile(r"§x(?:§[0-9A-Fa-f]){6}|§#[0-9A-Fa-f]{6}|§[0-9A-FK-ORa-fk-or]")


def clean_motd(s: str) -> str:
    s = s or ""
    # modern hex: §x§R§R§G§G§B§B и &x&R&R&G&G&B&B
    s = re.sub(r"[§&]x(?:[§&][0-9A-Fa-f]){6}", "", s)
    # §#RRGGBB, §RRGGBB
    s = re.sub(r"§#?[0-9A-Fa-f]{6}", "", s)
    # обычные § коды
    s = re.sub(r"§[0-9A-FK-ORa-fk-or]", "", s)
    # & коды (некоторые сервера не конвертируют & в §)
    s = re.sub(r"&#[0-9A-Fa-f]{6}", "", s)
    s = re.sub(r"&[0-9A-FK-ORa-fk-or]", "", s)
    # MiniMessage-подобные теги <red>, <gradient:#...>, </...> оставляем текст, теги убираем
    s = re.sub(r"</?[a-zA-Z][^>]{0,60}>", "", s)
    # невидимые/управляющие
    s = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff\ufe0e\ufe0f]", "", s)
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


@dataclass
class ServerInfo:
    host: str = ""
    port: int = 25565
    ip: str = ""
    source: str = ""
    version: str = ""
    protocol: int = -1
    online: int = 0
    max_players: int = 0
    motd: str = ""
    motd_clean: str = ""
    ping_ms: float = 0.0
    icon: bool = False
    enforces_secure_chat: Optional[bool] = None
    offline_mode: Optional[bool] = None  # True = пиратка (offline-mode), False = online-mode, None = неизвестно
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    isp: str = ""
    org: str = ""
    asn: str = ""
    players_sample: list = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    raw_status: str = ""


@dataclass
class Target:
    source: str
    host: str
    connect_ip: str
    port: int
    alt_ips: tuple = ()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


async def ping_mc(
    connect_ip: str,
    port: int,
    handshake_host: str,
    handshake_protocol: int = 776,
    timeout: float = 1.5,
    max_bytes: int = 512 * 1024,
    connect_timeout: Optional[float] = None,
) -> tuple[Optional[ServerInfo], Optional[str]]:
    """Делает Server List Ping. Возвращает (ServerInfo|None, ошибка|None)."""
    if not (0 < port < 65536):
        return None, "bad_port"
    c_timeout = timeout if connect_timeout is None else connect_timeout
    t0 = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_ip, port), timeout=c_timeout
        )
        host_b = handshake_host.encode("utf-8")
        handshake = (
            b"\x00"
            + enc_varint(handshake_protocol)
            + enc_varint(len(host_b))
            + host_b
            + struct.pack(">H", port)
            + enc_varint(1)
        )
        writer.write(enc_varint(len(handshake)) + handshake + b"\x01\x00")
        await writer.drain()

        buf = bytearray()
        deadline = time.perf_counter() + timeout
        pkt_len = None
        hdr_len = 0
        while True:
            try:
                pkt_len, hdr_len = dec_varint(buf, 0)
                if pkt_len < 0 or pkt_len > max_bytes:
                    return None, "bad_packet"
                if len(buf) >= hdr_len + pkt_len:
                    break
            except NeedMore:
                pass
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None, "timeout"
            chunk = await asyncio.wait_for(reader.read(65536), timeout=remaining)
            if not chunk:
                return None, "eof"
            buf.extend(chunk)
            if len(buf) > max_bytes + 16:
                return None, "too_big"

        payload = bytes(buf[hdr_len : hdr_len + pkt_len])
        pkt_id, j = dec_varint(payload, 0)
        if pkt_id != 0:
            return None, "bad_packet"
        jlen, j = dec_varint(payload, j)
        js = json.loads(payload[j : j + jlen].decode("utf-8", "replace"))
        ms = (time.perf_counter() - t0) * 1000.0

        ver = js.get("version") or {}
        pl = js.get("players") or {}
        raw_desc = js.get("description")
        motd_raw = flatten_desc(raw_desc)
        clean = clean_motd(motd_raw)
        sample = []
        if isinstance(pl.get("sample"), list):
            for x in pl["sample"][:30]:
                if isinstance(x, dict) and x.get("name"):
                    sample.append(str(x["name"]))
        raw_status = json.dumps(
            {k: v for k, v in js.items() if k != "favicon"},
            ensure_ascii=False,
        )
        if len(raw_status) > 8000:
            raw_status = raw_status[:8000]
        info = ServerInfo(
            host=handshake_host,
            port=port,
            ip=connect_ip,
            version=str(ver.get("name") or ""),
            protocol=int(ver.get("protocol")) if isinstance(ver.get("protocol"), (int, float)) else -1,
            online=int(pl.get("online") or 0),
            max_players=int(pl.get("max") or 0),
            motd=motd_raw,
            motd_clean=clean,
            ping_ms=round(ms, 1),
            icon=bool(js.get("favicon")),
            enforces_secure_chat=js.get("enforcesSecureChat") if isinstance(js.get("enforcesSecureChat"), bool) else None,
            players_sample=sample,
            raw_status=raw_status,
        )
        return info, None
    except asyncio.TimeoutError:
        return None, "timeout"
    except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError, EOFError):
        return None, "closed"
    except Exception as e:  # noqa
        return None, type(e).__name__
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Определение offline-mode (пиратки) через Login Start probe
# ---------------------------------------------------------------------------

PROTO_LOGIN_1_19 = 759
PROTO_LOGIN_1_19_1 = 760
PROTO_LOGIN_1_19_3 = 761
PROTO_LOGIN_CONFIG = 764


def offline_uuid_bytes(username: str) -> bytes:
    digest = bytearray(hashlib.md5(("OfflinePlayer:" + username).encode("utf-8")).digest())
    digest[6] = (digest[6] & 0x0F) | 0x30
    digest[8] = (digest[8] & 0x3F) | 0x80
    return bytes(digest)


def _login_start_payload(protocol: int, username: str) -> bytes:
    name_b = username.encode("utf-8")
    pkt = enc_varint(len(name_b)) + name_b
    if protocol >= PROTO_LOGIN_CONFIG:      # 1.20.2+
        return pkt + offline_uuid_bytes(username)
    if protocol >= PROTO_LOGIN_1_19_3:      # 1.19.3 – 1.20.1
        return pkt + b"\x01" + offline_uuid_bytes(username)
    if protocol >= PROTO_LOGIN_1_19_1:      # 1.19.1 – 1.19.2
        return pkt + b"\x00\x01" + offline_uuid_bytes(username)
    if protocol >= PROTO_LOGIN_1_19:        # 1.19
        return pkt + b"\x00"
    return pkt


def _frame_login_packet(packet_id: int, payload: bytes, compression: Optional[int] = None) -> bytes:
    body = enc_varint(packet_id) + payload
    if compression is None:
        return enc_varint(len(body)) + body
    if len(body) >= compression:
        inner = enc_varint(len(body)) + zlib.compress(body)
    else:
        inner = b"\x00" + body
    return enc_varint(len(inner)) + inner


async def _read_varint_async(reader: asyncio.StreamReader, deadline: float) -> int:
    n = 0
    shift = 0
    for _ in range(5):
        rem = deadline - time.perf_counter()
        if rem <= 0:
            raise asyncio.TimeoutError()
        b = (await asyncio.wait_for(reader.readexactly(1), timeout=rem))[0]
        n |= (b & 0x7F) << shift
        if not (b & 0x80):
            return n
        shift += 7
    raise ValueError("varint too long")


async def _read_login_packet(reader: asyncio.StreamReader, deadline: float, compression: Optional[int]) -> bytes:
    length = await _read_varint_async(reader, deadline)
    if length <= 0 or length > 2 * 1024 * 1024:
        raise ValueError("bad packet length")
    rem = deadline - time.perf_counter()
    if rem <= 0:
        raise asyncio.TimeoutError()
    data = await asyncio.wait_for(reader.readexactly(length), timeout=rem)
    if compression is not None:
        dlen, pos = dec_varint(data, 0)
        if dlen > 0:
            data = zlib.decompress(data[pos:])
    return data


def _disconnect_reason_text(body: bytes) -> str:
    try:
        ln, pos = dec_varint(body, 0)
        raw = body[pos : pos + ln].decode("utf-8", "replace")
        try:
            return clean_motd(flatten_desc(json.loads(raw)))[:160]
        except Exception:
            return clean_motd(raw)[:160]
    except Exception:
        return ""


async def probe_offline_mode(
    connect_ip: str,
    port: int,
    host: str,
    protocol: int = 776,
    timeout: float = 2.5,
    connect_timeout: float = 1.2,
    username: Optional[str] = None,
) -> tuple[Optional[bool], str]:
    """Минимальный Login Start без входа на сервер.

    Возвращает (True, "offline-mode") если сервер сразу шлёт Login Success (пускает пиратку),
    (False, "online-mode") если шлёт Encryption Request (требует лицензию),
    (None, причина) если не удалось определить (whitelist/плагин/таймаут).
    """
    if not (0 < port < 65536):
        return None, "bad_port"
    proto = protocol if isinstance(protocol, int) and protocol > 0 else 776
    if not username:
        username = f"McProbe{random.randint(1000, 9999)}"
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_ip, port), timeout=connect_timeout
        )
        host_b = host.encode("utf-8")
        hs = (
            b"\x00"
            + enc_varint(proto)
            + enc_varint(len(host_b))
            + host_b
            + struct.pack(">H", port)
            + enc_varint(2)  # next_state = login
        )
        writer.write(enc_varint(len(hs)) + hs)
        writer.write(_frame_login_packet(0x00, _login_start_payload(proto, username)))
        await writer.drain()

        deadline = time.perf_counter() + timeout
        compression: Optional[int] = None
        while time.perf_counter() < deadline:
            data = await _read_login_packet(reader, deadline, compression)
            pid, j = dec_varint(data, 0)
            body = data[j:]
            if pid == 0x00:  # Disconnect
                return None, "disconnect: " + (_disconnect_reason_text(body) or "без причины")
            if pid == 0x01:  # Encryption Request -> нужна лицензия
                return False, "online-mode"
            if pid == 0x02:  # Login Success -> пускает без авторизации
                return True, "offline-mode"
            if pid == 0x03:  # Set Compression
                try:
                    compression, _ = dec_varint(body, 0)
                except Exception:
                    compression = None
                continue
            if pid == 0x04:  # Login Plugin Request -> отвечаем "не понял"
                try:
                    msg_id, _ = dec_varint(body, 0)
                    writer.write(_frame_login_packet(0x02, enc_varint(msg_id) + b"\x00", compression))
                    await writer.drain()
                except Exception:
                    pass
                continue
            if pid == 0x05:  # Cookie Request (1.20.5+) -> отвечаем "нет cookie"
                try:
                    writer.write(_frame_login_packet(0x04, body + b"\x00", compression))
                    await writer.drain()
                except Exception:
                    pass
                continue
            # прочие пакеты логина игнорируем до дедлайна
        return None, "timeout"
    except asyncio.TimeoutError:
        return None, "timeout"
    except (ConnectionError, EOFError, asyncio.IncompleteReadError):
        return None, "eof"
    except Exception as e:  # noqa
        return None, type(e).__name__
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def _probe_offline_async(
    infos: list[ServerInfo],
    hproto: int = 776,
    concurrency: int = 30,
    timeout: float = 2.5,
    connect_timeout: float = 1.2,
    only_unknown: bool = False,
    quiet: bool = False,
) -> list[ServerInfo]:
    targets = [s for s in infos if (s.offline_mode is None or not only_unknown)]
    if not targets:
        return infos
    sem = asyncio.Semaphore(max(1, concurrency))
    done = 0
    stats = Counter(offline=0, online=0, unknown=0)
    total = len(targets)

    async def one(s: ServerInfo):
        nonlocal done
        async with sem:
            proto = s.protocol if isinstance(s.protocol, int) and s.protocol > 0 else hproto
            off, why = await probe_offline_mode(
                s.ip or s.host, s.port, s.host, proto, timeout=timeout, connect_timeout=connect_timeout
            )
            if off is True:
                s.offline_mode = True
                stats["offline"] += 1
            elif off is False:
                s.offline_mode = False
                stats["online"] += 1
            else:
                stats["unknown"] += 1
            done += 1
            if not quiet and (done == total or done % 25 == 0):
                eprint(
                    f"[probe] {done}/{total}: offline-mode={stats['offline']}, online-mode={stats['online']}, ?={stats['unknown']}"
                )

    await asyncio.gather(*(one(s) for s in targets))
    return infos


def probe_offline_modes(
    infos: list[ServerInfo],
    hproto: int = 776,
    concurrency: int = 30,
    quiet: bool = False,
    only_unknown: bool = False,
) -> list[ServerInfo]:
    if not infos:
        return infos
    try:
        return asyncio.run(
            _probe_offline_async(infos, hproto=hproto, concurrency=concurrency, only_unknown=only_unknown, quiet=quiet)
        )
    except KeyboardInterrupt:
        if not quiet:
            eprint("[probe] прервано пользователем")
        return infos


def cracked_mode(args) -> str:
    """Нормализует --cracked: 'only' (пиратка), 'no' (только online-mode), 'any'."""
    raw = str(getattr(args, "cracked", None) or "any").strip().lower()
    if raw in ("only", "true", "1", "yes", "offline", "cracked", "pirate", "пиратка", "да"):
        return "only"
    if raw in ("no", "false", "0", "online", "premium", "license", "лицензия", "нет"):
        return "no"
    return "any"


def cracked_matches(info: ServerInfo, mode: str) -> bool:
    if mode == "only":
        return info.offline_mode is True
    if mode == "no":
        return info.offline_mode is False
    return True


# ---------------------------------------------------------------------------
# Парсинг аргументов-значений
# ---------------------------------------------------------------------------

def parse_csv(s: Optional[str]) -> list[str]:
    if not s:
        return []
    return [x.strip() for x in s.split(",") if x.strip()]


def parse_int_csv(s: Optional[str]) -> list[int]:
    out = []
    for part in parse_csv(s):
        try:
            out.append(int(part))
        except ValueError:
            pass
    return out


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for part in parse_csv(spec):
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    seen = set()
    out = []
    for p in ports:
        if 0 < p < 65536 and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


# ---------------------------------------------------------------------------
# Генераторы целей сканирования
# ---------------------------------------------------------------------------

async def gen_node_targets(hosts: list[str], ports: list[int], source: str, quiet: bool = False) -> AsyncIterator[Target]:
    loop = asyncio.get_running_loop()
    resolved: list[tuple[str, str]] = []
    for h in hosts:
        h = h.strip()
        if not h:
            continue
        try:
            addrs = await loop.getaddrinfo(h, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            ip = addrs[0][4][0]
            resolved.append((h, ip))
        except Exception as e:
            if not quiet:
                eprint(f"[!] {h} не резолвится: {e}")
    # Round-robin по нодам: не долбим один и тот же IP сотнями портов подряд.
    for p in ports:
        for h, ip in resolved:
            yield Target(source=source, host=h, connect_ip=ip, port=p)


def parse_hostspec(line: str, default_port: int = 25565) -> Optional[tuple[str, int]]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # отрезаем комментарий
    if " #" in line:
        line = line.split(" #", 1)[0].strip()
    port = default_port
    host = line
    # host:port (не IPv6)
    if line.count(":") == 1:
        host, p = line.rsplit(":", 1)
        if p.isdigit():
            port = int(p)
        else:
            host = line
    host = host.strip().strip("[]")
    if not host:
        return None
    return host, port


async def gen_hosts_targets(args, quiet: bool = False) -> AsyncIterator[Target]:
    loop = asyncio.get_running_loop()
    specs: list[tuple[str, int]] = []
    raw_items: list[str] = []
    if args.hosts_file:
        with open(args.hosts_file, "r", encoding="utf-8", errors="replace") as f:
            raw_items.extend(f.read().splitlines())
    raw_items.extend(parse_csv(args.hosts))
    for ln in raw_items:
        hs = parse_hostspec(ln, args.default_port)
        if hs:
            specs.append(hs)
    for host, port in specs:
        try:
            ipaddress.ip_address(host)
            ip = host
        except ValueError:
            try:
                addrs = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
                ip = addrs[0][4][0]
            except Exception as e:
                if not quiet:
                    eprint(f"[!] {host} не резолвится: {e}")
                continue
        yield Target(source="hosts", host=host, connect_ip=ip, port=port)


def _load_excludes(args) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    if not args.exclude_file:
        return nets
    try:
        with open(args.exclude_file, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                try:
                    nets.append(ipaddress.ip_network(ln, strict=False))
                except ValueError:
                    pass
    except OSError:
        pass
    return nets


def _is_excluded(ip_obj: ipaddress._BaseAddress, nets: list) -> bool:
    for n in nets:
        try:
            if ip_obj in n:
                return True
        except TypeError:
            pass
    return False


def gen_cidr_targets(args, quiet: bool = False) -> Iterator[Target]:
    ports = parse_ports(args.ports or "25565")
    nets: list[ipaddress._BaseNetwork] = []
    items: list[str] = []
    if args.cidr_file:
        with open(args.cidr_file, "r", encoding="utf-8", errors="replace") as f:
            items.extend(f.read().splitlines())
    items.extend(parse_csv(args.cidrs))
    for it in items:
        it = it.strip()
        if not it or it.startswith("#"):
            continue
        try:
            nets.append(ipaddress.ip_network(it, strict=False))
        except ValueError as e:
            if not quiet:
                eprint(f"[!] плохой CIDR {it}: {e}")
    excludes = _load_excludes(args)
    for net in nets:
        for ip in net.hosts() if net.num_addresses > 2 else [net.network_address]:
            if _is_excluded(ip, excludes):
                continue
            ip_s = str(ip)
            for p in ports:
                yield Target(source="cidr", host=ip_s, connect_ip=ip_s, port=p)


def gen_random_targets(args, quiet: bool = False) -> Iterator[Target]:
    ports = parse_ports(args.ports or "25565")
    rnd = random.Random(args.seed)
    excludes = _load_excludes(args)
    sample_nets: list[ipaddress._BaseNetwork] = []
    if args.sample_cidrs or args.sample_cidrs_file:
        items: list[str] = []
        if args.sample_cidrs_file:
            with open(args.sample_cidrs_file, "r", encoding="utf-8", errors="replace") as f:
                items.extend(f.read().splitlines())
        items.extend(parse_csv(args.sample_cidrs))
        for it in items:
            it = it.strip()
            if not it or it.startswith("#"):
                continue
            try:
                sample_nets.append(ipaddress.ip_network(it, strict=False))
            except ValueError:
                pass
        sample_nets = [n for n in sample_nets if n.num_addresses > 0]
    total = args.count
    made = 0
    weights = [n.num_addresses for n in sample_nets]
    while made < total:
        if sample_nets:
            net = rnd.choices(sample_nets, weights=weights, k=1)[0]
            offset = rnd.randrange(net.num_addresses)
            ip_obj = net.network_address + offset
            ip_s = str(ip_obj)
        else:
            ip_obj = ipaddress.IPv4Address(rnd.getrandbits(32))
            if not ip_obj.is_global:
                continue
            ip_s = str(ip_obj)
        if _is_excluded(ip_obj, excludes):
            continue
        port = ports[made % len(ports)] if len(ports) > 1 else ports[0]
        made += 1
        yield Target(source="random", host=ip_s, connect_ip=ip_s, port=port)


# ---------------------------------------------------------------------------
# Aternos brute
# ---------------------------------------------------------------------------

ATERNOS_BASE_WORDS = [
    "smp", "survival", "vanilla", "anarchy", "rp", "roleplay", "rpg", "server",
    "minecraft", "mc", "world", "craft", "play", "pvp", "pve", "lifesteal",
    "skyblock", "factions", "creative", "hardcore", "family", "friends", "friend",
    "private", "home", "base", "land", "club", "team", "squad", "gang", "empire",
    "kingdom", "city", "town", "village", "farm", "box", "prison", "bedwars",
    "minigames", "event", "events", "season", "new", "old", "test", "rus", "russian",
    "russia", "moscow", "spb", "top", "pro", "super", "mega", "ultra", "best", "cool",
    "fun", "chill", "cozy", "vibe", "dark", "light", "night", "moon", "sun", "star",
    "dragon", "wolf", "fox", "cat", "bear", "lion", "tiger", "shadow", "ghost", "storm",
    "fire", "ice", "water", "earth", "wind", "sky", "cloud", "angel", "demon", "king",
    "queen", "lord", "god", "hero", "legend", "magic", "pixel", "block", "cube", "pick",
    "axe", "sword", "bow", "gold", "diamond", "emerald", "nether", "end", "spawn", "hub",
    "lobby", "network", "project", "utopia", "rnd", "atlantis", "paradise", "haven",
    "sanctuary", "colony", "realm", "frontier", "outpost", "station", "zone", "space",
    "surv", "gamers", "gaming", "noobs", "legends", "chaos", "peace", "war", "army",
    "clan", "guild", "alliance", "brotherhood", "society", "community", "people",
    "vytivanie", "vyzhivanie", "anarhiya", "kub", "kubik", "mir", "mira", "drug",
    "druzya", "semya", "shkola", "lager", "smena", "serverok", "minez", "mine",
]
ATERNOS_PREFIXES = ["play", "mc", "the", "my", "ru", "rus", "russian", "top", "pro", "super", "real", "new", "old", "go", "join", "team"]
ATERNOS_SUFFIXES = ["smp", "mc", "rp", "server", "craft", "world", "land", "club", "pvp", "pve", "survival", "anarchy", "fam", "family", "team", "gang", "squad", "home", "base", "place", "time", "hub", "network", "project", "games", "play", "life"]


def build_aternos_candidates(args, quiet: bool = False) -> list[str]:
    rnd = random.Random(args.aternos_seed if args.aternos_seed is not None else args.seed)
    bases = list(ATERNOS_BASE_WORDS)
    if args.aternos_words:
        try:
            with open(args.aternos_words, "r", encoding="utf-8", errors="replace") as f:
                extra = [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
                for w in extra:
                    if w not in bases:
                        bases.append(w)
        except OSError as e:
            eprint(f"[!] не прочитал --aternos-words: {e}")

    exact: list[str] = []
    if args.aternos_names:
        try:
            with open(args.aternos_names, "r", encoding="utf-8", errors="replace") as f:
                exact = [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
        except OSError as e:
            eprint(f"[!] не прочитал --aternos-names: {e}")

    def ok(n: str) -> bool:
        return bool(re.fullmatch(r"[a-z0-9-]{3,20}", n))

    names: list[str] = []
    seen: set[str] = set()

    def add(n: str):
        if ok(n) and n not in seen:
            seen.add(n)
            names.append(n)

    for n in exact:
        add(n)

    for b in bases:
        add(b)
    # word + digits
    for b in bases:
        for i in range(0, 21):
            add(f"{b}{i}")
    # prefix + word
    for p in ATERNOS_PREFIXES:
        for b in bases:
            add(p + b)
    # word + suffix
    for b in bases:
        for s in ATERNOS_SUFFIXES:
            add(b + s)
    # популярные комбинации word+word
    top = [b for b in ["smp", "mc", "play", "my", "the", "rp", "server", "minecraft", "rus", "russian", "vanilla", "survival", "anarchy", "top", "pro", "super", "new", "old", "team", "fun", "dark", "fire", "ice", "moon", "shadow"] if b in bases]
    for a in top:
        for b in bases:
            add(a + b)

    if args.aternos_limit and len(names) > args.aternos_limit:
        names = rnd.sample(names, args.aternos_limit)
    if not quiet:
        eprint(f"[aternos] кандидатов: {len(names)}")
    return names


async def gen_aternos_targets(args, quiet: bool = False) -> AsyncIterator[Target]:
    loop = asyncio.get_running_loop()
    ips: list[str] = []
    try:
        addrs = await loop.getaddrinfo("aternos.me", 25565, family=socket.AF_INET, type=socket.SOCK_STREAM)
        for a in addrs:
            ip = a[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    if not ips:
        ips = list(ATERNOS_FALLBACK_IPS)
    names = build_aternos_candidates(args, quiet)
    for idx, name in enumerate(names):
        yield Target(source="aternos", host=f"{name}.aternos.me", connect_ip=ips[idx % len(ips)], port=25565,
                     alt_ips=tuple(ips))


async def gen_provider_targets(args, quiet: bool = False) -> AsyncIterator[Target]:
    providers = load_providers(getattr(args, "providers_file", None))
    spec = (getattr(args, "provider", None) or "all").strip()
    if spec.lower() == "all":
        names = list(providers.keys())
    else:
        names = [x.strip().lower() for x in parse_csv(spec)]
    override_ports = getattr(args, "provider_ports", None)
    for name in names:
        cfg = providers.get(name)
        if not cfg:
            if not quiet:
                eprint(f"[!] неизвестный провайдер: {name} (доступны: {', '.join(providers.keys())})")
            continue
        ptype = (cfg.get("type") or "nodes").lower()
        ports_str = override_ports or cfg.get("ports") or "25565"
        ports = parse_ports(ports_str)
        if ptype == "nodes":
            hosts = list(cfg.get("hosts") or [])
            if not quiet:
                eprint(f"[provider:{name}] нод: {len(hosts)}, портов: {len(ports)} ({ports_str})")
            async for t in gen_node_targets(hosts, ports, name, quiet):
                yield t
        elif ptype == "cidr":
            excludes = _load_excludes(args)
            cidrs = list(cfg.get("cidrs") or [])
            if not quiet:
                eprint(f"[provider:{name}] CIDR: {len(cidrs)}, портов: {len(ports)} ({ports_str})")
            for it in cidrs:
                try:
                    net = ipaddress.ip_network(it, strict=False)
                except ValueError:
                    continue
                for ip in net.hosts() if net.num_addresses > 2 else [net.network_address]:
                    if _is_excluded(ip, excludes):
                        continue
                    ip_s = str(ip)
                    for p in ports:
                        yield Target(source=name, host=ip_s, connect_ip=ip_s, port=p)


# ---------------------------------------------------------------------------
# e4mc (wildcard relay, read-only SLP)
# ---------------------------------------------------------------------------

E4MC_SAMPLE_WORDS = [
    "red", "blue", "green", "dark", "bright", "cold", "warm", "fast", "slow", "wild",
    "calm", "soft", "hard", "loud", "quiet", "old", "new", "big", "small", "tiny",
    "cat", "dog", "fox", "wolf", "bear", "lion", "owl", "duck", "frog", "fish",
    "tree", "leaf", "moss", "rock", "sand", "snow", "rain", "wind", "fire", "ice",
    "star", "moon", "sun", "sky", "lake", "pond", "hill", "cave", "path", "wood",
    "oak", "pine", "birch", "gold", "iron", "coal", "clay", "dirt", "lava", "mist",
]


def build_e4mc_candidates(args, quiet: bool = False) -> list[str]:
    rnd = random.Random(getattr(args, "seed", None))
    words = list(E4MC_SAMPLE_WORDS)
    words_file = getattr(args, "e4mc_words", None)
    if words_file:
        try:
            with open(words_file, "r", encoding="utf-8", errors="replace") as f:
                custom = [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
            if custom:
                words = custom
        except OSError as e:
            eprint(f"[!] не прочитал --e4mc-words: {e}")

    exact: list[str] = []
    names_file = getattr(args, "e4mc_names", None)
    if names_file:
        try:
            with open(names_file, "r", encoding="utf-8", errors="replace") as f:
                exact = [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
        except OSError as e:
            eprint(f"[!] не прочитал --e4mc-names: {e}")

    def ok(n: str) -> bool:
        return bool(re.fullmatch(r"[a-z0-9-]{3,40}", n))

    names: list[str] = []
    seen: set[str] = set()

    def add(n: str):
        n = n.removesuffix(".e4mc.link").removesuffix(".eu").removesuffix(".us")
        if ok(n) and n not in seen:
            seen.add(n)
            names.append(n)

    for n in exact:
        add(n)

    limit = getattr(args, "e4mc_limit", 500)
    # Если задан большой словарь, не материализуем N*N пар в памяти целиком при наличии лимита
    if limit and limit > 0 and len(words) > 60:
        attempts = 0
        max_attempts = limit * 5
        while len(names) < limit and attempts < max_attempts:
            attempts += 1
            a = rnd.choice(words)
            b = rnd.choice(words)
            if a != b:
                add(f"{a}-{b}")
    else:
        for a in words:
            for b in words:
                if a != b:
                    add(f"{a}-{b}")
        if limit and len(names) > limit:
            names = rnd.sample(names, limit)

    if not quiet:
        eprint(f"[e4mc] кандидатов: {len(names)}")
    return names


async def gen_e4mc_targets(args, quiet: bool = False) -> AsyncIterator[Target]:
    loop = asyncio.get_running_loop()
    domain = (getattr(args, "e4mc_domain", None) or "eu.e4mc.link").strip().lstrip(".")
    ips: list[str] = []
    try:
        addrs = await loop.getaddrinfo(domain, 25565, family=socket.AF_INET, type=socket.SOCK_STREAM)
        for a in addrs:
            ip = a[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception as e:
        if not quiet:
            eprint(f"[e4mc] {domain} не резолвится: {e}")
        return
    names = build_e4mc_candidates(args, quiet)
    for idx, name in enumerate(names):
        yield Target(
            source="e4mc",
            host=f"{name}.{domain}",
            connect_ip=ips[idx % len(ips)],
            port=25565,
            alt_ips=tuple(ips),
        )


async def all_targets(args, quiet: bool = False) -> AsyncIterator[Target]:
    modes = [m.strip().lower() for m in parse_csv(args.mode)]
    for m in modes:
        if m == "aurorix":
            ports = parse_ports(args.aurorix_ports)
            async for t in gen_node_targets(DEFAULT_AURORIX_NODES, ports, "aurorix", quiet):
                yield t
        elif m == "provider":
            async for t in gen_provider_targets(args, quiet):
                yield t
        elif m == "nodes":
            nodes = parse_csv(args.nodes)
            if not nodes:
                if not quiet:
                    eprint("[!] --mode nodes требует --nodes host1,host2,...")
                continue
            ports = parse_ports(args.node_ports)
            async for t in gen_node_targets(nodes, ports, "nodes", quiet):
                yield t
        elif m == "hosts":
            async for t in gen_hosts_targets(args, quiet):
                yield t
        elif m == "cidr":
            for t in gen_cidr_targets(args, quiet):
                yield t
        elif m == "random":
            for t in gen_random_targets(args, quiet):
                yield t
        elif m == "aternos":
            async for t in gen_aternos_targets(args, quiet):
                yield t
        elif m == "e4mc":
            async for t in gen_e4mc_targets(args, quiet):
                yield t
        else:
            raise SystemExit(f"неизвестный режим: {m}")


# ---------------------------------------------------------------------------
# Фильтры / сортировка
# ---------------------------------------------------------------------------

def version_matches(info: ServerInfo, version_tokens: list[str], version_regex: Optional[str], protocols: Optional[list[int]]) -> bool:
    if protocols:
        if info.protocol not in protocols:
            return False
    if version_tokens:
        v = info.version or ""
        ok = False
        for tok in version_tokens:
            pat = re.compile(r"(?<![0-9.])" + re.escape(tok) + r"(?![0-9.])", re.I)
            if pat.search(v):
                ok = True
                break
        if not ok:
            return False
    if version_regex and not re.search(version_regex, info.version or "", re.I):
        return False
    return True


def passes_basic_filters(info: ServerInfo, args, check_cracked: bool = True) -> bool:
    if info.protocol is None or info.protocol < 0:
        return False
    if check_cracked and not cracked_matches(info, cracked_mode(args)):
        return False
    if not version_matches(info, parse_csv(args.version), args.version_regex, parse_int_csv(args.protocol)):
        return False
    if args.min_online is not None and info.online < args.min_online:
        return False
    if args.max_online is not None and info.online > args.max_online:
        return False
    if args.min_slots is not None and info.max_players < args.min_slots:
        return False
    if args.max_slots is not None and info.max_players > args.max_slots:
        return False
    mc = (info.motd_clean or "").casefold()
    for sub in args.motd_contains or []:
        if sub.casefold() not in mc:
            return False
    if args.motd_regex and not re.search(args.motd_regex, info.motd_clean or "", re.I):
        return False
    if args.exclude_motd_regex and re.search(args.exclude_motd_regex, info.motd_clean or "", re.I):
        return False
    if args.source and info.source not in parse_csv(args.source):
        return False
    return True


def geo_needed(args) -> bool:
    return bool(
        getattr(args, "geo", False)
        or args.country
        or args.exclude_country
        or args.org_contains
        or args.org_exclude
        or (getattr(args, "sort", "") or "") in ("country", "city", "org")
    )


def country_match(info: ServerInfo, wanted: list[str]) -> bool:
    cc = (info.country_code or "").lower()
    cn = (info.country or "").lower()
    for w in wanted:
        wl = w.strip().lower()
        if not wl:
            continue
        if cc == wl or wl in cn:
            return True
    return False


def passes_geo_filters(info: ServerInfo, args) -> bool:
    wanted = parse_csv(args.country)
    if wanted and not country_match(info, wanted):
        return False
    excl = parse_csv(args.exclude_country)
    if excl and country_match(info, excl):
        return False
    hay = " ".join([info.org or "", info.isp or "", info.asn or ""]).casefold()
    for sub in args.org_contains or []:
        if sub.casefold() not in hay:
            return False
    for sub in args.org_exclude or []:
        if sub.casefold() in hay:
            return False
    return True


def sort_infos(infos: list[ServerInfo], sort_key: str, order: str) -> list[ServerInfo]:
    reverse = order == "desc"
    if sort_key in ("online", "players"):
        key = lambda s: (s.online, s.max_players, s.host, s.port)
    elif sort_key == "slots":
        key = lambda s: (s.max_players, s.online, s.host, s.port)
    elif sort_key == "ping":
        key = lambda s: (s.ping_ms, s.host, s.port)
    elif sort_key == "motd":
        key = lambda s: ((s.motd_clean or "").casefold(), s.host, s.port)
    elif sort_key == "version":
        key = lambda s: ((s.version or "").casefold(), s.host, s.port)
    elif sort_key == "country":
        key = lambda s: ((s.country or "").casefold(), (s.city or "").casefold(), s.host, s.port)
    elif sort_key == "city":
        key = lambda s: ((s.city or "").casefold(), s.host, s.port)
    elif sort_key == "org":
        key = lambda s: ((s.org or s.isp or "").casefold(), s.host, s.port)
    elif sort_key == "source":
        key = lambda s: ((s.source or "").casefold(), s.host, s.port)
    elif sort_key == "last_seen":
        key = lambda s: (s.last_seen or "", s.host, s.port)
    elif sort_key == "address":
        key = lambda s: (s.host, s.port)
    else:
        key = lambda s: (s.online, s.max_players, s.host, s.port)
    if sort_key in ("address",) and order == "desc":
        reverse = True
    return sorted(infos, key=key, reverse=reverse)


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    ip TEXT,
    source TEXT,
    version TEXT,
    protocol INTEGER,
    online INTEGER,
    max_players INTEGER,
    motd TEXT,
    motd_clean TEXT,
    ping_ms REAL,
    icon INTEGER,
    enforces_secure_chat INTEGER,
    offline_mode INTEGER,
    players_sample TEXT,
    country TEXT,
    country_code TEXT,
    region TEXT,
    city TEXT,
    isp TEXT,
    org TEXT,
    asn TEXT,
    first_seen TEXT,
    last_seen TEXT,
    raw_status TEXT,
    PRIMARY KEY (host, port)
);
CREATE TABLE IF NOT EXISTS geo_cache (
    ip TEXT PRIMARY KEY,
    country TEXT,
    country_code TEXT,
    region TEXT,
    city TEXT,
    isp TEXT,
    org TEXT,
    asn TEXT,
    updated TEXT
);
"""


class DB:
    def __init__(self, path: str):
        d = os.path.dirname(os.path.abspath(path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DB_SCHEMA)
        # миграция старых баз: добавляем offline_mode, если колонки ещё нет
        try:
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(servers)")}
            if "offline_mode" not in cols:
                self.conn.execute("ALTER TABLE servers ADD COLUMN offline_mode INTEGER")
        except Exception:
            pass
        self.conn.commit()

    def close(self):
        try:
            self.conn.commit()
            self.conn.close()
        except Exception:
            pass

    def upsert_servers(self, infos: list[ServerInfo]):
        if not infos:
            return
        now = now_iso()
        cur = self.conn.cursor()
        rows = []
        for s in infos:
            esc = None if s.enforces_secure_chat is None else (1 if s.enforces_secure_chat else 0)
            om = None if s.offline_mode is None else (1 if s.offline_mode else 0)
            rows.append((
                s.host, s.port, s.ip, s.source, s.version, s.protocol, s.online, s.max_players,
                s.motd, s.motd_clean, s.ping_ms, 1 if s.icon else 0, esc, om,
                json.dumps(s.players_sample, ensure_ascii=False),
                s.country, s.country_code, s.region, s.city, s.isp, s.org, s.asn,
                s.first_seen or now, s.last_seen or now, s.raw_status,
            ))
        cur.executemany(
            """
            INSERT INTO servers (
                host, port, ip, source, version, protocol, online, max_players,
                motd, motd_clean, ping_ms, icon, enforces_secure_chat, offline_mode, players_sample,
                country, country_code, region, city, isp, org, asn,
                first_seen, last_seen, raw_status
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(host, port) DO UPDATE SET
                ip=excluded.ip,
                source=excluded.source,
                version=excluded.version,
                protocol=excluded.protocol,
                online=excluded.online,
                max_players=excluded.max_players,
                motd=excluded.motd,
                motd_clean=excluded.motd_clean,
                ping_ms=excluded.ping_ms,
                icon=excluded.icon,
                enforces_secure_chat=excluded.enforces_secure_chat,
                offline_mode=COALESCE(excluded.offline_mode, servers.offline_mode),
                players_sample=excluded.players_sample,
                country=COALESCE(NULLIF(excluded.country,''), servers.country),
                country_code=COALESCE(NULLIF(excluded.country_code,''), servers.country_code),
                region=COALESCE(NULLIF(excluded.region,''), servers.region),
                city=COALESCE(NULLIF(excluded.city,''), servers.city),
                isp=COALESCE(NULLIF(excluded.isp,''), servers.isp),
                org=COALESCE(NULLIF(excluded.org,''), servers.org),
                asn=COALESCE(NULLIF(excluded.asn,''), servers.asn),
                last_seen=excluded.last_seen,
                raw_status=excluded.raw_status
            """,
            rows,
        )
        self.conn.commit()

    def load_servers(self) -> list[ServerInfo]:
        cur = self.conn.execute("SELECT * FROM servers")
        out: list[ServerInfo] = []
        for r in cur.fetchall():
            sample = []
            try:
                sample = json.loads(r["players_sample"] or "[]")
            except Exception:
                pass
            esc = r["enforces_secure_chat"]
            om = r["offline_mode"] if "offline_mode" in r.keys() else None
            out.append(ServerInfo(
                host=r["host"], port=r["port"], ip=r["ip"] or "", source=r["source"] or "",
                version=r["version"] or "", protocol=int(r["protocol"]) if r["protocol"] is not None else -1,
                online=int(r["online"] or 0), max_players=int(r["max_players"] or 0),
                motd=r["motd"] or "", motd_clean=r["motd_clean"] or "", ping_ms=float(r["ping_ms"] or 0),
                icon=bool(r["icon"]), enforces_secure_chat=(bool(esc) if esc is not None else None),
                offline_mode=(bool(om) if om is not None else None),
                players_sample=sample, country=r["country"] or "", country_code=r["country_code"] or "",
                region=r["region"] or "", city=r["city"] or "", isp=r["isp"] or "", org=r["org"] or "",
                asn=r["asn"] or "", first_seen=r["first_seen"] or "", last_seen=r["last_seen"] or "",
                raw_status=r["raw_status"] or "",
            ))
        return out

    def get_geo_cache(self) -> dict[str, dict]:
        out = {}
        for r in self.conn.execute("SELECT * FROM geo_cache"):
            out[r["ip"]] = {
                "country": r["country"] or "", "country_code": r["country_code"] or "",
                "region": r["region"] or "", "city": r["city"] or "",
                "isp": r["isp"] or "", "org": r["org"] or "", "asn": r["asn"] or "",
            }
        return out

    def save_geo_cache(self, cache: dict[str, dict]):
        now = now_iso()
        cur = self.conn.cursor()
        cur.executemany(
            """INSERT INTO geo_cache(ip,country,country_code,region,city,isp,org,asn,updated)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET
                 country=excluded.country, country_code=excluded.country_code,
                 region=excluded.region, city=excluded.city, isp=excluded.isp,
                 org=excluded.org, asn=excluded.asn, updated=excluded.updated""",
            [(ip, g.get("country", ""), g.get("country_code", ""), g.get("region", ""),
              g.get("city", ""), g.get("isp", ""), g.get("org", ""), g.get("asn", ""), now)
             for ip, g in cache.items()],
        )
        self.conn.commit()


# ---------------------------------------------------------------------------
# Геолокация (ip-api.com batch, без ключа; кэш в БД)
# ---------------------------------------------------------------------------

def geo_enrich(infos: list[ServerInfo], db: Optional[DB], quiet: bool = False) -> None:
    if not infos:
        return
    cache: dict[str, dict] = db.get_geo_cache() if db else {}
    need_ips: list[str] = []
    seen = set()
    for s in infos:
        if not s.ip or s.host.endswith(".aternos.me"):
            continue
        if s.ip in seen:
            continue
        seen.add(s.ip)
        try:
            if not ipaddress.ip_address(s.ip).is_global:
                continue
        except ValueError:
            continue
        if s.ip not in cache:
            need_ips.append(s.ip)

    fields = "status,message,country,countryCode,regionName,city,isp,org,as,query"
    url = f"http://ip-api.com/batch?fields={fields}&lang=en"
    for start in range(0, len(need_ips), 100):
        chunk = need_ips[start : start + 100]
        try:
            body = json.dumps([{"query": ip} for ip in chunk]).encode("utf-8")
            req = urllib.request.Request(
                url, data=body, headers={"Content-Type": "application/json", "User-Agent": f"mcfinder/{APP_VERSION}"}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            if isinstance(data, list):
                for item in data:
                    if item.get("status") == "success" and item.get("query"):
                        cache[item["query"]] = {
                            "country": item.get("country") or "",
                            "country_code": item.get("countryCode") or "",
                            "region": item.get("regionName") or "",
                            "city": item.get("city") or "",
                            "isp": item.get("isp") or "",
                            "org": item.get("org") or "",
                            "asn": item.get("as") or "",
                        }
        except Exception as e:
            if not quiet:
                eprint(f"[geo] ошибка ip-api: {e}")
            break
        if db:
            try:
                db.save_geo_cache(cache)
            except Exception:
                pass
        if start + 100 < len(need_ips):
            time.sleep(1.3)  # лимит бесплатного ip-api

    for s in infos:
        g = cache.get(s.ip) if s.ip else None
        if g and not s.host.endswith(".aternos.me"):
            s.country = g.get("country", "")
            s.country_code = g.get("country_code", "")
            s.region = g.get("region", "")
            s.city = g.get("city", "")
            s.isp = g.get("isp", "")
            s.org = g.get("org", "")
            s.asn = g.get("asn", "")
    if db:
        # обновляем geo в уже сохранённых строках
        try:
            now = now_iso()
            cur = db.conn.cursor()
            for ip, g in cache.items():
                cur.execute(
                    """UPDATE servers SET country=?, country_code=?, region=?, city=?, isp=?, org=?, asn=?
                       WHERE ip=? AND host NOT LIKE '%.aternos.me'""",
                    (g.get("country", ""), g.get("country_code", ""), g.get("region", ""), g.get("city", ""),
                     g.get("isp", ""), g.get("org", ""), g.get("asn", ""), ip),
                )
            db.conn.commit()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Вывод
# ---------------------------------------------------------------------------

def _char_width(ch: str) -> int:
    cat = unicodedata.category(ch)
    if cat in ("Mn", "Me", "Cf"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def _disp_width(s: str) -> int:
    return sum(_char_width(ch) for ch in (s or ""))


def truncate(s: str, width: int) -> str:
    s = s or ""
    if _disp_width(s) <= width:
        return s
    out = []
    cur = 0
    limit = max(0, width - 1)
    for ch in s:
        cw = _char_width(ch)
        if cur + cw > limit:
            break
        out.append(ch)
        cur += cw
    return "".join(out) + "…"


def _pad_disp(s: str, width: int) -> str:
    pad = max(0, width - _disp_width(s))
    return s + (" " * pad)


def display_rows(infos: list[ServerInfo], args, show_geo: bool):
    rows = []
    ver_max = 28
    for i, s in enumerate(infos, 1):
        addr = f"{s.host}:{s.port}" if s.port != 25565 else s.host
        ver_clean = clean_motd(s.version)
        if s.protocol >= 0:
            proto_suf = f" ({s.protocol})"
            if ver_clean:
                ver = truncate(ver_clean, max(8, ver_max - len(proto_suf))) + proto_suf
            else:
                ver = f"-{proto_suf}"
        else:
            ver = truncate(ver_clean, ver_max) if ver_clean else "-"
        players = f"{s.online}/{s.max_players}"
        ping = f"{s.ping_ms:.0f}ms" if s.ping_ms else "-"
        if s.offline_mode is True:
            mode = "offline"
        elif s.offline_mode is False:
            mode = "online"
        else:
            mode = "?"
        geo = ""
        if show_geo:
            cc = s.country_code or ""
            city = s.city or ""
            geo = truncate(clean_motd(cc + (" " + city if city else "")), 18) or "-"
        motd_raw = clean_motd(s.motd_clean or s.motd or "")
        motd = truncate(motd_raw, args.motd_width)
        rows.append([str(i), addr, ver, players, ping, mode, geo, motd])

    if show_geo:
        headers = ["#", "Address", "Version", "Online", "Ping", "Mode", "Country", "MOTD"]
    else:
        headers = ["#", "Address", "Version", "Online", "Ping", "Mode", "MOTD"]
        rows = [[r[0], r[1], r[2], r[3], r[4], r[5], r[7]] for r in rows]

    widths = [_disp_width(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], _disp_width(c))

    def fmt(r):
        return "  ".join(_pad_disp(c, widths[i]) for i, c in enumerate(r)).rstrip()

    print(fmt(headers))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print(fmt(r))


def write_json(path: str, infos: list[ServerInfo]):
    data = []
    for s in infos:
        d = asdict(s)
        # raw_status в JSON-выгрузку не тащим, чтобы файл не пух
        d.pop("raw_status", None)
        data.append(d)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_csv(path: str, infos: list[ServerInfo]):
    cols = [
        "host", "port", "ip", "source", "version", "protocol", "online", "max_players",
        "ping_ms", "offline_mode", "motd_clean", "country", "country_code", "city", "region", "isp", "org", "asn",
        "first_seen", "last_seen",
    ]
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for s in infos:
            w.writerow(asdict(s))


# ---------------------------------------------------------------------------
# Движок сканирования
# ---------------------------------------------------------------------------

async def run_scan_engine(
    args,
    targets: AsyncIterator[Target],
    concurrency: int,
    timeout: float,
    hproto: int,
    quiet: bool,
    db: Optional[DB] = None,
    connect_timeout: Optional[float] = None,
    per_ip: Optional[int] = None,
) -> tuple[list[ServerInfo], list[ServerInfo], Counter, list[str]]:
    queue: asyncio.Queue = asyncio.Queue(maxsize=max(200, concurrency * 3))
    all_found: list[ServerInfo] = []
    matched: list[ServerInfo] = []
    pending_flush: list[ServerInfo] = []
    aternos_offline: list[str] = []
    probe_scan = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    stats = Counter(scanned=0, mc=0, matched=0, offline=0, invalid=0, noresp=0, closed=0, timeout=0)

    def flush_db():
        if db is not None and pending_flush:
            batch = list(pending_flush)
            pending_flush.clear()
            try:
                db.upsert_servers(batch)
            except Exception as e:
                if not quiet:
                    eprint(f"[!] ошибка записи батча в БД: {e}")

    async def process_target(t: Target):
        info, err = await ping_mc(t.connect_ip, t.port, t.host, hproto, timeout, connect_timeout=connect_timeout)
        if info is None and t.alt_ips:
            for alt in t.alt_ips:
                if alt == t.connect_ip:
                    continue
                info, err = await ping_mc(alt, t.port, t.host, hproto, timeout, connect_timeout=connect_timeout)
                if info is not None:
                    t.connect_ip = alt
                    break
        stats["scanned"] += 1
        if info is not None:
            info.source = t.source
            if t.source == "aternos" and info.protocol < 0:
                vlow = (info.version or "").casefold()
                if "offline" in vlow:
                    stats["offline"] += 1
                    if args.aternos_show_offline:
                        aternos_offline.append(t.host)
                else:
                    stats["invalid"] += 1
            else:
                stats["mc"] += 1
                all_found.append(info)
                if db is not None:
                    pending_flush.append(info)
                    if len(pending_flush) >= 100:
                        flush_db()
                if passes_basic_filters(info, args, check_cracked=not probe_scan):
                    stats["matched"] += 1
                    matched.append(info)
        else:
            stats["noresp"] += 1
            if err == "closed":
                stats["closed"] += 1
            elif err == "timeout":
                stats["timeout"] += 1

    done_evt = asyncio.Event()
    t0 = time.time()

    async def ticker():
        while not done_evt.is_set():
            try:
                await asyncio.wait_for(done_evt.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                flush_db()
                if not quiet:
                    el = time.time() - t0
                    rate = stats["scanned"] / el if el > 0 else 0
                    eprint(
                        f"[{el:6.0f}s] scanned={stats['scanned']} mc={stats['mc']} matched={stats['matched']} "
                        f"closed={stats['closed']} timeout={stats['timeout']} ({rate:.0f}/s)"
                    )

    tick_task = asyncio.create_task(ticker())

    if per_ip is not None and per_ip > 0:
        # Честный per-IP планировщик:
        #  - не больше per_ip одновременных запросов на один IP (защита от DDoS-троттлинга и потери пакетов),
        #  - медленная нода не блокирует воркеры остальных нод,
        #  - общий потолок задаётся global_sem.
        global_sem = asyncio.Semaphore(max(1, concurrency))
        ip_queues: dict[str, asyncio.Queue] = {}
        ip_workers: list[asyncio.Task] = []
        overflow_sems: dict[str, asyncio.Semaphore] = {}
        overflow_queue: Optional[asyncio.Queue] = None
        max_dedicated_ips = 256

        async def ip_worker(q: asyncio.Queue):
            while True:
                t = await q.get()
                if t is None:
                    q.task_done()
                    break
                try:
                    async with global_sem:
                        await process_target(t)
                finally:
                    q.task_done()

        async def overflow_worker(q: asyncio.Queue):
            while True:
                t = await q.get()
                if t is None:
                    q.task_done()
                    break
                try:
                    sem = overflow_sems.setdefault(t.connect_ip, asyncio.Semaphore(per_ip))
                    async with sem:
                        async with global_sem:
                            await process_target(t)
                finally:
                    q.task_done()

        async def producer_per_ip():
            nonlocal overflow_queue
            try:
                async for t in targets:
                    ip = t.connect_ip
                    q = ip_queues.get(ip)
                    if q is None:
                        if len(ip_queues) < max_dedicated_ips:
                            q = asyncio.Queue()
                            ip_queues[ip] = q
                            for _ in range(per_ip):
                                ip_workers.append(asyncio.create_task(ip_worker(q)))
                        else:
                            if overflow_queue is None:
                                overflow_queue = asyncio.Queue(maxsize=max(200, concurrency * 3))
                                for _ in range(concurrency):
                                    ip_workers.append(asyncio.create_task(overflow_worker(overflow_queue)))
                            await overflow_queue.put(t)
                            continue
                    await q.put(t)
            except Exception as e:
                if not quiet:
                    eprint(f"[!] ошибка генератора целей: {e}")
            finally:
                for q in ip_queues.values():
                    for _ in range(per_ip):
                        await q.put(None)
                if overflow_queue is not None:
                    for _ in range(concurrency):
                        await overflow_queue.put(None)

        prod_task = asyncio.create_task(producer_per_ip())
        try:
            await prod_task
            if ip_workers:
                await asyncio.gather(*ip_workers)
        finally:
            done_evt.set()
            for task in ip_workers:
                if not task.done():
                    task.cancel()
            if ip_workers:
                await asyncio.gather(*ip_workers, return_exceptions=True)
            flush_db()
            tick_task.cancel()
            try:
                await tick_task
            except (asyncio.CancelledError, Exception):
                pass
        return all_found, matched, stats, aternos_offline

    async def producer():
        try:
            async for t in targets:
                await queue.put(t)
        except Exception as e:
            if not quiet:
                eprint(f"[!] ошибка генератора целей: {e}")
        finally:
            for _ in range(concurrency):
                await queue.put(None)

    async def worker():
        while True:
            t = await queue.get()
            if t is None:
                queue.task_done()
                break
            try:
                await process_target(t)
            finally:
                queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(concurrency)]
    prod_task = asyncio.create_task(producer())
    try:
        await asyncio.gather(*workers)
        await prod_task
    finally:
        done_evt.set()
        flush_db()
        tick_task.cancel()
        try:
            await tick_task
        except (asyncio.CancelledError, Exception):
            pass
    return all_found, matched, stats, aternos_offline


# ---------------------------------------------------------------------------
# Args
# ---------------------------------------------------------------------------

def add_filter_args(p: argparse.ArgumentParser):
    g = p.add_argument_group("Фильтры")
    g.add_argument("--version", help="версия(и) через запятую: '26.2' или '26.2,26.3' (по вхождению с границами цифр)")
    g.add_argument("--version-regex", help="regex по version.name")
    g.add_argument("--protocol", help="протокол(ы) через запятую: 776 или 776,777")
    g.add_argument("--min-online", type=int, help="мин. игроков онлайн")
    g.add_argument("--max-online", type=int, help="макс. игроков онлайн")
    g.add_argument("--min-slots", type=int, help="мин. слотов (max players)")
    g.add_argument("--max-slots", type=int, help="макс. слотов")
    g.add_argument("--motd-contains", action="append", default=[], help="подстрока в MOTD (можно несколько раз)")
    g.add_argument("--motd-regex", help="regex по очищенному MOTD (без цветовых кодов)")
    g.add_argument("--exclude-motd-regex", help="исключить по regex MOTD")
    g.add_argument("--country", help="страны через запятую: RU,BY,KZ или Russia (нужна геолокация)")
    g.add_argument("--exclude-country", help="исключить страны через запятую")
    g.add_argument("--org-contains", action="append", default=[], help="подстрока в org/isp/asn (хостинг/провайдер)")
    g.add_argument("--org-exclude", action="append", default=[], help="исключить по org/isp/asn")
    g.add_argument("--source", help="фильтр по источнику: aurorix,aternos,random,cidr,hosts,nodes,breakblocks,newmcs,serverlist")
    g.add_argument("--cracked", default="any", choices=["any", "only", "no", "true", "false"],
                   help="режим входа: any — все; only/true — только пиратские (offline-mode); no/false — только online-mode")
    g.add_argument("--probe-cracked", action="store_true",
                   help="определять offline-mode живым login-probe (при --cracked only/no включается сам)")
    g.add_argument("--geo", action="store_true", help="обогатить результаты геоданными (ip-api.com) и показать колонку Country")
    g.add_argument("--sort", default="online",
                   choices=["online", "players", "slots", "ping", "motd", "version", "country", "city", "org", "source", "last_seen", "address"],
                   help="сортировка (по умолчанию online)")
    g.add_argument("--order", default="desc", choices=["asc", "desc"], help="направление сортировки (по умолчанию desc)")
    g.add_argument("--limit-results", type=int, help="показать/сохранить только первые N после сортировки")
    g.add_argument("--motd-width", type=int, default=60, help="ширина колонки MOTD в таблице (по умолчанию 60)")
    g.add_argument("--out", help="сохранить результаты в JSON")
    g.add_argument("--csv", help="сохранить результаты в CSV")
    g.add_argument("--quiet", action="store_true", help="не печатать прогресс")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcfinder.py",
        description="Minecraft Java server finder/scanner (stdlib only)",
    )
    parser.add_argument("--version-app", action="version", version=f"mcfinder {APP_VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan", help="сканировать сеть/хосты и вывести результаты")
    add_filter_args(ps)
    ps.add_argument("--mode", required=True,
                    help="режимы через запятую: provider,aurorix,nodes,random,cidr,hosts,aternos,e4mc")
    ps.add_argument("--db", help="SQLite-база для накопления результатов (опционально)")
    ps.add_argument("--concurrency", type=int, help="число одновременных проверок (по умолчанию авто)")
    ps.add_argument("--per-ip", type=int, help="макс. одновременных проверок на один IP (для aurorix/nodes/provider по умолчанию 3)")
    ps.add_argument("--timeout", type=float, help="таймаут чтения ответа Minecraft, сек (по умолчанию авто)")
    ps.add_argument("--connect-timeout", type=float, help="таймаут TCP-подключения, сек (по умолчанию авто, безопасно 0.9)")
    ps.add_argument("--handshake-protocol", type=int, default=776, help="protocol в handshake (по умолчанию 776)")
    ps.add_argument("--default-port", type=int, default=25565, help="порт для hosts без :port (по умолчанию 25565)")
    ps.add_argument("--ports", default="25565", help="порты для random/cidr: 25565 или 25565,25566 или 25500-25999")
    # provider presets
    ps.add_argument("--provider", default="all", help="имя пресета из providers.json (или 'all', либо через запятую)")
    ps.add_argument("--providers-file", help=f"JSON-файл с пресетами хостингов (по умолчанию {DEFAULT_PROVIDERS_FILE})")
    ps.add_argument("--provider-ports", help="переопределить диапазон портов для режима provider")
    # aurorix
    ps.add_argument("--aurorix-ports", default="25000-25999", help="диапазон портов для режима aurorix (по умолчанию 25000-25999)")
    # nodes
    ps.add_argument("--nodes", help="свои ноды через запятую: d13.aurorix.net,node.example.org")
    ps.add_argument("--node-ports", default="25500-25999", help="диапазон портов для режима nodes")
    # hosts
    ps.add_argument("--hosts", help="список host[:port] через запятую")
    ps.add_argument("--hosts-file", help="файл со списком host[:port] (по строке)")
    # cidr
    ps.add_argument("--cidrs", help="CIDR через запятую: 1.2.3.0/24,5.6.7.0/24")
    ps.add_argument("--cidr-file", help="файл с CIDR (по строке)")
    # random
    ps.add_argument("--count", type=int, default=1000, help="сколько случайных IP:port проверить в режиме random")
    ps.add_argument("--seed", type=int, help="seed для random/aternos")
    ps.add_argument("--sample-cidrs", help="случайно выбирать IP только из этих CIDR (через запятую)")
    ps.add_argument("--sample-cidrs-file", help="файл с CIDR для случайной выборки")
    ps.add_argument("--exclude-file", help="файл с IP/CIDR для исключения")
    # aternos
    ps.add_argument("--aternos-words", help="файл с базовыми словами для генерации имён Aternos")
    ps.add_argument("--aternos-names", help="файл с готовыми именами Aternos (без .aternos.me)")
    ps.add_argument("--aternos-limit", type=int, default=1500, help="макс. число имён Aternos (0 = без лимита, по умолчанию 1500)")
    ps.add_argument("--aternos-seed", type=int, help="seed выбора имён Aternos")
    ps.add_argument("--aternos-show-offline", action="store_true", help="показать существующие, но оффлайн Aternos-имена")
    # e4mc
    ps.add_argument("--e4mc-domain", default="eu.e4mc.link", help="relay-домен e4mc (по умолчанию eu.e4mc.link)")
    ps.add_argument("--e4mc-words", help="файл со словами для генерации пар word1-word2 (по одному на строку)")
    ps.add_argument("--e4mc-names", help="файл с точными сабдоменами word1-word2 (без .eu.e4mc.link)")
    ps.add_argument("--e4mc-limit", type=int, default=500, help="макс. число комбинаций e4mc (0 = без лимита, по умолчанию 500)")

    pq = sub.add_parser("query", help="выбрать/отсортировать сервера из SQLite без скана")
    add_filter_args(pq)
    pq.add_argument("--db", required=True, help="SQLite-база, созданная командой scan --db")
    pq.add_argument("--verify", action="store_true", help="живой SLP-пинг найденных серверов (отсеять оффлайн)")

    pss = sub.add_parser("serverseeker", help="поиск серверов через официальный API ServerSeeker (нужен API-ключ)")
    add_filter_args(pss)
    pss.add_argument("--api-key", help="API-ключ ServerSeeker (или переменная SERVERSEEKER_API_KEY)")
    pss.add_argument("--api-url", default="https://api.serverseeker.net/v1/servers", help="URL эндпоинта /servers")
    pss.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    pss.add_argument("--online-after", type=int, help="искать серверы, замеченные после этого unix timestamp")
    pss.add_argument("--lan", action="store_true", help="быстрый фильтр LAN (online>=1, 8 слотов, ' - ' в MOTD)")

    pbb = sub.add_parser("breakblocks", help="поиск серверов через API BreakBlocks (https://breakblocks.com)")
    add_filter_args(pbb)
    pbb.add_argument("--api-key", help="API-ключ BreakBlocks (опц., или env BREAKBLOCKS_API_KEY)")
    pbb.add_argument("--api-url", default="https://api.breakblocks.com/api/v0.1/servers/find", help="URL эндпоинта /servers/find")
    pbb.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    pbb.add_argument("--lan", action="store_true", help="быстрый фильтр LAN (online>=1, 8 слотов, ' - ' в MOTD)")
    pbb.add_argument("--region", help="регион BreakBlocks: EU,NA,AS,SA,OC,AF")
    pbb.add_argument("--bb-sort", choices=["users", "last_ping", "updated", "version", "address", "port"], help="сортировка на стороне BreakBlocks")
    pbb.add_argument("--bb-pages", type=int, default=2, help="сколько страниц по 20 забирать (для --cracked only бесплатно доступно 2, по умолчанию 2)")
    pbb.add_argument("--bb-limit", type=int, default=20, help="записей на страницу (по умолчанию 20)")
    pbb.add_argument("--max-age", type=int, default=30, help="максимальный возраст записи в днях (по умолчанию 30)")
    pbb.add_argument("--sweep", action="store_true", help="собрать несколько выборок (регионы/версии) с паузами без 429")
    pbb.add_argument("--verify", action="store_true", help="живой SLP-пинг + login-probe (отсеять оффлайн/устаревшие)")
    pbb.add_argument("--concurrency", type=int, default=20, help="потоков живой проверки (по умолчанию 20)")

    pn = sub.add_parser("newmcs", help="поиск через открытый API newminecraftservers.net (есть family=cracked: 1000+ пиратских серверов)")
    add_filter_args(pn)
    pn.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    pn.add_argument("--verify", action="store_true", help="живой SLP-пинг + login-probe (отсеять оффлайн/устаревшие)")
    pn.add_argument("--concurrency", type=int, default=20, help="потоков живой проверки (по умолчанию 20)")
    pn.add_argument("--nms-url", default="https://newminecraftservers.net/api/v1/servers", help="URL эндпоинта /servers")
    pn.add_argument("--nms-pages", type=int, default=10, help="сколько страниц по 25 забрать (0 = все, по умолчанию 10)")
    pn.add_argument("--nms-sort", choices=["ranked", "newest", "votes", "relevance", "random"], default="ranked", help="сортировка на стороне API (по умолчанию ranked)")
    pn.add_argument("--nms-search", help="поиск по тексту (q), напр. 'анарх' или 'smp'")
    pn.add_argument("--nms-mode", help="режим/жанр (mode), напр. anarchy, survival, smp")
    pn.add_argument("--nms-include-offline", action="store_true", help="не фильтровать outcome=online на стороне API")

    psl = sub.add_parser("serverlist", help="поиск пиратских серверов с serverlist.net (RU-мониторинг, тег «пиратские»)")
    add_filter_args(psl)
    psl.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    psl.add_argument("--verify", action="store_true", help="живой SLP-пинг + login-probe (отсеять оффлайн/устаревшие)")
    psl.add_argument("--concurrency", type=int, default=20, help="потоков живой проверки (по умолчанию 20)")
    psl.add_argument("--sl-base", default="https://serverlist.net/ru/minecraft-servery/piratskie", help="URL списка пиратских серверов")
    psl.add_argument("--sl-sort", default="players", choices=["players", "votes", "uptime", "newest"], help="сортировка списка (по умолчанию players)")
    psl.add_argument("--sl-pages", type=int, default=4, help="сколько страниц по 24 забрать (0 = все, по умолчанию 4)")

    pcr = sub.add_parser("cracked", help="найти пиратские сервера с игроками: BreakBlocks + newmcs + serverlist + живая проверка/probe")
    add_filter_args(pcr)
    pcr.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    pcr.add_argument("--sources", default="breakblocks,newmcs,serverlist", help="источники через запятую: breakblocks,newmcs,serverlist")
    pcr.add_argument("--no-verify", action="store_true", help="не делать живой SLP-пинг (быстро, но данные могут быть устаревшими)")
    pcr.add_argument("--concurrency", type=int, default=30, help="потоков живой проверки (по умолчанию 30)")
    pcr.add_argument("--max-age", type=int, default=30, help="BreakBlocks: максимальный возраст записи в днях (по умолчанию 30)")
    pcr.add_argument("--bb-pages", type=int, default=2, help="BreakBlocks: страниц (по умолчанию 2)")
    pcr.add_argument("--bb-limit", type=int, default=20, help="BreakBlocks: записей на страницу (по умолчанию 20)")
    pcr.add_argument("--bb-url", help="URL BreakBlocks /servers/find (по умолчанию стандартный)")
    pcr.add_argument("--api-key", help="API-ключ BreakBlocks (опц., или env BREAKBLOCKS_API_KEY)")
    pcr.add_argument("--bb-sweep", action="store_true", help="BreakBlocks: несколько выборок (регионы/версии)")
    pcr.add_argument("--nms-url", default="https://newminecraftservers.net/api/v1/servers", help="URL API newminecraftservers")
    pcr.add_argument("--nms-pages", type=int, default=0, help="newmcs: страниц по 25 (0 = все, по умолчанию все)")
    pcr.add_argument("--nms-sort", choices=["ranked", "newest", "votes", "relevance", "random"], default="ranked", help="newmcs: сортировка")
    pcr.add_argument("--nms-search", help="newmcs: поиск по тексту (q)")
    pcr.add_argument("--nms-mode", help="newmcs: режим/жанр (mode)")
    pcr.add_argument("--nms-include-offline", action="store_true", help="newmcs: не фильтровать outcome=online")
    pcr.add_argument("--sl-base", default="https://serverlist.net/ru/minecraft-servery/piratskie", help="URL списка serverlist.net")
    pcr.add_argument("--sl-sort", default="players", choices=["players", "votes", "uptime", "newest"], help="serverlist: сортировка")
    pcr.add_argument("--sl-pages", type=int, default=4, help="serverlist: сколько страниц по 24 (по умолчанию 4)")

    psh = sub.add_parser("shodan", help="поиск серверов через официальный Shodan API (нужен SHODAN_API_KEY)")
    add_filter_args(psh)
    psh.add_argument("--api-key", help="API-ключ Shodan (или env SHODAN_API_KEY)")
    psh.add_argument("--shodan-query", help="произвольный запрос Shodan (переопределяет автогенерацию)")
    psh.add_argument("--db", help="SQLite-база для сохранения найденных серверов")
    psh.add_argument("--lan", action="store_true", help="быстрый запрос и фильтр LAN (online>=1, 8 слотов, ' - ' в MOTD)")
    psh.add_argument("--verify", action="store_true", help="живой SLP-пинг найденных серверов (отсеять оффлайн)")

    pasn = sub.add_parser("asn", help="получить IPv4 CIDR по номерам ASN через бесплатный RIPEstat API")
    pasn.add_argument("--asn", required=True, help="номера AS через запятую, напр. 24940,16276,20473")
    pasn.add_argument("--out-file", default="asn_cidrs.txt", help="куда сохранить список CIDR (по строке)")
    pasn.add_argument("--min-prefix", type=int, default=16, help="игнорировать слишком широкие префиксы меньше /N (по умолчанию /16)")
    pasn.add_argument("--quiet", action="store_true", help="не печатать прогресс")

    pref = sub.add_parser("refresh", help="перепинговать уже сохранённые серверы в SQLite и показать только живые")
    add_filter_args(pref)
    pref.add_argument("--db", required=True, help="SQLite-база для обновления")
    pref.add_argument("--concurrency", type=int, default=30, help="потоков живой проверки (по умолчанию 30)")
    pref.add_argument("--lan", action="store_true", help="проверять/показывать только LAN-кандидатов")

    sub.add_parser("menu", help="запустить интерактивное меню")
    return parser


# ---------------------------------------------------------------------------
# Интерактивное меню
# ---------------------------------------------------------------------------

def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            h = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(h, ctypes.byref(mode)):
                kernel32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                return True
        except Exception:
            return False
    return True


class _Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, t: str) -> str: return self._c("1", t)
    def dim(self, t: str) -> str: return self._c("2", t)
    def cyan(self, t: str) -> str: return self._c("36", t)
    def green(self, t: str) -> str: return self._c("32", t)
    def yellow(self, t: str) -> str: return self._c("33", t)
    def red(self, t: str) -> str: return self._c("31", t)
    def title(self, t: str) -> str: return self._c("1;36", t)


def _clear_screen(enabled: bool):
    if enabled:
        print("\033[2J\033[H", end="")
    else:
        print("\n" * 2)


def _prompt_str(label: str, current: Optional[str] = None, allow_clear: bool = True) -> Optional[str]:
    cur_txt = f" [{current}]" if current not in (None, "") else ""
    hint = " (Enter = оставить, - = очистить)" if (allow_clear and current) else ""
    try:
        raw = input(f"  {label}{cur_txt}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        return current
    if raw == "":
        return current
    if allow_clear and raw == "-":
        return None
    return raw


def _prompt_int(label: str, current: Optional[int] = None, allow_clear: bool = True) -> Optional[int]:
    while True:
        cur_txt = f" [{current}]" if current is not None else ""
        hint = " (Enter = оставить, - = сброс)" if (allow_clear and current is not None) else ""
        try:
            raw = input(f"  {label}{cur_txt}{hint}: ").strip()
        except (EOFError, KeyboardInterrupt):
            return current
        if raw == "":
            return current
        if allow_clear and raw == "-":
            return None
        try:
            return int(raw)
        except ValueError:
            print("  [!] Нужно целое число.")


def _prompt_float(label: str, current: Optional[float] = None, allow_clear: bool = True) -> Optional[float]:
    while True:
        cur_txt = f" [{current}]" if current is not None else ""
        hint = " (Enter = оставить, - = авто)" if (allow_clear and current is not None) else ""
        try:
            raw = input(f"  {label}{cur_txt}{hint}: ").strip()
        except (EOFError, KeyboardInterrupt):
            return current
        if raw == "":
            return current
        if allow_clear and raw == "-":
            return None
        try:
            return float(raw.replace(",", "."))
        except ValueError:
            print("  [!] Нужно число (например 1.5).")


def _prompt_bool(label: str, current: bool) -> bool:
    cur_txt = "да" if current else "нет"
    try:
        raw = input(f"  {label} [{cur_txt}] (y/n, Enter = оставить): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return current
    if raw in ("y", "yes", "д", "да", "1", "true", "+"):
        return True
    if raw in ("n", "no", "н", "нет", "0", "false", "-"):
        return False
    return current


def _prompt_choice(label: str, options: list[str], current: str) -> str:
    print(f"  {label}: " + ", ".join(options))
    try:
        raw = input(f"  Выбор [{current}]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return current
    if raw == "":
        return current
    if raw in options:
        return raw
    print(f"  [!] Недопустимое значение, оставляю '{current}'.")
    return current


def _default_menu_state() -> dict:
    return {
        # Общие
        "db": "mcfinder.db",
        "concurrency": None,
        "per_ip": None,
        "timeout": None,
        "connect_timeout": None,
        "handshake_protocol": 776,
        "default_port": 25565,
        "ports": "25565",
        "aurorix_ports": "25000-25999",
        "provider": "all",
        "providers_file": None,
        "provider_ports": None,
        "nodes": None,
        "node_ports": "25500-25999",
        "hosts": None,
        "hosts_file": None,
        "cidrs": None,
        "cidr_file": None,
        "count": 1000,
        "seed": None,
        "sample_cidrs": None,
        "sample_cidrs_file": None,
        "exclude_file": None,
        "aternos_words": None,
        "aternos_names": None,
        "aternos_limit": 1500,
        "aternos_seed": None,
        "aternos_show_offline": False,
        "e4mc_domain": "eu.e4mc.link",
        "e4mc_words": None,
        "e4mc_names": None,
        "e4mc_limit": 500,
        "serverseeker_api_key": None,
        "serverseeker_api_url": "https://api.serverseeker.net/v1/servers",
        "breakblocks_api_key": None,
        "breakblocks_api_url": "https://api.breakblocks.com/api/v0.1/servers/find",
        "breakblocks_api_url_alt": None,
        "shodan_api_key": None,
        "last_asn": "24940,16276",
        "bb_pages": 2,
        "bb_limit": 20,
        "max_age": 30,
        "nms_url": "https://newminecraftservers.net/api/v1/servers",
        "nms_pages": 10,
        "nms_sort": "ranked",
        "nms_search": None,
        "nms_mode": None,
        "nms_include_offline": False,
        "sl_base": "https://serverlist.net/ru/minecraft-servery/piratskie",
        "sl_sort": "players",
        "sl_pages": 4,
        "sources": "breakblocks,newmcs,serverlist",
        "no_verify": False,
        "probe_cracked": False,
        "cracked": "any",
        # Фильтры
        "version": None,
        "version_regex": None,
        "protocol": None,
        "min_online": None,
        "max_online": None,
        "min_slots": None,
        "max_slots": None,
        "motd_contains": [],
        "motd_regex": None,
        "exclude_motd_regex": None,
        "country": None,
        "exclude_country": None,
        "org_contains": [],
        "org_exclude": [],
        "source": None,
        "geo": False,
        "sort": "online",
        "order": "desc",
        "limit_results": 50,
        "motd_width": 60,
        "out": None,
        "csv": None,
        "quiet": False,
    }


def _load_menu_state() -> dict:
    st = _default_menu_state()
    if os.path.isfile(DEFAULT_MENU_CONFIG_FILE):
        try:
            with open(DEFAULT_MENU_CONFIG_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for k in st:
                    if k in saved:
                        st[k] = saved[k]
        except Exception:
            pass
    return st


def _save_menu_state(st: dict) -> None:
    try:
        with open(DEFAULT_MENU_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _filters_summary(st: dict) -> str:
    parts = []
    if st["version"]:
        parts.append(f"ver={st['version']}")
    if st["version_regex"]:
        parts.append(f"ver~/{st['version_regex']}/")
    if st["protocol"]:
        parts.append(f"proto={st['protocol']}")
    if st["min_online"] is not None:
        parts.append(f"online>={st['min_online']}")
    if st["max_online"] is not None:
        parts.append(f"online<={st['max_online']}")
    if st["min_slots"] is not None:
        parts.append(f"slots>={st['min_slots']}")
    if st["max_slots"] is not None:
        parts.append(f"slots<={st['max_slots']}")
    if st["motd_contains"]:
        parts.append("motd:" + ",".join(st["motd_contains"]))
    if st["motd_regex"]:
        parts.append(f"motd~/{st['motd_regex']}/")
    if st["exclude_motd_regex"]:
        parts.append(f"!motd~/{st['exclude_motd_regex']}/")
    if st["country"]:
        parts.append(f"country={st['country']}")
    if st["exclude_country"]:
        parts.append(f"!country={st['exclude_country']}")
    if st["org_contains"]:
        parts.append("org:" + ",".join(st["org_contains"]))
    if st["org_exclude"]:
        parts.append("!org:" + ",".join(st["org_exclude"]))
    if st["source"]:
        parts.append(f"src={st['source']}")
    if st.get("cracked") and st["cracked"] != "any":
        parts.append(f"cracked={st['cracked']}")
    if st["geo"]:
        parts.append("geo=on")
    return ", ".join(parts) if parts else "нет"


def _db_count(path: Optional[str]) -> Optional[int]:
    if not path or not os.path.isfile(path):
        return None
    try:
        conn = sqlite3.connect(path)
        try:
            row = conn.execute("SELECT COUNT(*) FROM servers").fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
    except Exception:
        return None


def _pause():
    try:
        input("\nНажмите Enter, чтобы вернуться в меню...")
    except (EOFError, KeyboardInterrupt):
        pass


def _state_to_args(st: dict, cmd: str, mode: Optional[str] = None) -> argparse.Namespace:
    data = dict(st)
    data["cmd"] = cmd
    data["mode"] = mode or ""
    data["motd_contains"] = list(st["motd_contains"])
    data["org_contains"] = list(st["org_contains"])
    data["org_exclude"] = list(st["org_exclude"])
    return argparse.Namespace(**data)


def _run_safely(fn, st_style: _Style):
    print()
    try:
        fn()
    except KeyboardInterrupt:
        print(st_style.yellow("\n[!] Прервано пользователем."))
    except SystemExit as e:
        if e.code not in (None, 0):
            print(st_style.red(f"[!] Остановка: {e.code}"))
    except Exception as e:
        print(st_style.red(f"[!] Ошибка: {e}"))
    _pause()


def _menu_filters(st: dict, s: _Style):
    sort_choices = [
        "online", "players", "slots", "ping", "motd", "version",
        "country", "city", "org", "source", "last_seen", "address",
    ]
    while True:
        _clear_screen(s.enabled)
        print(s.title("═══ Фильтры и сортировка ═══"))
        print(f"  1. Версия (--version):          {st['version'] or s.dim('не задано')}")
        print(f"  2. Regex версии:                {st['version_regex'] or s.dim('не задано')}")
        print(f"  3. Протокол (--protocol):       {st['protocol'] or s.dim('не задано')}")
        print(f"  4. Онлайн (мин / макс):         {st['min_online'] if st['min_online'] is not None else '-'} / {st['max_online'] if st['max_online'] is not None else '-'}")
        print(f"  5. Слоты (мин / макс):          {st['min_slots'] if st['min_slots'] is not None else '-'} / {st['max_slots'] if st['max_slots'] is not None else '-'}")
        print(f"  6. MOTD содержит:               {', '.join(st['motd_contains']) if st['motd_contains'] else s.dim('не задано')}")
        print(f"  7. MOTD regex / исключить:      {st['motd_regex'] or '-'} / {st['exclude_motd_regex'] or '-'}")
        print(f"  8. Страна / исключить:          {st['country'] or '-'} / {st['exclude_country'] or '-'}")
        print(f"  9. Org/ISP содержит / искл.:    {', '.join(st['org_contains']) or '-'} / {', '.join(st['org_exclude']) or '-'}")
        print(f" 10. Источник (--source):         {st['source'] or s.dim('все')}")
        print(f" 11. Геолокация (--geo):          {s.green('вкл') if st['geo'] else s.dim('выкл')}")
        print(f" 12. Сортировка / порядок:        {st['sort']} ({st['order']})")
        print(f" 13. Лимит результатов:           {st['limit_results'] if st['limit_results'] is not None else s.dim('без лимита')}")
        print(f" 14. Ширина колонки MOTD:         {st['motd_width']}")
        print(f" 15. Режим входа (--cracked):     {st.get('cracked', 'any')}  {s.dim('(any / only = пиратка / no = online-mode)')}")
        print(f"  l. Пресет LAN (online>=1, 8 слотов, ' - ' в MOTD)")
        print(f"  r. Сбросить все фильтры")
        print(f"  0. Назад")
        print()
        try:
            ch = input("Выбор: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ch in ("0", "q", "exit"):
            return
        elif ch == "1":
            st["version"] = _prompt_str("Версии через запятую (напр. 1.21.4,1.21.1)", st["version"])
        elif ch == "2":
            st["version_regex"] = _prompt_str("Regex по версии", st["version_regex"])
        elif ch == "3":
            st["protocol"] = _prompt_str("Протоколы через запятую (напр. 769,776)", st["protocol"])
        elif ch == "4":
            st["min_online"] = _prompt_int("Мин. онлайн", st["min_online"])
            st["max_online"] = _prompt_int("Макс. онлайн", st["max_online"])
        elif ch == "5":
            st["min_slots"] = _prompt_int("Мин. слотов", st["min_slots"])
            st["max_slots"] = _prompt_int("Макс. слотов", st["max_slots"])
        elif ch == "6":
            cur = ", ".join(st["motd_contains"]) if st["motd_contains"] else None
            val = _prompt_str("Подстроки MOTD через запятую", cur)
            st["motd_contains"] = parse_csv(val) if val else []
        elif ch == "7":
            st["motd_regex"] = _prompt_str("MOTD regex", st["motd_regex"])
            st["exclude_motd_regex"] = _prompt_str("Исключить MOTD regex", st["exclude_motd_regex"])
        elif ch == "8":
            st["country"] = _prompt_str("Страны (RU,BY,KZ или Russia)", st["country"])
            st["exclude_country"] = _prompt_str("Исключить страны", st["exclude_country"])
        elif ch == "9":
            cur_i = ", ".join(st["org_contains"]) if st["org_contains"] else None
            val_i = _prompt_str("Org/ISP/ASN содержит (через запятую)", cur_i)
            st["org_contains"] = parse_csv(val_i) if val_i else []
            cur_e = ", ".join(st["org_exclude"]) if st["org_exclude"] else None
            val_e = _prompt_str("Org/ISP/ASN исключить (через запятую)", cur_e)
            st["org_exclude"] = parse_csv(val_e) if val_e else []
        elif ch == "10":
            st["source"] = _prompt_str("Источник (aurorix,aternos,random,cidr,hosts,nodes)", st["source"])
        elif ch == "11":
            st["geo"] = not st["geo"]
        elif ch == "12":
            st["sort"] = _prompt_choice("Сортировать по", sort_choices, st["sort"])
            st["order"] = _prompt_choice("Порядок", ["desc", "asc"], st["order"])
        elif ch == "13":
            st["limit_results"] = _prompt_int("Макс. строк в выводе", st["limit_results"])
        elif ch == "14":
            w = _prompt_int("Ширина MOTD", st["motd_width"], allow_clear=False)
            if w and w >= 10:
                st["motd_width"] = w
        elif ch == "15":
            cur_cr = st.get("cracked") or "any"
            val_cr = _prompt_choice("Режим входа (any/only/no)", ["any", "only", "no"], cur_cr)
            st["cracked"] = val_cr
        elif ch == "l":
            st["min_online"] = 1
            st["max_online"] = None
            st["min_slots"] = 8
            st["max_slots"] = 8
            st["motd_contains"] = [" - "]
        elif ch == "r":
            fresh = _default_menu_state()
            for k in (
                "version", "version_regex", "protocol", "min_online", "max_online",
                "min_slots", "max_slots", "motd_contains", "motd_regex", "exclude_motd_regex",
                "country", "exclude_country", "org_contains", "org_exclude", "source",
                "cracked", "probe_cracked",
                "geo", "sort", "order", "limit_results", "motd_width",
            ):
                st[k] = fresh[k]
        _save_menu_state(st)


def _menu_settings(st: dict, s: _Style):
    while True:
        _clear_screen(s.enabled)
        print(s.title("═══ Настройки сканирования и вывода ═══"))
        print(f"  1. SQLite-база (--db):          {st['db'] or s.dim('не сохранять')}")
        print(f"  2. Потоков (--concurrency):     {st['concurrency'] if st['concurrency'] is not None else s.dim('авто')}")
        print(f"  3. Таймаут чтения (--timeout):  {st['timeout'] if st['timeout'] is not None else s.dim('авто')}")
        print(f"  4. Таймаут connect:             {st['connect_timeout'] if st['connect_timeout'] is not None else s.dim('авто (0.9с)')}")
        print(f"  5. Handshake protocol:          {st['handshake_protocol']}")
        print(f"  6. Сохранять JSON (--out):      {st['out'] or s.dim('нет')}")
        print(f"  7. Сохранять CSV (--csv):       {st['csv'] or s.dim('нет')}")
        print(f"  8. Seed (random/aternos):       {st['seed'] if st['seed'] is not None else s.dim('случайный')}")
        print(f"  9. Файл исключений IP/CIDR:     {st['exclude_file'] or s.dim('нет')}")
        print(f" 10. Тихий режим (--quiet):       {s.green('вкл') if st['quiet'] else s.dim('выкл')}")
        print(f"  {s.red('c')}. Очистить БД (удалить все записи)")
        print(f"  0. Назад")
        print(s.dim(f"  (автосохранение в {os.path.basename(DEFAULT_MENU_CONFIG_FILE)})"))
        print()
        try:
            ch = input("Выбор: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ch in ("0", "q", "exit"):
            return
        elif ch == "1":
            st["db"] = _prompt_str("Путь к SQLite БД", st["db"])
        elif ch == "2":
            st["concurrency"] = _prompt_int("Число одновременных проверок", st["concurrency"])
        elif ch == "3":
            st["timeout"] = _prompt_float("Таймаут чтения ответа (сек)", st["timeout"])
        elif ch == "4":
            st["connect_timeout"] = _prompt_float("Таймаут TCP-подключения (сек)", st["connect_timeout"])
        elif ch == "5":
            p = _prompt_int("Handshake protocol", st["handshake_protocol"], allow_clear=False)
            if p is not None:
                st["handshake_protocol"] = p
        elif ch == "6":
            st["out"] = _prompt_str("Путь к JSON файлу", st["out"])
        elif ch == "7":
            st["csv"] = _prompt_str("Путь к CSV файлу", st["csv"])
        elif ch == "8":
            st["seed"] = _prompt_int("Seed", st["seed"])
        elif ch == "9":
            st["exclude_file"] = _prompt_str("Файл с IP/CIDR для исключения", st["exclude_file"])
        elif ch == "10":
            st["quiet"] = not st["quiet"]
        elif ch == "c":
            db_path = st.get("db")
            if not db_path or not os.path.isfile(db_path):
                print(s.yellow(f"  [!] Файл БД не найден: {db_path}"))
                _pause()
                continue
            cnt = _db_count(db_path)
            try:
                confirm = input(f"  Точно очистить {db_path} ({cnt} серв.)? Введите ДА: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                continue
            if confirm in ("да", "yes"):
                try:
                    conn = sqlite3.connect(db_path)
                    conn.execute("DELETE FROM servers")
                    conn.execute("DELETE FROM geo_cache")
                    conn.commit()
                    conn.execute("VACUUM")
                    conn.close()
                    print(s.green("  [+] База очищена."))
                except Exception as e:
                    print(s.red(f"  [!] Ошибка очистки БД: {e}"))
            else:
                print(s.dim("  Отменено."))
            _pause()
        _save_menu_state(st)


def _lan_args(st: dict, cmd: str, mode: Optional[str] = None) -> argparse.Namespace:
    args = _state_to_args(st, cmd, mode)
    args.min_online = 1
    args.max_online = None
    args.min_slots = 8
    args.max_slots = 8
    args.motd_contains = [" - "]
    return args


def _menu_lan(st: dict, s: _Style):
    while True:
        _clear_screen(s.enabled)
        print(s.title("═══ Локалки (LAN) ═══"))
        print(s.dim("  Фильтр по умолчанию: online>=1, 8 слотов, ' - ' в MOTD"))
        print(s.dim("  (основные фильтры в меню 8 не перезаписываются)"))
        print(s.dim("────────────────────────────────────────────────────"))
        print(f"  {s.green('u')}. УНИВЕРСАЛЬНЫЙ ПОИСК ЛОКАЛОК    {s.dim('(всё выбранное в один проход)')}")
        print(s.dim("────────────────────────────────────────────────────"))
        print(f"  {s.green('1')}. Найти локалки в базе SQLite   {s.dim('(' + str(st['db'] or '-') + ')')}")
        print(f"  {s.cyan('2')}. Скан портов IP/хоста          {s.dim('(как Server Scanner)')}")
        print(f"  {s.cyan('3')}. Скан CIDR-диапазона           {s.dim('(25565 или свой диапазон)')}")
        print(f"  {s.cyan('4')}. Проверка e4mc                 {s.dim('(*.' + str(st['e4mc_domain']) + ')')}")
        has_ss = s.green("ключ задан") if (st.get("serverseeker_api_key") or os.environ.get("SERVERSEEKER_API_KEY")) else s.dim("нужен API-ключ")
        print(f"  {s.cyan('s')}. ServerSeeker API (облако)     {s.dim('(') + has_ss + s.dim(')')}")
        has_bb = s.green("ключ задан") if (st.get("breakblocks_api_key") or os.environ.get("BREAKBLOCKS_API_KEY")) else s.dim("ключ опционален")
        print(f"  {s.cyan('b')}. BreakBlocks API (облако)      {s.dim('(') + has_bb + s.dim(')')}")
        has_sh = s.green("ключ задан") if (st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")) else s.dim("нужен API-ключ")
        print(f"  {s.cyan('h')}. Shodan API (свежие баннеры)   {s.dim('(') + has_sh + s.dim(')')}")
        print(f"  {s.cyan('a')}. ASN -> CIDR (RIPEstat)        {s.dim('(бесплатно, без ключа)')}")
        print(f"  {s.green('r')}. Обновить живой статус БД      {s.dim('(refresh)')}")
        print(f"  {s.yellow('5')}. Применить фильтр LAN в общие настройки")
        print(f"  0. Назад")
        print()
        try:
            ch = input("Выбор: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ch in ("0", "q", "exit"):
            return
        elif ch == "u":
            print(s.bold("\n[УНИВЕРСАЛЬНЫЙ ПОИСК ЛОКАЛОК — всё в одном]"))
            print(s.dim("  Ctrl+C в любой момент — всё уже найденное сохранится в БД."))
            db_path = st.get("db") or "mcfinder.db"
            st["db"] = db_path
            db_obj = DB(db_path)
            collected: dict[tuple[str, int], ServerInfo] = {}

            def add_all(items: list[ServerInfo]):
                for it in items:
                    collected[(it.host.lower(), it.port)] = it

            # 1) Shodan API (автоматически, если ключ задан)
            sh_key = st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
            if sh_key:
                print(s.cyan("\n[1/5] Shodan API..."))
                try:
                    sh_args = _lan_args(st, "shodan")
                    sh_args.api_key = sh_key
                    sh_args.shodan_query = None
                    sh_args.lan = True
                    sh_args.verify = False
                    sh_args.quiet = True
                    cmd_shodan(sh_args)
                except (SystemExit, Exception) as e:
                    print(s.yellow(f"  [!] Shodan пропущен: {e}"))
            else:
                print(s.dim("\n[1/5] Shodan API: пропуск (нет SHODAN_API_KEY — добавь в l -> h)"))

            # 2) ServerSeeker API (автоматически, если ключ задан)
            ss_key = st.get("serverseeker_api_key") or os.environ.get("SERVERSEEKER_API_KEY")
            if ss_key:
                print(s.cyan("[2/5] ServerSeeker API..."))
                try:
                    ss_args = _lan_args(st, "serverseeker")
                    ss_args.api_key = ss_key
                    ss_args.api_url = st.get("serverseeker_api_url") or "https://api.serverseeker.net/v1/servers"
                    ss_args.online_after = None
                    ss_args.cracked = "any"
                    ss_args.lan = True
                    cmd_serverseeker(ss_args)
                except (SystemExit, Exception) as e:
                    print(s.yellow(f"  [!] ServerSeeker пропущен: {e}"))
            else:
                print(s.dim("[2/5] ServerSeeker API: пропуск (нет ключа — добавь в l -> s)"))

            # 3) BreakBlocks API (без ключа, мульти-выборка)
            print(s.cyan("[3/5] BreakBlocks API (sweep EU/NA/AS + last_ping/online)..."))
            try:
                bb_args = _lan_args(st, "breakblocks")
                bb_args.api_key = st.get("breakblocks_api_key") or os.environ.get("BREAKBLOCKS_API_KEY")
                bb_args.api_url = st.get("breakblocks_api_url") or "https://api.breakblocks.com/api/v0.1/servers/find"
                bb_args.lan = True
                bb_args.region = None
                bb_args.bb_sort = None
                bb_args.sweep = True
                bb_args.verify = False
                cmd_breakblocks(bb_args)
            except (SystemExit, Exception) as e:
                print(s.yellow(f"  [!] BreakBlocks пропущен: {e}"))

            # 4) Собираем все LAN-кандидаты из БД (включая только что скачанных)
            all_db = db_obj.load_servers()
            lan_cands = [
                srv for srv in all_db
                if srv.max_players == 8 and " - " in (srv.motd_clean or "")
            ]
            add_all(lan_cands)

            # 5) Опциональный активный скан (Enter = сразу к живой проверке)
            modes_list: list[str] = []
            print(s.bold("\n[4/5] Дополнительно просканировать сеть? (Enter = пропустить):"))
            ip_val = _prompt_str("IP/хост (nodes, напр. playit/свой ПК)", st["nodes"])
            if ip_val:
                st["nodes"] = ip_val
                p_val = _prompt_str("Диапазон портов", st["node_ports"], allow_clear=False)
                if p_val:
                    st["node_ports"] = p_val
                modes_list.append("nodes")
            cidr_val = _prompt_str("CIDR через запятую", st["cidrs"])
            if cidr_val:
                st["cidrs"] = cidr_val
                modes_list.append("cidr")
            if _prompt_bool("Добавить случайные IP (random)?", False):
                cnt = _prompt_int("Сколько случайных IP", st["count"], allow_clear=False)
                if cnt and cnt > 0:
                    st["count"] = cnt
                modes_list.append("random")
            if _prompt_bool("Добавить проверку e4mc?", False):
                lim = _prompt_int("Лимит комбинаций e4mc", st["e4mc_limit"], allow_clear=False)
                if lim is not None and lim >= 0:
                    st["e4mc_limit"] = lim
                modes_list.append("e4mc")
            _save_menu_state(st)

            if modes_list:
                scan_args = _lan_args(st, "scan", ",".join(modes_list))
                try:
                    cmd_scan(scan_args)
                except KeyboardInterrupt:
                    print(s.yellow("\n  [!] Активный скан прерван, всё найденное сохранено."))
                except (SystemExit, Exception) as e:
                    print(s.yellow(f"  [!] Скан: {e}"))
                # Подтянуть свежих LAN-кандидатов после скана
                for srv in db_obj.load_servers():
                    if srv.max_players == 8 and " - " in (srv.motd_clean or ""):
                        collected[(srv.host.lower(), srv.port)] = srv

            # Финальная живая SLP-проверка всех уникальных LAN-кандидатов
            print(s.cyan(f"\n[5/5] Живая SLP-проверка уникальных LAN-кандидатов: {len(collected)}..."))
            final_args = _lan_args(st, "query")
            try:
                live = verify_live_servers(list(collected.values()), db_obj, quiet=False, concurrency=st["concurrency"] or 30)
                print(s.bold("\n═══ ИТОГ: ЖИВЫЕ ЛОКАЛКИ ПРЯМО СЕЙЧАС ═══"))
                finalize_and_output(live, final_args, db_obj)
            except KeyboardInterrupt:
                print(s.yellow("\n  [!] Проверка прервана."))
            except Exception as e:
                print(s.red(f"  [!] Ошибка проверки: {e}"))
            finally:
                db_obj.close()
            _pause()
        elif ch == "1":
            db_path = _prompt_str("Путь к SQLite БД", st["db"], allow_clear=False)
            if not db_path:
                print(s.yellow("  [!] Не указан путь к БД."))
                _pause()
                continue
            st["db"] = db_path
            if not os.path.isfile(db_path):
                print(s.yellow(f"  [!] Файл БД не найден: {db_path}"))
                _pause()
                continue
            _save_menu_state(st)
            args = _lan_args(st, "query")
            args.verify = _prompt_bool("Проверить живым SLP-пингом прямо сейчас?", False)
            _run_safely(lambda: cmd_query(args), s)
        elif ch == "2":
            print(s.bold("\n[Локалки: скан портов IP/хоста]"))
            st["nodes"] = _prompt_str("IP или хост (через запятую)", st["nodes"])
            if not st["nodes"]:
                print(s.yellow("  [!] Не указан IP/хост."))
                _pause()
                continue
            ports = _prompt_str("Диапазон портов (напр. 25500-25600 или 1-65535)", st["node_ports"], allow_clear=False)
            if ports:
                st["node_ports"] = ports
            _save_menu_state(st)
            args = _lan_args(st, "scan", "nodes")
            _run_safely(lambda: cmd_scan(args), s)
        elif ch == "3":
            print(s.bold("\n[Локалки: скан CIDR]"))
            st["cidrs"] = _prompt_str("CIDR через запятую (напр. 1.2.3.0/24)", st["cidrs"])
            st["cidr_file"] = _prompt_str("Или путь к файлу с CIDR", st["cidr_file"])
            if not st["cidrs"] and not st["cidr_file"]:
                print(s.yellow("  [!] Нужно указать CIDR или файл."))
                _pause()
                continue
            ports = _prompt_str("Порты", st["ports"], allow_clear=False)
            if ports:
                st["ports"] = ports
            _save_menu_state(st)
            args = _lan_args(st, "scan", "cidr")
            _run_safely(lambda: cmd_scan(args), s)
        elif ch == "4":
            print(s.bold("\n[Локалки: e4mc]"))
            dom = _prompt_str("Relay-домен (напр. eu.e4mc.link)", st["e4mc_domain"], allow_clear=False)
            if dom:
                st["e4mc_domain"] = dom
            lim = _prompt_int("Лимит комбинаций (0 = без лимита)", st["e4mc_limit"], allow_clear=False)
            if lim is not None and lim >= 0:
                st["e4mc_limit"] = lim
            st["e4mc_words"] = _prompt_str("Файл со словами (опц.)", st["e4mc_words"])
            st["e4mc_names"] = _prompt_str("Файл с точными именами word1-word2 (опц.)", st["e4mc_names"])
            _save_menu_state(st)
            args = _state_to_args(st, "scan", "e4mc")
            _run_safely(lambda: cmd_scan(args), s)
        elif ch == "s":
            print(s.bold("\n[ServerSeeker API]"))
            print(s.dim("  Документация и ключ: https://serverseeker.net/docs"))
            key = st.get("serverseeker_api_key") or os.environ.get("SERVERSEEKER_API_KEY")
            new_key = _prompt_str("API-ключ ServerSeeker", key)
            if new_key != key:
                st["serverseeker_api_key"] = new_key
            if not (st.get("serverseeker_api_key") or os.environ.get("SERVERSEEKER_API_KEY")):
                print(s.yellow("  [!] Без API-ключа запрос невозможен. Введите ключ или задайте SERVERSEEKER_API_KEY."))
                _pause()
                continue
            use_lan = _prompt_bool("Искать с фильтром LAN (online>=1, 8 слотов, ' - ' в MOTD)?", True)
            _save_menu_state(st)
            args = _lan_args(st, "serverseeker") if use_lan else _state_to_args(st, "serverseeker")
            args.api_key = st.get("serverseeker_api_key") or os.environ.get("SERVERSEEKER_API_KEY")
            args.api_url = st.get("serverseeker_api_url") or "https://api.serverseeker.net/v1/servers"
            args.online_after = None
            args.cracked = "any"
            args.lan = use_lan
            _run_safely(lambda: cmd_serverseeker(args), s)
        elif ch == "b":
            print(s.bold("\n[BreakBlocks API]"))
            print(s.dim("  Сайт и доки: https://breakblocks.com"))
            key = st.get("breakblocks_api_key") or os.environ.get("BREAKBLOCKS_API_KEY")
            new_key = _prompt_str("API-ключ BreakBlocks (Enter = без ключа)", key)
            if new_key != key:
                st["breakblocks_api_key"] = new_key
            use_lan = _prompt_bool("Искать с фильтром LAN (online>=1, 8 слотов, ' - ' в MOTD)?", True)
            do_sweep = _prompt_bool("Мульти-выборка (regions/sorts)?", True)
            do_verify = _prompt_bool("Проверить живым SLP-пингом прямо сейчас?", True)
            _save_menu_state(st)
            args = _lan_args(st, "breakblocks") if use_lan else _state_to_args(st, "breakblocks")
            args.api_key = st.get("breakblocks_api_key") or os.environ.get("BREAKBLOCKS_API_KEY")
            args.api_url = st.get("breakblocks_api_url") or "https://api.breakblocks.com/api/v0.1/servers/find"
            args.lan = use_lan
            args.region = None
            args.bb_sort = None
            args.sweep = do_sweep
            args.verify = do_verify
            _run_safely(lambda: cmd_breakblocks(args), s)
        elif ch == "h":
            print(s.bold("\n[Локалки: Shodan API]"))
            print(s.dim("  Ключ: https://account.shodan.io (или env SHODAN_API_KEY)"))
            key = st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
            new_key = _prompt_str("API-ключ Shodan", key)
            if new_key != key:
                st["shodan_api_key"] = new_key
            if not (st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")):
                print(s.yellow("  [!] Нужен API-ключ Shodan."))
                _pause()
                continue
            use_lan = _prompt_bool("Искать с фильтром LAN (online>=1, 8 слотов, ' - ' в MOTD)?", True)
            do_verify = _prompt_bool("Проверить живым SLP-пингом прямо сейчас?", True)
            _save_menu_state(st)
            args = _lan_args(st, "shodan") if use_lan else _state_to_args(st, "shodan")
            args.api_key = st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
            args.shodan_query = _prompt_str("Свой запрос Shodan (Enter = авто)", None)
            args.lan = use_lan
            args.verify = do_verify
            _run_safely(lambda: cmd_shodan(args), s)
        elif ch == "a":
            print(s.bold("\n[ASN -> CIDR через RIPEstat]"))
            asn_val = _prompt_str("Номера AS через запятую (напр. 24940,16276,20473)", st.get("last_asn") or "24940,16276", allow_clear=False)
            if not asn_val:
                continue
            st["last_asn"] = asn_val
            out_file = _prompt_str("Файл для сохранения CIDR", "asn_cidrs.txt", allow_clear=False) or "asn_cidrs.txt"
            st["cidr_file"] = out_file
            _save_menu_state(st)
            aargs = argparse.Namespace(asn=asn_val, out_file=out_file, min_prefix=16, quiet=st["quiet"])
            _run_safely(lambda: cmd_asn(aargs), s)
        elif ch == "r":
            print(s.bold("\n[Обновление живого статуса БД]"))
            db_path = _prompt_str("Путь к SQLite БД", st["db"], allow_clear=False)
            if not db_path or not os.path.isfile(db_path):
                print(s.yellow(f"  [!] Файл БД не найден: {db_path}"))
                _pause()
                continue
            st["db"] = db_path
            use_lan = _prompt_bool("Фильтровать только LAN-кандидатов?", False)
            _save_menu_state(st)
            rargs = _lan_args(st, "refresh") if use_lan else _state_to_args(st, "refresh")
            rargs.concurrency = st["concurrency"] or 30
            rargs.lan = use_lan
            _run_safely(lambda: cmd_refresh(rargs), s)
        elif ch == "5":
            st["min_online"] = 1
            st["max_online"] = None
            st["min_slots"] = 8
            st["max_slots"] = 8
            st["motd_contains"] = [" - "]
            _save_menu_state(st)
            print(s.green("  [+] Фильтр LAN применён и сохранён."))
            _pause()


def cmd_menu():
    s = _Style(_use_color())
    st = _load_menu_state()

    while True:
        _clear_screen(s.enabled)
        db_n = _db_count(st["db"])
        db_info = st["db"] or s.dim("не задана")
        if st["db"] and db_n is not None:
            db_info = f"{st['db']} ({db_n} серв.)"
        elif st["db"]:
            db_info = f"{st['db']} {s.dim('(новая)')}"

        out_parts = []
        if st["out"]:
            out_parts.append(f"JSON={st['out']}")
        if st["csv"]:
            out_parts.append(f"CSV={st['csv']}")
        out_info = ", ".join(out_parts) if out_parts else s.dim("только таблица")

        print(s.title("╔══════════════════════════════════════════════════╗"))
        print(s.title(f"║          mcfinder v{APP_VERSION}  —  MC Scanner            ║"))
        print(s.title("╚══════════════════════════════════════════════════╝"))
        print(f"  {s.bold('БД:')}         {db_info}")
        print(f"  {s.bold('Фильтры:')}    {_filters_summary(st)}")
        lim = st["limit_results"] if st["limit_results"] is not None else "∞"
        print(f"  {s.bold('Сортировка:')} {st['sort']} {st['order']}  |  {s.bold('Лимит:')} {lim}  |  {s.bold('Вывод:')} {out_info}")
        print(s.dim("────────────────────────────────────────────────────"))
        print(f"  {s.green('u')}. УНИВЕРСАЛЬНЫЙ ПОИСК            {s.dim('(все пресеты + опц. Aternos/e4mc)')}")
        print(f"  {s.green('b')}. Поиск через BreakBlocks API    {s.dim('(облако ~571k, по твоим фильтрам)')}")
        has_sh_main = s.green("ключ ok") if (st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")) else s.dim("нужен ключ")
        print(f"  {s.green('h')}. Поиск через Shodan API         {s.dim('(') + has_sh_main + s.dim(')')}")
        print(s.dim("────────────────────────────────────────────────────"))
        print(f"  {s.cyan('1')}. Сканировать пресеты хостингов {s.dim('(provider: ' + str(st['provider']) + ')')}")
        print(f"  {s.cyan('2')}. Сканировать свои ноды          {s.dim('(nodes)')}")
        print(f"  {s.cyan('3')}. Сканировать случайные IP       {s.dim('(count=' + str(st['count']) + ')')}")
        print(f"  {s.cyan('4')}. Сканировать CIDR-диапазоны     {s.dim('(cidr)')}")
        print(f"  {s.cyan('5')}. Проверить список host:port     {s.dim('(hosts)')}")
        print(f"  {s.cyan('6')}. Перебор Aternos (*.aternos.me) {s.dim('(limit=' + str(st['aternos_limit']) + ')')}")
        print(f"  {s.cyan('l')}. Локалки (LAN)                  {s.dim('(база, порты, CIDR, e4mc)')}")
        print(s.dim("────────────────────────────────────────────────────"))
        print(f"  {s.green('7')}. Поиск / просмотр в базе SQLite {s.dim('(query)')}")
        print(f"  {s.yellow('8')}. Фильтры и сортировка")
        print(f"  {s.yellow('9')}. Настройки сканирования и вывода")
        print(f"  {s.red('0')}. Выход")
        print()

        try:
            choice = input("Выберите пункт: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nВыход.")
            return

        if choice in ("0", "q", "exit"):
            print("Выход.")
            return

        elif choice == "u":
            print(s.bold("\n[Универсальный поиск]"))
            print(s.dim("  Ctrl+C в любой момент — всё уже найденное сохранится в БД."))
            modes_list = ["provider"]
            old_provider = st["provider"]
            st["provider"] = "all"
            if _prompt_bool("Добавить перебор Aternos?", False):
                modes_list.append("aternos")
            if _prompt_bool("Добавить проверку e4mc?", False):
                modes_list.append("e4mc")
            if _prompt_bool("Добавить случайные IP (random)?", False):
                cnt = _prompt_int("Сколько случайных IP", st["count"], allow_clear=False)
                if cnt and cnt > 0:
                    st["count"] = cnt
                modes_list.append("random")
            _save_menu_state(st)
            args = _state_to_args(st, "scan", ",".join(modes_list))
            _run_safely(lambda: cmd_scan(args), s)
            st["provider"] = old_provider

        elif choice == "b":
            print(s.bold("\n[BreakBlocks API — поиск по твоим фильтрам]"))
            print(s.dim(f"  Фильтры: {_filters_summary(st)}"))
            args = _state_to_args(st, "breakblocks")
            args.api_key = st.get("breakblocks_api_key") or os.environ.get("BREAKBLOCKS_API_KEY")
            args.api_url = st.get("breakblocks_api_url") or "https://api.breakblocks.com/api/v0.1/servers/find"
            args.lan = False
            args.region = None
            args.bb_sort = None
            args.sweep = _prompt_bool("Мульти-выборка (regions/sorts)?", False)
            args.verify = _prompt_bool("Проверить живым SLP-пингом прямо сейчас?", True)
            _run_safely(lambda: cmd_breakblocks(args), s)

        elif choice == "h":
            print(s.bold("\n[Shodan API — поиск по твоим фильтрам]"))
            print(s.dim("  Ключ: https://account.shodan.io (или env SHODAN_API_KEY)"))
            key = st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
            new_key = _prompt_str("API-ключ Shodan", key)
            if new_key != key:
                st["shodan_api_key"] = new_key
            if not (st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")):
                print(s.yellow("  [!] Нужен API-ключ Shodan."))
                _pause()
                continue
            _save_menu_state(st)
            args = _state_to_args(st, "shodan")
            args.api_key = st.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
            args.shodan_query = _prompt_str("Свой запрос Shodan (Enter = авто)", None)
            args.lan = False
            args.verify = _prompt_bool("Проверить живым SLP-пингом прямо сейчас?", True)
            _run_safely(lambda: cmd_shodan(args), s)

        elif choice == "1":
            print(s.bold("\n[Пресеты хостингов]"))
            provs = load_providers(st.get("providers_file"))
            print("  Доступны: all, " + ", ".join(f"{k} ({len(v.get('hosts') or v.get('cidrs') or [])})" for k, v in provs.items()))
            pv = _prompt_str("Провайдер(ы)", st["provider"], allow_clear=False)
            if pv:
                st["provider"] = pv
            st["provider_ports"] = _prompt_str("Порты (Enter/сброс = по пресету)", st["provider_ports"])
            _save_menu_state(st)
            args = _state_to_args(st, "scan", "provider")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "2":
            print(s.bold("\n[Свои ноды]"))
            st["nodes"] = _prompt_str("Хосты нод через запятую", st["nodes"])
            if not st["nodes"]:
                print(s.yellow("  [!] Не указаны ноды."))
                _pause()
                continue
            ports = _prompt_str("Диапазон портов", st["node_ports"], allow_clear=False)
            if ports:
                st["node_ports"] = ports
            args = _state_to_args(st, "scan", "nodes")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "3":
            print(s.bold("\n[Случайные IP]"))
            cnt = _prompt_int("Сколько IP проверить", st["count"], allow_clear=False)
            if cnt and cnt > 0:
                st["count"] = cnt
            ports = _prompt_str("Порты (напр. 25565 или 25565,25566)", st["ports"], allow_clear=False)
            if ports:
                st["ports"] = ports
            st["sample_cidrs"] = _prompt_str("Ограничить CIDR (опционально)", st["sample_cidrs"])
            args = _state_to_args(st, "scan", "random")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "4":
            print(s.bold("\n[CIDR-диапазоны]"))
            st["cidrs"] = _prompt_str("CIDR через запятую (напр. 1.2.3.0/24)", st["cidrs"])
            st["cidr_file"] = _prompt_str("Или путь к файлу с CIDR", st["cidr_file"])
            if not st["cidrs"] and not st["cidr_file"]:
                print(s.yellow("  [!] Нужно указать CIDR или файл."))
                _pause()
                continue
            ports = _prompt_str("Порты", st["ports"], allow_clear=False)
            if ports:
                st["ports"] = ports
            args = _state_to_args(st, "scan", "cidr")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "5":
            print(s.bold("\n[Список host:port]"))
            st["hosts"] = _prompt_str("Хосты через запятую (host или host:port)", st["hosts"])
            st["hosts_file"] = _prompt_str("Или путь к файлу со списком", st["hosts_file"])
            if not st["hosts"] and not st["hosts_file"]:
                print(s.yellow("  [!] Нужно указать хосты или файл."))
                _pause()
                continue
            dp = _prompt_int("Порт по умолчанию", st["default_port"], allow_clear=False)
            if dp and 0 < dp < 65536:
                st["default_port"] = dp
            args = _state_to_args(st, "scan", "hosts")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "6":
            print(s.bold("\n[Aternos]"))
            lim = _prompt_int("Лимит имён (0 = без лимита)", st["aternos_limit"], allow_clear=False)
            if lim is not None and lim >= 0:
                st["aternos_limit"] = lim
            st["aternos_words"] = _prompt_str("Файл с базовыми словами (опц.)", st["aternos_words"])
            st["aternos_names"] = _prompt_str("Файл с точными именами (опц.)", st["aternos_names"])
            st["aternos_show_offline"] = _prompt_bool("Показывать оффлайн-имена?", st["aternos_show_offline"])
            args = _state_to_args(st, "scan", "aternos")
            _run_safely(lambda: cmd_scan(args), s)

        elif choice == "l":
            _menu_lan(st, s)

        elif choice == "7":
            print(s.bold("\n[Поиск в базе SQLite]"))
            db_path = _prompt_str("Путь к SQLite БД", st["db"], allow_clear=False)
            if not db_path:
                print(s.yellow("  [!] Не указан путь к БД."))
                _pause()
                continue
            st["db"] = db_path
            if not os.path.isfile(db_path):
                print(s.yellow(f"  [!] Файл БД не найден: {db_path}"))
                _pause()
                continue
            _save_menu_state(st)
            args = _state_to_args(st, "query")
            _run_safely(lambda: cmd_query(args), s)

        elif choice == "8":
            _menu_filters(st, s)

        elif choice == "9":
            _menu_settings(st, s)

        else:
            print(s.yellow("Неизвестный пункт."))
            time.sleep(0.6)


# ---------------------------------------------------------------------------
# Команды
# ---------------------------------------------------------------------------

def finalize_and_output(infos: list[ServerInfo], args, db_for_geo: Optional[DB]):
    matched = [s for s in infos if passes_basic_filters(s, args)]
    if geo_needed(args):
        geo_enrich(matched, db_for_geo, args.quiet)
    matched = [s for s in matched if passes_geo_filters(s, args)]
    matched = sort_infos(matched, args.sort, args.order)
    if args.limit_results is not None and args.limit_results >= 0:
        matched = matched[: args.limit_results]
    show_geo = geo_needed(args) or any(s.country_code or s.country or s.org for s in matched)
    if matched:
        display_rows(matched, args, show_geo)
    else:
        print("Ничего не найдено.")
    if args.out:
        write_json(args.out, matched)
        eprint(f"[+] JSON: {args.out} ({len(matched)})")
    if args.csv:
        write_csv(args.csv, matched)
        eprint(f"[+] CSV: {args.csv} ({len(matched)})")
    return matched


def cmd_scan(args):
    modes = [m.strip().lower() for m in parse_csv(args.mode)]
    if not modes:
        raise SystemExit("пустой --mode")
    node_mode = any(m in ("aurorix", "nodes", "provider") for m in modes) and not any(
        m in ("aternos", "e4mc") for m in modes
    )
    per_ip = getattr(args, "per_ip", None)
    if per_ip is None and node_mode:
        per_ip = 3
    concurrency = args.concurrency
    if concurrency is None:
        if modes in (["aternos"], ["e4mc"]):
            concurrency = 8
        elif node_mode:
            concurrency = 32
        else:
            concurrency = 60
    timeout = args.timeout
    if timeout is None:
        if node_mode:
            timeout = 0.85
        elif modes in (["aternos"], ["e4mc"]):
            timeout = 2.5
        else:
            timeout = 1.8
    connect_timeout = getattr(args, "connect_timeout", None)
    if connect_timeout is None:
        if modes in (["aternos"], ["e4mc"]):
            connect_timeout = timeout
        elif node_mode:
            connect_timeout = min(timeout, 0.7)
        else:
            connect_timeout = min(timeout, 0.9)

    if not args.quiet and per_ip:
        eprint(f"[scan] режимы={','.join(modes)} concurrency={concurrency} per_ip={per_ip} timeout={timeout:.2f}s")

    db = DB(args.db) if args.db else None
    targets = all_targets(args, args.quiet)
    try:
        all_found, matched_basic, stats, aternos_offline = asyncio.run(
            run_scan_engine(
                args, targets, concurrency, timeout, args.handshake_protocol, args.quiet,
                db=db, connect_timeout=connect_timeout, per_ip=per_ip,
            )
        )
    except KeyboardInterrupt:
        if db is not None:
            eprint(f"[!] прервано, уже сохранённое осталось в БД {args.db}")
            db.close()
        raise SystemExit("прервано")

    # дедуп по (host, port) — оставляем последнюю запись
    def dedup(lst: list[ServerInfo]) -> list[ServerInfo]:
        d = {}
        for s in lst:
            d[(s.host.lower(), s.port)] = s
        return list(d.values())

    all_found = dedup(all_found)
    matched_basic = dedup(matched_basic)

    st = f"[=] просканировано: {stats['scanned']}, ответов Minecraft: {stats['mc']}, прошло базовые фильтры: {stats['matched']}"
    if stats["noresp"]:
        st += f", не ответили/ошибки: {stats['noresp']}"
    if "aternos" in modes:
        st += f", Aternos offline/не найдено: {stats['offline']}/{stats['invalid']}"
    eprint(st)
    if args.aternos_show_offline and aternos_offline:
        eprint("[aternos] существующие оффлайн-имена:")
        for h in sorted(set(aternos_offline)):
            eprint("  " + h)

    if db is not None:
        db.upsert_servers(all_found)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(all_found)} (всего в БД: {len(db.load_servers())})")

    probe_need = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    if probe_need and matched_basic:
        eprint(f"[probe] определяю offline-mode у {len(matched_basic)} серверов (login-probe)...")
        probe_offline_modes(
            matched_basic,
            hproto=args.handshake_protocol,
            concurrency=min(max(10, concurrency), 40),
            quiet=args.quiet,
        )
        if db is not None:
            db.upsert_servers(matched_basic)

    finalize_and_output(matched_basic, args, db)
    if db is not None:
        db.close()


def cmd_serverseeker(args):
    api_key = getattr(args, "api_key", None) or os.environ.get("SERVERSEEKER_API_KEY")
    if not api_key:
        raise SystemExit("Нужен API-ключ ServerSeeker (--api-key или env SERVERSEEKER_API_KEY). Доки: https://serverseeker.net/docs")

    if getattr(args, "lan", False):
        if args.min_online is None:
            args.min_online = 1
        if args.min_slots is None:
            args.min_slots = 8
        if args.max_slots is None:
            args.max_slots = 8
        if not args.motd_contains:
            args.motd_contains = [" - "]

    payload: dict = {"api_key": api_key}
    if args.min_online is not None or args.max_online is not None:
        rng = {}
        if args.min_online is not None:
            rng["min"] = args.min_online
        if args.max_online is not None:
            rng["max"] = args.max_online
        payload["online_players"] = rng
    if args.min_slots is not None or args.max_slots is not None:
        rng = {}
        if args.min_slots is not None:
            rng["min"] = args.min_slots
        if args.max_slots is not None:
            rng["max"] = args.max_slots
        payload["max_players"] = rng
    if args.country:
        cc = parse_csv(args.country)[0].upper()
        if len(cc) == 2:
            payload["country_code"] = cc
    if args.motd_contains:
        payload["description"] = args.motd_contains[0]
    if args.protocol:
        protos = parse_int_csv(args.protocol)
        if protos:
            payload["protocol"] = protos[0]
    if getattr(args, "online_after", None) is not None:
        payload["online_after"] = args.online_after
    cracked = cracked_mode(args)
    if cracked == "only":
        payload["cracked"] = True
    elif cracked == "no":
        payload["cracked"] = False

    url = getattr(args, "api_url", None) or "https://api.serverseeker.net/v1/servers"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": f"mcfinder/{APP_VERSION}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", "replace")[:400]
        except Exception:
            pass
        raise SystemExit(f"ServerSeeker HTTP {e.code}: {err_body or e.reason}")
    except Exception as e:
        raise SystemExit(f"Ошибка запроса к ServerSeeker: {e}")

    try:
        data = json.loads(raw)
    except Exception:
        raise SystemExit(f"ServerSeeker вернул не JSON: {raw[:200]}")

    items = data.get("data") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise SystemExit(f"Неожиданный формат ответа ServerSeeker: {str(data)[:200]}")

    infos: list[ServerInfo] = []
    now = now_iso()
    for it in items:
        if not isinstance(it, dict):
            continue
        raw_srv = str(it.get("server") or it.get("ip") or "")
        host = raw_srv
        port = 25565
        if ":" in raw_srv and raw_srv.count(":") == 1:
            h, p = raw_srv.rsplit(":", 1)
            if p.isdigit():
                host, port = h, int(p)
        if not host:
            continue
        motd_raw = str(it.get("description") or it.get("motd") or "")
        cr = it.get("cracked")
        om = cr if isinstance(cr, bool) else None
        proto_raw = it.get("protocol")
        infos.append(ServerInfo(
            host=host,
            port=port,
            ip=host,
            source="serverseeker",
            version=str(it.get("version") or ""),
            protocol=int(proto_raw) if isinstance(proto_raw, (int, float)) and int(proto_raw) >= 0 else 0,
            online=int(it.get("online_players") or 0),
            max_players=int(it.get("max_players") or 0),
            motd=motd_raw,
            motd_clean=clean_motd(motd_raw),
            offline_mode=om,
            country=str(it.get("country") or ""),
            country_code=str(it.get("country_code") or ""),
            last_seen=now,
        ))

    eprint(f"[serverseeker] получено записей: {len(infos)}")
    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        db.upsert_servers(infos)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(infos)}")
    finalize_and_output(infos, args, db)
    if db is not None:
        db.close()


async def _resolve_connect_ip(host_or_ip: str, port: int) -> str:
    """Если на входе домен — резолвим в IPv4 (нужно и для geo, и чтобы не резолвить дважды)."""
    try:
        ipaddress.ip_address(host_or_ip)
        return host_or_ip
    except ValueError:
        pass
    try:
        addrs = await asyncio.get_running_loop().getaddrinfo(
            host_or_ip, port, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
        if addrs:
            return addrs[0][4][0]
    except Exception:
        pass
    return host_or_ip


async def _verify_live_async(
    infos: list[ServerInfo],
    hproto: int = 776,
    concurrency: int = 20,
    timeout: float = 1.6,
    connect_timeout: float = 0.9,
    quiet: bool = False,
    probe_cracked: bool = False,
) -> list[ServerInfo]:
    sem = asyncio.Semaphore(max(1, concurrency))
    live: list[ServerInfo] = []
    done = 0
    total = len(infos)
    now = now_iso()
    probe_stats = Counter(offline=0, online=0, unknown=0)

    async def check_one(s: ServerInfo):
        nonlocal done
        async with sem:
            target = await _resolve_connect_ip(s.ip or s.host, s.port)
            info, err = await ping_mc(target, s.port, s.host, hproto, timeout, connect_timeout=connect_timeout)
            if info is not None and info.protocol >= 0:
                info.source = s.source
                info.country = s.country
                info.country_code = s.country_code
                info.region = s.region
                info.city = s.city
                info.isp = s.isp
                info.org = s.org
                info.asn = s.asn
                info.first_seen = s.first_seen or now
                info.last_seen = now
                info.offline_mode = s.offline_mode
                if probe_cracked:
                    proto = info.protocol if info.protocol > 0 else hproto
                    off, _why = await probe_offline_mode(
                        target, s.port, s.host, proto, timeout=2.5, connect_timeout=1.2
                    )
                    if off is True:
                        info.offline_mode = True
                        probe_stats["offline"] += 1
                    elif off is False:
                        info.offline_mode = False
                        probe_stats["online"] += 1
                    else:
                        probe_stats["unknown"] += 1
                live.append(info)
            done += 1
            if not quiet and (done == total or done % 10 == 0):
                extra = ""
                if probe_cracked:
                    extra = f" | probe: offline={probe_stats['offline']} online={probe_stats['online']} ?={probe_stats['unknown']}"
                eprint(f"[verify] {done}/{total}, живых: {len(live)}{extra}")

    await asyncio.gather(*(check_one(s) for s in infos))
    return live


def verify_live_servers(
    infos: list[ServerInfo],
    db: Optional[DB],
    quiet: bool = False,
    concurrency: int = 20,
    probe_cracked: bool = False,
    hproto: int = 776,
) -> list[ServerInfo]:
    if not infos:
        return []
    if not quiet:
        tail = " + login-probe offline-mode" if probe_cracked else ""
        eprint(f"[verify] живая проверка {len(infos)} серверов (concurrency={concurrency}){tail}...")
    try:
        live = asyncio.run(
            _verify_live_async(infos, hproto=hproto, concurrency=concurrency, quiet=quiet, probe_cracked=probe_cracked)
        )
    except KeyboardInterrupt:
        if not quiet:
            eprint("[verify] прервано пользователем")
        return []
    if not quiet:
        off_n = sum(1 for s in live if s.offline_mode is True)
        on_n = sum(1 for s in live if s.offline_mode is False)
        eprint(f"[verify] живых прямо сейчас: {len(live)} из {len(infos)} (offline-mode: {off_n}, online-mode: {on_n})")
    if db is not None and live:
        try:
            db.upsert_servers(live)
        except Exception:
            pass
    return live


def _parse_breakblocks_items(items: list) -> list[ServerInfo]:
    infos: list[ServerInfo] = []
    now = now_iso()
    for it in items:
        if not isinstance(it, dict):
            continue
        host = str(it.get("address") or it.get("ip") or it.get("host") or "")
        port = 25565
        if ":" in host and host.count(":") == 1:
            h, p = host.rsplit(":", 1)
            if p.isdigit():
                host, port = h, int(p)
        if it.get("port") is not None:
            try:
                port = int(it.get("port"))
            except Exception:
                pass
        if not host:
            continue
        motd_raw = flatten_desc(it.get("motd") or it.get("description") or "")
        motd_clean_val = clean_motd(str(it.get("motd_stripped") or motd_raw))
        ver_raw = it.get("version") or ""
        if isinstance(ver_raw, dict):
            ver_name = str(ver_raw.get("name") or "")
            proto = int(ver_raw.get("protocol")) if isinstance(ver_raw.get("protocol"), (int, float)) else -1
        else:
            ver_name = str(ver_raw)
            proto = int(it.get("protocol")) if isinstance(it.get("protocol"), (int, float)) else 0
        pl = it.get("players") if isinstance(it.get("players"), dict) else {}
        online = int(pl.get("online") if "online" in pl else (it.get("players_online") or it.get("online") or it.get("online_players") or 0))
        max_pl = int(pl.get("max") if "max" in pl else (it.get("players_limit") or it.get("max") or it.get("max_players") or 0))
        asn_num = str(it.get("asn_number") or it.get("asn") or "")
        asn_name = str(it.get("asn_name") or it.get("org") or "")
        last_ping = str(it.get("last_ping") or now)
        om_raw = it.get("offline_mode")
        if om_raw is None:
            offline_mode = None
        elif isinstance(om_raw, str):
            offline_mode = om_raw.strip().lower() in ("1", "true", "yes", "on", "offline")
        else:
            offline_mode = bool(om_raw)
        sample = []
        for p in (it.get("players") or [])[:30]:
            if isinstance(p, dict) and p.get("name"):
                sample.append(str(p["name"]))
        infos.append(ServerInfo(
            host=host,
            port=port,
            ip=host,
            source="breakblocks",
            version=ver_name,
            protocol=proto,
            online=online,
            max_players=max_pl,
            motd=motd_raw,
            motd_clean=motd_clean_val,
            offline_mode=offline_mode,
            players_sample=sample,
            country=str(it.get("country") or ""),
            country_code=str(it.get("country_code") or it.get("countryCode") or ""),
            region=str(it.get("region") or ""),
            city=str(it.get("city") or ""),
            org=asn_name,
            asn=asn_num,
            last_seen=last_ping,
        ))
    return infos


def _http_json(url: str, headers: Optional[dict] = None, timeout: float = 25.0):
    req_headers = {"Accept": "application/json", "User-Agent": f"mcfinder/{APP_VERSION}"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    return json.loads(raw)


def _bb_base_url(args) -> str:
    return (
        getattr(args, "bb_url", None)
        or getattr(args, "api_url", None)
        or getattr(args, "breakblocks_api_url", None)
        or "https://api.breakblocks.com/api/v0.1/servers/find"
    )


def _bb_headers(args) -> dict:
    api_key = (
        getattr(args, "api_key", None)
        or getattr(args, "breakblocks_api_key", None)
        or os.environ.get("BREAKBLOCKS_API_KEY")
    )
    headers = {"Accept": "application/json", "User-Agent": f"mcfinder/{APP_VERSION}"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
        headers["X-API-Key"] = api_key
    return headers


def _build_breakblocks_params(args) -> dict:
    mode = cracked_mode(args)
    params: dict = {}
    lim = int(getattr(args, "bb_limit", None) or 20)
    params["limit"] = max(1, min(lim, 500))
    max_age = getattr(args, "max_age", None)
    if max_age is None:
        max_age = 30
    if max_age and int(max_age) > 0:
        params["maxAge"] = int(max_age)
    if args.min_online is not None:
        params["minUsers"] = int(args.min_online)
    if args.max_online is not None:
        params["maxUsers"] = int(args.max_online)
    if mode == "only":
        params["offlineOnly"] = 1
    if args.motd_contains:
        params["motd"] = args.motd_contains[0]
    if args.version:
        v = parse_csv(args.version)[0]
        if v and "*" not in v and "?" not in v:
            v = v + "*"
        if v:
            params["version"] = v
    if args.country:
        toks = parse_csv(args.country)
        if toks:
            t0 = toks[0]
            if len(t0) == 2 and t0.isalpha():
                params["country_code"] = t0.upper()
            else:
                params["country"] = t0
    reg = getattr(args, "region", None)
    if reg:
        params["region"] = parse_csv(reg)[0].upper()
    if getattr(args, "org_contains", None):
        params["org"] = args.org_contains[0]
    bb_sort = getattr(args, "bb_sort", None)
    if not bb_sort:
        if args.sort in ("online", "players", "slots"):
            bb_sort = "users"
        elif args.sort in ("last_seen", "ping"):
            bb_sort = "last_ping"
        elif args.sort == "version":
            bb_sort = "version"
        elif args.sort == "address":
            bb_sort = "address"
        else:
            bb_sort = "users"
    params["sort"] = bb_sort
    return params


def _fetch_breakblocks_once(base_url: str, params: dict, headers: dict, retry_429: bool = True) -> tuple[list[ServerInfo], Optional[int], Optional[str]]:
    sep = "&" if "?" in base_url else "?"
    url = base_url + sep + urllib.parse.urlencode(params)
    raw = None
    for attempt in range(2):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8", "replace")
            break
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt == 0 and retry_429:
                ra = ""
                try:
                    ra = (e.headers.get("Retry-After") or "").strip() if e.headers else ""
                except Exception:
                    ra = ""
                wait = int(ra) if ra.isdigit() else 25
                wait = max(5, min(wait, 65))
                eprint(f"[breakblocks] HTTP 429, жду {wait}s и повторяю запрос...")
                time.sleep(wait)
                continue
            err_body = ""
            try:
                err_body = e.read().decode("utf-8", "replace")[:250]
            except Exception:
                pass
            return [], None, f"HTTP {e.code}: {err_body or e.reason}"
        except Exception as e:
            return [], None, str(e)
    if raw is None:
        return [], None, "HTTP 429 (повтор не помог)"
    try:
        data = json.loads(raw)
    except Exception:
        return [], None, f"не JSON: {raw[:120]}"
    total_db = None
    items = data
    if isinstance(data, dict):
        total_db = data.get("total")
        items = data.get("results") or data.get("servers") or data.get("data") or []
    if not isinstance(items, list):
        return [], total_db, f"неожиданный формат: {str(data)[:120]}"
    return _parse_breakblocks_items(items), total_db, None


def _fetch_breakblocks_all(args, quiet: bool = False) -> list[ServerInfo]:
    base = _build_breakblocks_params(args)
    base_url = _bb_base_url(args)
    headers = _bb_headers(args)
    max_pages = getattr(args, "bb_pages", None)
    if max_pages is None:
        max_pages = 2
    max_pages = max(1, int(max_pages))
    sweep = bool(getattr(args, "sweep", False) or getattr(args, "bb_sweep", False))
    queries: list[tuple[str, dict]] = []
    if sweep:
        queries.append(("base", dict(base)))
        if not base.get("country_code") and not base.get("country") and not base.get("region"):
            for reg in ("EU", "NA", "AS"):
                queries.append((f"region={reg}", {**base, "region": reg}))
        if not base.get("version"):
            for ver in ("26.3*", "26.2*", "1.21.11*", "1.21.8*", "1.21.4*", "1.20.1*", "1.16.5*", "1.12.2*"):
                queries.append((f"version={ver}", {**base, "version": ver}))
    else:
        queries.append(("base", dict(base)))

    dedup: dict[tuple[str, int], ServerInfo] = {}
    req_n = 0
    stop_all = False
    for qi, (tag, qparams) in enumerate(queries):
        if stop_all:
            break
        lim = int(qparams.get("limit", 20))
        for page in range(1, max_pages + 1):
            if req_n > 0:
                time.sleep(3.2)  # анонимный лимит BreakBlocks ~20 запросов/мин
            req_n += 1
            p = {**qparams, "page": page}
            batch, total, err = _fetch_breakblocks_once(base_url, p, headers)
            if err:
                if not quiet:
                    eprint(f"[breakblocks] {tag} стр.{page}: {err}")
                if qi == 0 and page == 1 and not dedup and "403" in err:
                    raise SystemExit(f"BreakBlocks: {err}")
                if "429" in err:
                    stop_all = True
                break
            for s in batch:
                dedup[(s.host.lower(), s.port)] = s
            if not quiet:
                extra = f" (всего по запросу: {total})" if total is not None else ""
                eprint(f"[breakblocks] {tag} стр.{page}: +{len(batch)}, уникальных: {len(dedup)}{extra}")
            if not batch:
                break
            if total is not None and isinstance(total, int) and page * lim >= total:
                break
    return list(dedup.values())


def cmd_breakblocks(args):
    if getattr(args, "lan", False):
        if args.min_online is None:
            args.min_online = 1
        if args.min_slots is None:
            args.min_slots = 8
        if args.max_slots is None:
            args.max_slots = 8
        if not args.motd_contains:
            args.motd_contains = [" - "]

    infos = _fetch_breakblocks_all(args, quiet=args.quiet)
    eprint(f"[breakblocks] получено уникальных записей: {len(infos)}")

    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        db.upsert_servers(infos)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(infos)}")

    probe = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    if getattr(args, "verify", False):
        # Пингуем только тех, кто подходит под фильтры (без учёта cracked — его решает login-probe).
        to_check = [s for s in infos if passes_basic_filters(s, args, check_cracked=False)]
        if not to_check and infos and cracked_mode(args) == "any" and not getattr(args, "probe_cracked", False):
            eprint("[verify] под фильтры до живого пинга никто не подошёл — проверяю все полученные.")
            to_check = infos
        live = verify_live_servers(
            to_check, db, quiet=args.quiet,
            concurrency=int(getattr(args, "concurrency", None) or 20),
            probe_cracked=probe,
        )
        finalize_and_output(live, args, db)
    else:
        finalize_and_output(infos, args, db)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# newminecraftservers.net (mcstat) — family=cracked
# ---------------------------------------------------------------------------

def _parse_newmcs_items(items: list) -> list[ServerInfo]:
    infos: list[ServerInfo] = []
    now = now_iso()
    for it in items:
        if not isinstance(it, dict):
            continue
        pc = it.get("primaryConnection") if isinstance(it.get("primaryConnection"), dict) else {}
        host = str(pc.get("host") or it.get("host") or "").strip()
        if not host:
            continue
        try:
            port = int(pc.get("port") or it.get("port") or 25565)
        except Exception:
            port = 25565
        latest = pc.get("latest") if isinstance(pc.get("latest"), dict) else {}
        snap = it.get("primarySnapshot") if isinstance(it.get("primarySnapshot"), dict) else {}
        outcome = str(latest.get("outcome") or snap.get("outcome") or "").lower()
        if outcome and outcome != "online":
            continue
        motd_plain = str(latest.get("motdPlain") or snap.get("motdPlain") or "")
        ver_name = str(latest.get("versionName") or snap.get("versionName") or "")
        proto_raw = latest.get("protocol")
        if proto_raw is None:
            proto_raw = snap.get("protocol")
        try:
            proto = int(proto_raw) if proto_raw is not None else 0
        except Exception:
            proto = 0
        if proto < 0:
            proto = 0
        try:
            online = int(latest.get("playersOnline") or snap.get("playersOnline") or 0)
            max_pl = int(latest.get("playersMax") or snap.get("playersMax") or 0)
        except Exception:
            online, max_pl = 0, 0
        cls = it.get("classification") if isinstance(it.get("classification"), dict) else {}
        cr = cls.get("cracked")
        offline_mode = True if cr is True else (False if cr is False else None)
        try:
            ping_ms = float(latest.get("latencyMs") or 0)
        except Exception:
            ping_ms = 0.0
        infos.append(ServerInfo(
            host=host, port=port, ip=host, source="newmcs",
            version=ver_name, protocol=proto, online=online, max_players=max_pl,
            motd=motd_plain, motd_clean=clean_motd(motd_plain), ping_ms=ping_ms,
            offline_mode=offline_mode,
            country=str(it.get("country") or ""), country_code="",
            last_seen=str(latest.get("observedAt") or snap.get("observedAt") or now),
        ))
    return infos


def _fetch_newmcs(args, quiet: bool = False) -> list[ServerInfo]:
    base_url = getattr(args, "nms_url", None) or "https://newminecraftservers.net/api/v1/servers"
    mode = cracked_mode(args)
    params: dict = {
        "sort": getattr(args, "nms_sort", None) or "ranked",
        "limit": 25,
    }
    if mode == "only":
        params["family"] = "cracked"
    if not getattr(args, "nms_include_offline", False):
        params["outcome"] = "online"
    if getattr(args, "nms_search", None):
        params["q"] = args.nms_search
    if getattr(args, "nms_mode", None):
        params["mode"] = args.nms_mode
    pages_limit = getattr(args, "nms_pages", None)
    pages_limit = 10 if pages_limit is None else int(pages_limit)
    dedup: dict[tuple[str, int], ServerInfo] = {}
    total_pages: Optional[int] = None
    total_cnt: Optional[int] = None
    page = 1
    while True:
        if pages_limit and page > pages_limit:
            break
        if total_pages is not None and page > total_pages:
            break
        if page > 500:
            break
        q = {**params, "page": page}
        sep = "&" if "?" in base_url else "?"
        url = base_url + sep + urllib.parse.urlencode(q)
        data = None
        last_err = None
        for attempt in range(3):
            try:
                data = _http_json(url)
                last_err = None
                break
            except Exception as e:
                last_err = e
                time.sleep(1.0 + attempt)
        if data is None:
            eprint(f"[newmcs] стр.{page}: ошибка {last_err}")
            break
        d = data.get("data") if isinstance(data, dict) else None
        items = (d or {}).get("items") or []
        total_pages = (d or {}).get("totalPages") or total_pages
        total_cnt = (d or {}).get("total") or total_cnt
        batch = _parse_newmcs_items(items)
        for s in batch:
            dedup[(s.host.lower(), s.port)] = s
        if not quiet and (page == 1 or page % 5 == 0 or len(items) < 25):
            ep = f"/{total_pages}" if total_pages else ""
            eprint(f"[newmcs] стр.{page}{ep}: +{len(batch)}, уникальных: {len(dedup)} (всего online: {total_cnt})")
        if not items or len(items) < 25:
            break
        page += 1
        time.sleep(0.25)
    return list(dedup.values())


def cmd_newmcs(args):
    mode = cracked_mode(args)
    if mode == "no" and not getattr(args, "verify", False):
        eprint("[newmcs] для --cracked no нужен живой login-probe — включаю --verify автоматически.")
        args.verify = True
    infos = _fetch_newmcs(args, quiet=args.quiet)
    eprint(f"[newmcs] получено уникальных записей: {len(infos)}")

    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        db.upsert_servers(infos)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(infos)}")

    probe = bool(getattr(args, "probe_cracked", False)) or mode != "any"
    if getattr(args, "verify", False):
        to_check = [s for s in infos if passes_basic_filters(s, args, check_cracked=False)]
        if not to_check and infos and mode == "any" and not getattr(args, "probe_cracked", False):
            eprint("[verify] под фильтры до живого пинга никто не подошёл — проверяю все полученные.")
            to_check = infos
        live = verify_live_servers(
            to_check, db, quiet=args.quiet,
            concurrency=int(getattr(args, "concurrency", None) or 20),
            probe_cracked=probe,
        )
        finalize_and_output(live, args, db)
    else:
        finalize_and_output(infos, args, db)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# serverlist.net — список пиратских серверов (HTML)
# ---------------------------------------------------------------------------

_SL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_SL_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
    "User-Agent": _SL_UA,
    "Upgrade-Insecure-Requests": "1",
}


def _fetch_html(url: str, headers: Optional[dict] = None, timeout: float = 30.0, retries: int = 2) -> str:
    h = {"Accept": "text/html,*/*", "User-Agent": _SL_UA}
    if headers:
        h.update(headers)
    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except Exception as e:
            last_err = e
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise last_err if last_err else RuntimeError("fetch error")


def _sl_int(s: str) -> int:
    digits = re.sub(r"[^0-9]", "", s or "")
    return int(digits) if digits else 0


def _parse_serverlist_html(body: str) -> list[ServerInfo]:
    infos: list[ServerInfo] = []
    now = now_iso()
    for m in re.finditer(r'<article class="row"(.*?)</article>', body, flags=re.S):
        a = m.group(1)
        mh = re.search(r'<button[^>]*data-copy="([^"]+)"[^>]*data-copy-field="java_host"[^>]*>', a)
        if not mh:
            mh = re.search(r'<button[^>]*data-copy-field="java_host"[^>]*data-copy="([^"]+)"[^>]*>', a)
        if not mh:
            continue
        host = html.unescape(mh.group(1)).strip()
        if not host:
            continue
        port = 25565
        if ":" in host and host.count(":") == 1:
            h, p = host.rsplit(":", 1)
            if p.isdigit():
                host, port = h, int(p)
        st_m = re.search(r'<span class="st">(.*?)</span>', a, flags=re.S)
        st_txt = html.unescape(re.sub(r"<[^>]+>", "", st_m.group(1))).strip() if st_m else ""
        if "Онлайн" not in st_txt and "Online" not in st_txt:
            continue
        nm_m = re.search(r'<a class="nm"[^>]*>(.*?)</a>', a, flags=re.S)
        name = html.unescape(re.sub(r"<[^>]+>", "", nm_m.group(1))).strip() if nm_m else host
        pl_m = re.search(r'<div class="pn"><b class="tn">([^<]*)</b><span>([^<]*)</span>', a)
        online = _sl_int(pl_m.group(1)) if pl_m else 0
        max_pl = _sl_int(pl_m.group(2)) if pl_m else 0
        cc = ""
        country = ""
        flag_m = re.search(r'<img class="flag"[^>]*>', a)
        if flag_m:
            ftag = flag_m.group(0)
            cm = re.search(r'/flags/([a-z]{2})\.svg', ftag)
            if cm:
                cc = cm.group(1).upper()
            am = re.search(r'alt="([^"]+)"', ftag)
            if am:
                country = html.unescape(am.group(1))
        if not cc:
            cm = re.search(r'/flags/([a-z]{2})\.svg', a)
            if cm:
                cc = cm.group(1).upper()
        ver_m = re.search(r'<div class="meta">.*?<span>([^<]+)</span>', a, flags=re.S)
        version = html.unescape(ver_m.group(1)).strip() if ver_m else ""
        votes_m = re.search(r'data-votes="(\d+)"', a)
        votes = votes_m.group(1) if votes_m else ""
        modes = [html.unescape(x).strip() for x in re.findall(r'data-mode="[^"]*">([^<]+)</a>', a)]
        more_m = re.search(r'<span class="more"[^>]*data-tip="([^"]*)"', a)
        if more_m:
            for x in html.unescape(more_m.group(1)).split(","):
                x = x.strip()
                if x and x not in modes:
                    modes.append(x)
        motd_clean_val = name
        if modes:
            motd_clean_val += " | " + ", ".join(modes[:8])
        if votes:
            motd_clean_val += f" | votes:{votes}"
        infos.append(ServerInfo(
            host=host, port=port, ip=host, source="serverlist",
            version=version, protocol=0, online=online, max_players=max_pl,
            motd=motd_clean_val, motd_clean=clean_motd(motd_clean_val),
            offline_mode=True,
            country=country, country_code=cc,
            last_seen=now,
        ))
    return infos


def _fetch_serverlist(args, quiet: bool = False) -> list[ServerInfo]:
    base = getattr(args, "sl_base", None) or "https://serverlist.net/ru/minecraft-servery/piratskie"
    sort = getattr(args, "sl_sort", None) or "players"
    pages_limit = getattr(args, "sl_pages", None)
    pages_limit = 4 if pages_limit is None else int(pages_limit)
    dedup: dict[tuple[str, int], ServerInfo] = {}
    page = 1
    while True:
        if pages_limit and page > pages_limit:
            break
        if page > 50:
            break
        sep = "&" if "?" in base else "?"
        url = base + sep + urllib.parse.urlencode({"sort": sort, "page": page})
        headers = {**_SL_HEADERS, "Referer": base}
        try:
            body = _fetch_html(url, headers=headers, retries=2)
        except Exception as e:
            eprint(f"[serverlist] стр.{page}: ошибка {e}")
            break
        batch = _parse_serverlist_html(body)
        for s in batch:
            dedup[(s.host.lower(), s.port)] = s
        if not quiet:
            eprint(f"[serverlist] стр.{page}: +{len(batch)}, уникальных: {len(dedup)}")
        if not batch:
            break
        page += 1
        time.sleep(0.7)
    return list(dedup.values())


def cmd_serverlist(args):
    infos = _fetch_serverlist(args, quiet=args.quiet)
    eprint(f"[serverlist] получено уникальных записей: {len(infos)}")

    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        db.upsert_servers(infos)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(infos)}")

    probe = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    if getattr(args, "verify", False):
        to_check = [s for s in infos if passes_basic_filters(s, args, check_cracked=False)]
        if not to_check and infos and cracked_mode(args) == "any" and not getattr(args, "probe_cracked", False):
            eprint("[verify] под фильтры до живого пинга никто не подошёл — проверяю все полученные.")
            to_check = infos
        live = verify_live_servers(
            to_check, db, quiet=args.quiet,
            concurrency=int(getattr(args, "concurrency", None) or 20),
            probe_cracked=probe,
        )
        finalize_and_output(live, args, db)
    else:
        finalize_and_output(infos, args, db)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# Команда cracked — всё вместе
# ---------------------------------------------------------------------------

def _merge_discovered(store: dict[tuple[str, int], ServerInfo], s: ServerInfo) -> None:
    key = (s.host.lower(), s.port)
    prev = store.get(key)
    if prev is None:
        store[key] = s
        return
    srcs = sorted(set(parse_csv(prev.source)) | set(parse_csv(s.source)))
    prev.source = "+".join(srcs)
    if prev.offline_mode is None and s.offline_mode is not None:
        prev.offline_mode = s.offline_mode
    if not prev.country_code and s.country_code:
        prev.country_code = s.country_code
        prev.country = s.country or prev.country
    if not prev.motd_clean and s.motd_clean:
        prev.motd_clean = s.motd_clean
        prev.motd = s.motd
    if not prev.version and s.version:
        prev.version = s.version
    if s.ping_ms and not prev.ping_ms:
        prev.ping_ms = s.ping_ms
    if s.online > prev.online:
        prev.online = s.online
        prev.max_players = s.max_players or prev.max_players


def cmd_cracked(args):
    if cracked_mode(args) == "any":
        args.cracked = "only"
    if args.min_online is None:
        args.min_online = 1
    if args.limit_results is None:
        args.limit_results = 50
    quiet = bool(getattr(args, "quiet", False))
    sources = [x.lower() for x in parse_csv(getattr(args, "sources", None) or "breakblocks,newmcs,serverlist")]
    store: dict[tuple[str, int], ServerInfo] = {}
    for src in sources:
        try:
            if src == "breakblocks":
                items = _fetch_breakblocks_all(args, quiet=quiet)
            elif src == "newmcs":
                items = _fetch_newmcs(args, quiet=quiet)
            elif src == "serverlist":
                items = _fetch_serverlist(args, quiet=quiet)
            else:
                eprint(f"[cracked] неизвестный источник: {src}")
                continue
        except SystemExit as e:
            eprint(f"[cracked] {src} пропущен: {e}")
            continue
        except Exception as e:
            eprint(f"[cracked] {src} ошибка: {e}")
            continue
        eprint(f"[cracked] {src}: {len(items)} записей")
        for s in items:
            _merge_discovered(store, s)

    infos = list(store.values())
    candidates = [s for s in infos if passes_basic_filters(s, args, check_cracked=False)]
    eprint(f"[cracked] всего уникальных: {len(infos)}, кандидатов после фильтров (без cracked): {len(candidates)}")

    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        try:
            db.upsert_servers(infos)
        except Exception as e:
            eprint(f"[!] ошибка записи в БД: {e}")

    if getattr(args, "no_verify", False):
        live = candidates
        if cracked_mode(args) == "only":
            live = [s for s in live if s.offline_mode is True]
    else:
        live = verify_live_servers(
            candidates, db, quiet=quiet,
            concurrency=int(getattr(args, "concurrency", None) or 30),
            probe_cracked=True,
        )
    finalize_and_output(live, args, db)
    if db is not None:
        db.close()


def cmd_shodan(args):
    api_key = getattr(args, "api_key", None) or os.environ.get("SHODAN_API_KEY")
    if not api_key:
        raise SystemExit("Нужен API-ключ Shodan (--api-key или env SHODAN_API_KEY). Получить: https://account.shodan.io")

    if getattr(args, "lan", False):
        if args.min_online is None:
            args.min_online = 1
        if args.min_slots is None:
            args.min_slots = 8
        if args.max_slots is None:
            args.max_slots = 8
        if not args.motd_contains:
            args.motd_contains = [" - "]

    custom_q = getattr(args, "shodan_query", None)
    if custom_q:
        query = custom_q
    else:
        parts = ["Minecraft", "port:25565"]
        if args.country:
            cc = parse_csv(args.country)[0].upper()
            if len(cc) == 2:
                parts.append(f"country:{cc}")
        if args.version:
            parts.append(f'"{parse_csv(args.version)[0]}"')
        if args.motd_contains:
            parts.append(f'"{args.motd_contains[0]}"')
        if getattr(args, "lan", False):
            parts.append('"8"')
        query = " ".join(parts)

    url = "https://api.shodan.io/shodan/host/search?" + urllib.parse.urlencode({"key": api_key, "query": query})
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"mcfinder/{APP_VERSION}"})
    if not args.quiet:
        eprint(f"[shodan] запрос: {query}")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise SystemExit(f"Shodan HTTP {e.code}: {err_body or e.reason}")
    except Exception as e:
        raise SystemExit(f"Ошибка запроса к Shodan: {e}")

    try:
        data = json.loads(raw)
    except Exception:
        raise SystemExit(f"Shodan вернул не JSON: {raw[:200]}")

    matches = data.get("matches") if isinstance(data, dict) else []
    total = data.get("total") if isinstance(data, dict) else len(matches)
    infos: list[ServerInfo] = []
    now = now_iso()
    for m in matches or []:
        if not isinstance(m, dict):
            continue
        ip_s = str(m.get("ip_str") or "")
        port = int(m.get("port") or 25565)
        if not ip_s:
            continue
        banner = str(m.get("data") or "")
        loc = m.get("location") if isinstance(m.get("location"), dict) else {}
        ver_s = ""
        online = 0
        max_pl = 0
        motd_s = ""
        mv = re.search(r"Version:\s*(.+)", banner)
        if mv:
            ver_s = mv.group(1).strip().splitlines()[0]
        mp = re.search(r"Online Players:\s*(\d+)", banner)
        if mp:
            online = int(mp.group(1))
        mm = re.search(r"Maximum Players:\s*(\d+)", banner)
        if mm:
            max_pl = int(mm.group(1))
        md = re.search(r"Description:\s*(.+)", banner)
        if md:
            motd_s = md.group(1).strip().splitlines()[0]
        infos.append(ServerInfo(
            host=ip_s,
            port=port,
            ip=ip_s,
            source="shodan",
            version=ver_s,
            protocol=0,
            online=online,
            max_players=max_pl,
            motd=motd_s,
            motd_clean=clean_motd(motd_s),
            country=str(loc.get("country_name") or ""),
            country_code=str(loc.get("country_code") or ""),
            city=str(loc.get("city") or ""),
            isp=str(m.get("isp") or ""),
            org=str(m.get("org") or ""),
            asn=str(m.get("asn") or ""),
            last_seen=str(m.get("timestamp") or now),
        ))

    eprint(f"[shodan] получено записей: {len(infos)} (всего по запросу в Shodan: {total})")
    db = DB(args.db) if getattr(args, "db", None) else None
    if db is not None and infos:
        db.upsert_servers(infos)
        eprint(f"[+] в БД {args.db} сохранено/обновлено: {len(infos)}")

    probe = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    if getattr(args, "verify", False):
        to_check = [s for s in infos if passes_basic_filters(s, args, check_cracked=False)]
        if not to_check and infos and cracked_mode(args) == "any" and not getattr(args, "probe_cracked", False):
            to_check = infos
        live = verify_live_servers(
            to_check, db, quiet=args.quiet,
            concurrency=int(getattr(args, "concurrency", None) or 20),
            probe_cracked=probe,
        )
        finalize_and_output(live, args, db)
    else:
        finalize_and_output(infos, args, db)
    if db is not None:
        db.close()


def cmd_asn(args):
    asns = []
    for raw in parse_csv(args.asn):
        s = raw.strip().upper().lstrip("AS")
        if s.isdigit():
            asns.append(s)
    if not asns:
        raise SystemExit("Не указаны корректные номера ASN (например: 24940,16276)")

    min_prefix = int(getattr(args, "min_prefix", 16) or 16)
    all_cidrs: list[str] = []
    seen: set[str] = set()
    for idx, asn in enumerate(asns):
        if idx > 0:
            time.sleep(0.5)
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"mcfinder/{APP_VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as e:
            eprint(f"[asn] AS{asn} ошибка: {e}")
            continue
        prefixes = ((data.get("data") or {}).get("prefixes")) or []
        added = 0
        for p in prefixes:
            pfx = str(p.get("prefix") or "").strip()
            if not pfx or ":" in pfx:  # только IPv4
                continue
            try:
                net = ipaddress.ip_network(pfx, strict=False)
            except ValueError:
                continue
            if net.prefixlen < min_prefix:
                continue
            norm = str(net)
            if norm not in seen:
                seen.add(norm)
                all_cidrs.append(norm)
                added += 1
        if not args.quiet:
            eprint(f"[asn] AS{asn}: +{added} IPv4-подсетей (/{min_prefix} и уже)")

    if not all_cidrs:
        raise SystemExit("Не удалось получить ни одного IPv4 CIDR.")

    out_file = args.out_file or "asn_cidrs.txt"
    d = os.path.dirname(os.path.abspath(out_file))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        for c in sorted(all_cidrs):
            f.write(c + "\n")
    eprint(f"[+] Сохранено {len(all_cidrs)} CIDR в {out_file}")
    eprint(f"    Скан: python tools/mcfinder.py scan --mode cidr --cidr-file {out_file} --ports 25565 --db tools/mcfinder.db")


def cmd_refresh(args):
    if getattr(args, "lan", False):
        if args.min_online is None:
            args.min_online = 1
        if args.min_slots is None:
            args.min_slots = 8
        if args.max_slots is None:
            args.max_slots = 8
        if not args.motd_contains:
            args.motd_contains = [" - "]
    db = DB(args.db)
    infos = db.load_servers()
    eprint(f"[=] в БД {args.db}: {len(infos)} серверов")
    probe = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    cand = infos
    if getattr(args, "lan", False):
        cand = [s for s in infos if s.max_players == 8 and " - " in (s.motd_clean or "")]
        if not cand:
            eprint("[refresh] в БД нет LAN-кандидатов (8 слотов, ' - ' в MOTD) — проверяю всю БД.")
            cand = infos
    if probe:
        cand = [s for s in cand if passes_basic_filters(s, args, check_cracked=False)]
    live = verify_live_servers(
        cand, db, quiet=args.quiet,
        concurrency=int(getattr(args, "concurrency", 30) or 30),
        probe_cracked=probe,
    )
    finalize_and_output(live, args, db)
    db.close()


def cmd_query(args):
    db = DB(args.db)
    infos = db.load_servers()
    eprint(f"[=] в БД {args.db}: {len(infos)} серверов")
    probe = bool(getattr(args, "probe_cracked", False)) or cracked_mode(args) != "any"
    if getattr(args, "verify", False):
        cand = [
            s for s in infos
            if passes_basic_filters(s, args, check_cracked=not probe) and passes_geo_filters(s, args)
        ]
        live = verify_live_servers(
            cand, db, quiet=args.quiet,
            concurrency=int(getattr(args, "concurrency", 30) or 30),
            probe_cracked=probe,
        )
        finalize_and_output(live, args, db)
    elif probe:
        cand = [
            s for s in infos
            if passes_basic_filters(s, args, check_cracked=False) and passes_geo_filters(s, args)
        ]
        if cand:
            eprint(f"[probe] определяю offline-mode у {len(cand)} серверов из БД...")
            probe_offline_modes(
                cand,
                hproto=int(getattr(args, "handshake_protocol", 776) or 776),
                concurrency=int(getattr(args, "concurrency", 30) or 30),
                quiet=args.quiet,
            )
            try:
                db.upsert_servers(cand)
            except Exception:
                pass
        finalize_and_output(infos, args, db)
    else:
        finalize_and_output(infos, args, db)
    db.close()


def main(argv: Optional[list[str]] = None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    raw_argv = sys.argv[1:] if argv is None else argv
    if not raw_argv:
        cmd_menu()
        return
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "query":
        cmd_query(args)
    elif args.cmd == "serverseeker":
        cmd_serverseeker(args)
    elif args.cmd == "breakblocks":
        cmd_breakblocks(args)
    elif args.cmd == "newmcs":
        cmd_newmcs(args)
    elif args.cmd == "serverlist":
        cmd_serverlist(args)
    elif args.cmd == "cracked":
        cmd_cracked(args)
    elif args.cmd == "shodan":
        cmd_shodan(args)
    elif args.cmd == "asn":
        cmd_asn(args)
    elif args.cmd == "refresh":
        cmd_refresh(args)
    elif args.cmd == "menu":
        cmd_menu()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
