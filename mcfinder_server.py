#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mcfinder_server.py — серверная версия mcfinder.py со ВСЕМ функционалом оригинала,
но адаптированная под быстрый VPS/хостинг:

  * 100% всех режимов, меню, фильтров, сортировок, query/--verify/API из mcfinder.py;
  * авто-калибровка скорости (RTT p90 × 2.0 и подбор max per_ip с запасом ~20%);
  * более широкие порты по умолчанию:
      - aurorix: 20000-25999 (проходит сверху вниз, сначала самые плотные 25xxx)
      - gamely:  25000-25999
      - mcnode:  25000-25999
  * лимит вывода по умолчанию выключен (∞ вместо 50 строк);
  * устойчивый к кодировкам ввод (не падает с UnicodeDecodeError по SSH/PowerShell);
  * авто-исправление пробелов и раскладки в именах провайдеров ('aurorix gamely', 'фгaurorix');
  * отдельный конфиг mcfinder_server_config.json (не затирает конфиг домашнего ПК).

Использование (полностью совместимо с mcfinder.py):
  python3 mcfinder_server.py                    # интерактивное меню со всеми настройками
  python3 mcfinder_server.py scan --mode provider --provider aurorix,gamely --db mcfinder.db
  python3 mcfinder_server.py query --db mcfinder.db --verify
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import time
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import mcfinder as mf  # noqa: E402

# ---------------------------------------------------------------------------
# Серверные дефолты (отдельно от домашнего mcfinder_config.json)
# ---------------------------------------------------------------------------

SERVER_CONFIG_FILE = str(HERE / "mcfinder_server_config.json")
SERVER_DEFAULT_PORTS = {
    "aurorix": "20000-25999",
    "gamely": "25000-25999",
    "mcnode": "25000-25999",
}
SERVER_FALLBACK_PER_IP = 8
SERVER_FALLBACK_CONCURRENCY = 270
SERVER_FALLBACK_TIMEOUT = 0.75
SERVER_RANDOM_CONCURRENCY = 250
SERVER_RANDOM_TIMEOUT = 1.0

# Таблица для мягкого исправления опечаток вроде "фгaurorix" -> "aurorix"
_RU_TO_EN = str.maketrans(
    "йцукенгшщзхъфывапролджэячсмитьбюЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ",
    "qwertyuiop[]asdfghjkl;'zxcvbnm,.QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>",
)

_NO_AUTO_TUNE = os.environ.get("MCFINDER_NO_TUNE", "").strip().lower() in ("1", "true", "yes")
_orig_load_providers = mf.load_providers
_orig_default_menu_state = mf._default_menu_state
_orig_cmd_scan = mf.cmd_scan
_orig_gen_node_targets = mf.gen_node_targets
_orig_parse_ports = mf.parse_ports


# ---------------------------------------------------------------------------
# Устойчивый ввод (Windows PowerShell <-> SSH без UnicodeDecodeError)
# ---------------------------------------------------------------------------

def _safe_input(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    raw_bytes = sys.stdin.buffer.readline()
    if raw_bytes == b"":
        raise EOFError
    # Убираем перевод строки
    raw_bytes = raw_bytes.rstrip(b"\r\n")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw_bytes.decode("cp1251")
        except UnicodeDecodeError:
            return raw_bytes.decode("utf-8", errors="ignore")


def _safe_prompt_str(label: str, current: Optional[str] = None, allow_clear: bool = True) -> Optional[str]:
    cur_txt = f" [{current}]" if current not in (None, "") else ""
    hint = " (Enter = оставить, - = очистить)" if (allow_clear and current) else ""
    try:
        raw = _safe_input(f"  {label}{cur_txt}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        return current
    if raw == "":
        return current
    if allow_clear and raw == "-":
        return None
    return raw


def _normalize_provider_spec(raw: str, providers: dict) -> str:
    """Чинит пробелы вместо запятых ('aurorix gamely') и кириллический мусор ('фгaurorix')."""
    if not raw:
        return "all"
    tokens = [t.strip().lower() for t in raw.replace(";", ",").replace(" ", ",").split(",") if t.strip()]
    known = set(providers.keys())
    fixed: list[str] = []
    for tok in tokens:
        if tok == "all" or tok in known:
            fixed.append(tok)
            continue
        # Вариант 1: перевод всей строки с RU раскладки на EN
        en_tok = tok.translate(_RU_TO_EN).lower()
        if en_tok in known:
            mf.eprint(f"[fix] провайдер '{tok}' -> '{en_tok}'")
            fixed.append(en_tok)
            continue
        # Вариант 2: отбросить ведущие не-ASCII символы ('фгaurorix' -> 'aurorix')
        ascii_tail = tok.encode("ascii", "ignore").decode("ascii").strip()
        if ascii_tail in known:
            mf.eprint(f"[fix] провайдер '{tok}' -> '{ascii_tail}'")
            fixed.append(ascii_tail)
            continue
        # Вариант 3: совпадение по окончанию с известным именем
        matched = next((k for k in known if tok.endswith(k)), None)
        if matched:
            mf.eprint(f"[fix] провайдер '{tok}' -> '{matched}'")
            fixed.append(matched)
            continue
        fixed.append(tok)
    return ",".join(fixed)


# ---------------------------------------------------------------------------
# Широкие серверные диапазоны портов (сверху вниз — сначала плотные 25xxx)
# ---------------------------------------------------------------------------

def _server_load_providers(path: Optional[str] = None) -> dict[str, dict]:
    data = _orig_load_providers(path)
    out: dict[str, dict] = {}
    for name, cfg in data.items():
        c = dict(cfg)
        key = name.lower()
        if key in SERVER_DEFAULT_PORTS and c.get("ports") in ("25500-25999", "25000-25999", None, ""):
            c["ports"] = SERVER_DEFAULT_PORTS[key]
        out[name] = c
    return out


def _server_parse_ports_desc(spec: str) -> list[int]:
    ports = _orig_parse_ports(spec)
    # Если диапазон большой — идём сверху вниз (25999 -> 20000), чтобы самые плотные 25xxx нашлись сразу
    if len(ports) > 500:
        ports.reverse()
    return ports


async def _server_gen_node_targets(hosts: list[str], ports: list[int], source: str, quiet: bool = False):
    ports_iter = list(ports)
    if len(ports_iter) > 500 and ports_iter[0] < ports_iter[-1]:
        ports_iter.reverse()
    async for t in _orig_gen_node_targets(hosts, ports_iter, source, quiet):
        yield t


def _server_default_menu_state() -> dict:
    st = _orig_default_menu_state()
    st["aurorix_ports"] = "20000-25999"
    st["node_ports"] = "25000-25999"
    st["limit_results"] = None  # ∞ — не обрезать до 50 строк
    st["concurrency"] = None    # авто-калибровка на старте
    st["per_ip"] = None         # авто-калибровка на старте
    st["timeout"] = None        # авто-калибровка на старте
    return st


# ---------------------------------------------------------------------------
# Авто-калибровка скорости с небольшим запасом (~20%)
# ---------------------------------------------------------------------------

def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * pct))))
    return s[idx]


def _resolve_target_nodes(args) -> list[tuple[str, str]]:
    modes = [m.strip().lower() for m in mf.parse_csv(args.mode)]
    hosts: list[str] = []
    providers = _server_load_providers(getattr(args, "providers_file", None))
    if "provider" in modes:
        spec = _normalize_provider_spec(getattr(args, "provider", None) or "all", providers)
        args.provider = spec
        names = list(providers.keys()) if spec == "all" else [x.strip().lower() for x in mf.parse_csv(spec)]
        for name in names:
            cfg = providers.get(name)
            if cfg and (cfg.get("type") or "nodes").lower() == "nodes":
                hosts.extend(cfg.get("hosts") or [])
    if "aurorix" in modes:
        hosts.extend(mf.DEFAULT_AURORIX_NODES)
    if "nodes" in modes and getattr(args, "nodes", None):
        hosts.extend(mf.parse_csv(args.nodes))

    resolved: list[tuple[str, str]] = []
    seen_ips: set[str] = set()
    for h in hosts:
        h = h.strip()
        if not h:
            continue
        try:
            ip = socket.gethostbyname(h)
        except OSError:
            continue
        if ip not in seen_ips:
            seen_ips.add(ip)
            resolved.append((h, ip))
    return resolved


async def _probe_slice(
    resolved: list[tuple[str, str]],
    ports: list[int],
    per_ip: int,
    timeout: float,
    hproto: int,
) -> tuple[int, list[float], float]:
    ip_queues: dict[str, asyncio.Queue] = {}
    workers: list[asyncio.Task] = []
    pings: list[float] = []
    hits = 0

    async def worker(q: asyncio.Queue):
        nonlocal hits
        while True:
            item = await q.get()
            if item is None:
                q.task_done()
                break
            host, ip, port = item
            try:
                info, _ = await mf.ping_mc(
                    ip, port, host, handshake_protocol=hproto, timeout=timeout, connect_timeout=min(timeout, 0.7)
                )
                if info is not None:
                    hits += 1
                    pings.append(float(info.ping_ms))
            finally:
                q.task_done()

    for host, ip in resolved:
        q = ip_queues.get(ip)
        if q is None:
            q = asyncio.Queue()
            ip_queues[ip] = q
            for _ in range(per_ip):
                workers.append(asyncio.create_task(worker(q)))
    for port in ports:
        for host, ip in resolved:
            await ip_queues[ip].put((host, ip, port))
    for q in ip_queues.values():
        for _ in range(per_ip):
            await q.put(None)

    t0 = time.perf_counter()
    await asyncio.gather(*workers)
    elapsed = max(0.001, time.perf_counter() - t0)
    return hits, pings, elapsed


def _auto_tune_for_nodes(args) -> tuple[int, int, float]:
    resolved = _resolve_target_nodes(args)
    if not resolved:
        return SERVER_FALLBACK_CONCURRENCY, SERVER_FALLBACK_PER_IP, SERVER_FALLBACK_TIMEOUT

    n_nodes = len(resolved)
    # Если нод мало (напр. gamely = 7), берём больше портов на срез, чтобы было достаточно живых ответов
    span = 30 if n_nodes >= 15 else 60
    probe_ports = list(range(25500, 25500 + span))
    total_probe = n_nodes * len(probe_ports)
    hproto = int(getattr(args, "handshake_protocol", 776) or 776)

    mf.eprint(f"[tune] авто-калибровка на {n_nodes} нодах × {len(probe_ports)} портов ({total_probe} целей)...")
    base_per_ip = 4 if n_nodes >= 12 else 6
    base_timeout = 1.0
    base_hits, base_pings, base_el = asyncio.run(
        _probe_slice(resolved, probe_ports, base_per_ip, base_timeout, hproto)
    )
    base_rate = total_probe / base_el
    mf.eprint(
        f"[tune] база   per_ip={base_per_ip:2d} timeout={base_timeout:.2f}s -> "
        f"{base_rate:5.0f}/s | mc={base_hits:2d} ({base_el:.1f}s)"
    )

    if base_hits < 2:
        # Недостаточно данных — берём безопасные серверные дефолты
        conc = max(SERVER_FALLBACK_PER_IP * n_nodes, 64)
        mf.eprint(
            f"[tune] мало ответов на срезе — беру серверные дефолты: "
            f"per_ip={SERVER_FALLBACK_PER_IP} concurrency={conc} timeout={SERVER_FALLBACK_TIMEOUT:.2f}s"
        )
        return conc, SERVER_FALLBACK_PER_IP, SERVER_FALLBACK_TIMEOUT

    p50 = _percentile(base_pings, 0.50)
    p90 = _percentile(base_pings, 0.90)
    safe_timeout = round(max(0.45, min(1.20, (p90 * 2.0) / 1000.0)), 2)
    mf.eprint(f"[tune] пинг: p50={p50:.0f}ms p90={p90:.0f}ms -> timeout с запасом = {safe_timeout:.2f}s")

    # Для малого числа нод (напр. 7 у gamely) пробуем ступени повыше, чтобы набрать высокий общий поток
    steps = (6, 10, 15, 20) if n_nodes >= 12 else (10, 16, 24, 32)
    min_ok_hits = max(1, int(base_hits * 0.85))
    best_per_ip = base_per_ip
    best_rate = base_rate
    for cand in steps:
        hits, _, el = asyncio.run(_probe_slice(resolved, probe_ports, cand, safe_timeout, hproto))
        rate = total_probe / el
        ok = hits >= min_ok_hits
        mark = "OK" if ok else "ПОТЕРИ, стоп"
        mf.eprint(
            f"[tune] тест   per_ip={cand:2d} timeout={safe_timeout:.2f}s -> "
            f"{rate:5.0f}/s | mc={hits:2d} ({el:.1f}s) [{mark}]"
        )
        if ok:
            best_per_ip = cand
            best_rate = rate
        else:
            break

    # Небольшой запас безопасности (~20% ниже найденного потолка)
    safe_per_ip = max(3, int(round(best_per_ip * 0.8)))
    safe_concurrency = max(safe_per_ip * n_nodes, 16)
    mf.eprint(
        f"[tune] итог (с запасом): per_ip={safe_per_ip} concurrency={safe_concurrency} "
        f"timeout={safe_timeout:.2f}s (ожидаемо ~{best_rate * (safe_per_ip / best_per_ip):.0f}/s)"
    )
    return safe_concurrency, safe_per_ip, safe_timeout


def _server_cmd_scan(args):
    modes = [m.strip().lower() for m in mf.parse_csv(args.mode)]
    providers = _server_load_providers(getattr(args, "providers_file", None))
    if "provider" in modes:
        args.provider = _normalize_provider_spec(getattr(args, "provider", None) or "all", providers)

    node_mode = any(m in ("aurorix", "nodes", "provider") for m in modes) and not any(
        m in ("aternos", "e4mc") for m in modes
    )
    if node_mode:
        need_tune = (
            not _NO_AUTO_TUNE
            and not getattr(args, "quiet", False)
            and (args.concurrency is None or getattr(args, "per_ip", None) is None or args.timeout is None)
        )
        if need_tune:
            t_conc, t_pip, t_to = _auto_tune_for_nodes(args)
            if args.concurrency is None:
                args.concurrency = t_conc
            if getattr(args, "per_ip", None) is None:
                args.per_ip = t_pip
            if args.timeout is None:
                args.timeout = t_to
        else:
            if args.concurrency is None:
                args.concurrency = SERVER_FALLBACK_CONCURRENCY
            if getattr(args, "per_ip", None) is None:
                args.per_ip = SERVER_FALLBACK_PER_IP
            if args.timeout is None:
                args.timeout = SERVER_FALLBACK_TIMEOUT
    elif modes not in (["aternos"], ["e4mc"]):
        if args.concurrency is None:
            args.concurrency = SERVER_RANDOM_CONCURRENCY
        if args.timeout is None:
            args.timeout = SERVER_RANDOM_TIMEOUT

    return _orig_cmd_scan(args)


def _apply_server_patches():
    mf.DEFAULT_MENU_CONFIG_FILE = SERVER_CONFIG_FILE
    mf.load_providers = _server_load_providers
    mf._default_menu_state = _server_default_menu_state
    mf._prompt_str = _safe_prompt_str
    mf.gen_node_targets = _server_gen_node_targets
    mf.parse_ports = _server_parse_ports_desc
    mf.cmd_scan = _server_cmd_scan


def main():
    _apply_server_patches()
    # Подсказка при запуске меню
    if len(sys.argv) == 1:
        mf.eprint(
            "[server] Режим VPS/хостинга: авто-калибровка скорости (с запасом), "
            "широкие порты (aurorix 20000-25999, gamely/mcnode 25000-25999), лимит вывода = ∞"
        )
    mf.main()


if __name__ == "__main__":
    main()
