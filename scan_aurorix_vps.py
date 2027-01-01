#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scan_aurorix_vps.py — запуск mcfinder.py для Aurorix чанками с авто-калибровкой скорости.

Все результаты складываются в одну SQLite-базу (--db).
По умолчанию перед сканом делает короткий прогон на 25500-25529:
  1) измеряет реальный пинг (p90) и ставит timeout с запасом (p90 * 2.0, в пределах 0.45..1.20s);
  2) проверяет ступени per_ip (6 -> 10 -> 15 -> 20) и останавливается до начала потерь;
  3) берёт шаг назад (×0.8, небольшой запас), чтобы не терять серверы на длинном прогоне.

Примеры:
  python3 scan_aurorix_vps.py
  python3 scan_aurorix_vps.py --start 20000 --end 25999 --chunk 1000 --out-json aurorix.json
  python3 scan_aurorix_vps.py --no-auto-tune --concurrency 150 --per-ip 5 --timeout 0.75
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional


def _load_mcfinder(mcfinder_path: Path):
    parent = str(mcfinder_path.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)
    import mcfinder  # type: ignore

    return mcfinder


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * pct))))
    return s[idx]


async def _probe_slice(
    mcfinder,
    resolved: list[tuple[str, str]],
    ports: list[int],
    per_ip: int,
    timeout: float,
    hproto: int,
) -> tuple[int, list[float], float]:
    """Прогоняет один срез (host, port) с честным лимитом per_ip и возвращает (hits, pings_ms, elapsed_s)."""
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
                info, _ = await mcfinder.ping_mc(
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


def auto_tune(
    mcfinder_path: Path,
    probe_ports: list[int],
    hproto: int = 776,
    fallback_concurrency: int = 32,
    fallback_per_ip: int = 3,
    fallback_timeout: float = 0.85,
) -> tuple[int, int, float, int]:
    """Подбирает (concurrency, per_ip, timeout, n_nodes) с небольшим запасом безопасности."""
    mcfinder = _load_mcfinder(mcfinder_path)
    providers = mcfinder.load_providers()
    hosts = list((providers.get("aurorix") or {}).get("hosts") or mcfinder.DEFAULT_AURORIX_NODES)

    resolved: list[tuple[str, str]] = []
    seen_ips: set[str] = set()
    for h in hosts:
        try:
            ip = socket.gethostbyname(h)
        except OSError:
            continue
        if ip not in seen_ips:
            seen_ips.add(ip)
            resolved.append((h, ip))

    if not resolved:
        print("[tune] не удалось отрезолвить ни одной ноды, беру безопасные значения по умолчанию")
        return fallback_concurrency, fallback_per_ip, fallback_timeout, 27

    n_nodes = len(resolved)
    total_probe = n_nodes * len(probe_ports)
    print(f"[tune] калибровка на {n_nodes} нодах × {len(probe_ports)} портов ({total_probe} целей)...")

    # 1) Базовый замер (умеренный per_ip=4, щедрый timeout=1.0s)
    base_per_ip = 4
    base_timeout = 1.0
    base_hits, base_pings, base_el = asyncio.run(
        _probe_slice(mcfinder, resolved, probe_ports, base_per_ip, base_timeout, hproto)
    )
    base_rate = total_probe / base_el
    print(
        f"[tune] база   per_ip={base_per_ip:2d} timeout={base_timeout:.2f}s -> "
        f"{base_rate:5.0f}/s | mc={base_hits:2d} ({base_el:.1f}s)"
    )

    if base_hits < 3:
        print("[tune] слишком мало ответов на базе — оставляю безопасные значения по умолчанию")
        return fallback_concurrency, fallback_per_ip, fallback_timeout, n_nodes

    p50 = _percentile(base_pings, 0.50)
    p90 = _percentile(base_pings, 0.90)
    # Небольшой запас: 2.0× от p90 пинга, в разумных границах [0.45, 1.20] сек
    safe_timeout = round(max(0.45, min(1.20, (p90 * 2.0) / 1000.0)), 2)
    print(f"[tune] пинг: p50={p50:.0f}ms p90={p90:.0f}ms -> timeout с запасом = {safe_timeout:.2f}s")

    # 2) Подбор максимального чистого per_ip (если на ступени потери > 15%, стоп)
    min_ok_hits = max(1, int(base_hits * 0.85))
    best_per_ip = base_per_ip
    best_rate = base_rate
    for cand in (6, 10, 15, 20):
        hits, _, el = asyncio.run(
            _probe_slice(mcfinder, resolved, probe_ports, cand, safe_timeout, hproto)
        )
        rate = total_probe / el
        ok = hits >= min_ok_hits
        mark = "OK" if ok else "ПОТЕРИ, стоп"
        print(
            f"[tune] тест   per_ip={cand:2d} timeout={safe_timeout:.2f}s -> "
            f"{rate:5.0f}/s | mc={hits:2d} ({el:.1f}s) [{mark}]"
        )
        if ok:
            best_per_ip = cand
            best_rate = rate
        else:
            break

    # Небольшой запас безопасности по потокам (~20% ниже найденного потолка)
    safe_per_ip = max(3, int(round(best_per_ip * 0.8)))
    safe_concurrency = safe_per_ip * n_nodes
    print(
        f"[tune] итог (с запасом): per_ip={safe_per_ip} concurrency={safe_concurrency} "
        f"timeout={safe_timeout:.2f}s (ожидаемо ~{best_rate * (safe_per_ip / best_per_ip):.0f}/s)"
    )
    return safe_concurrency, safe_per_ip, safe_timeout, n_nodes


def main() -> int:
    here = Path(__file__).resolve().parent
    p = argparse.ArgumentParser(description="Chunked Aurorix runner for mcfinder.py with auto-tune")
    p.add_argument("--mcfinder", default=str(here / "mcfinder.py"), help="путь к mcfinder.py")
    p.add_argument("--db", default=str(here / "mcfinder.db"), help="путь к SQLite-базе")
    p.add_argument("--start", type=int, default=20000, help="начальный порт (по умолчанию 20000)")
    p.add_argument("--end", type=int, default=25999, help="конечный порт (по умолчанию 25999)")
    p.add_argument("--chunk", type=int, default=1000, help="размер чанка портов (по умолчанию 1000)")
    p.add_argument("--concurrency", type=int, default=None, help="общий лимит потоков (если без авто-калибровки)")
    p.add_argument("--per-ip", type=int, default=None, help="лимит потоков на один IP (если без авто-калибровки)")
    p.add_argument("--timeout", type=float, default=None, help="таймаут чтения SLP, сек (если без авто-калибровки)")
    p.add_argument("--handshake-protocol", type=int, default=776, help="protocol в handshake (по умолчанию 776)")
    p.add_argument("--no-auto-tune", action="store_true", help="отключить авто-калибровку скорости")
    p.add_argument("--limit-results", type=int, default=20, help="сколько строк печатать после чанка")
    p.add_argument("--out-json", help="экспортировать все aurorix-серверы из БД в JSON после завершения")
    args = p.parse_args()

    mcfinder = Path(args.mcfinder)
    if not mcfinder.is_file():
        print(f"[!] не найден {mcfinder}", file=sys.stderr)
        return 1
    if args.start > args.end or args.chunk <= 0:
        print("[!] некорректные start/end/chunk", file=sys.stderr)
        return 1

    n_nodes = 27
    concurrency = args.concurrency
    per_ip = args.per_ip
    timeout = args.timeout

    if not args.no_auto_tune and (concurrency is None or per_ip is None or timeout is None):
        probe_ports = list(range(25500, 25530))
        t_conc, t_pip, t_to, n_nodes = auto_tune(
            mcfinder, probe_ports, hproto=args.handshake_protocol
        )
        if concurrency is None:
            concurrency = t_conc
        if per_ip is None:
            per_ip = t_pip
        if timeout is None:
            timeout = t_to
    else:
        if concurrency is None:
            concurrency = 150
        if per_ip is None:
            per_ip = 5
        if timeout is None:
            timeout = 0.75

    total_targets = (args.end - args.start + 1) * n_nodes
    eff_conc = min(concurrency, per_ip * n_nodes)
    est_min = (total_targets * timeout / max(1, eff_conc)) / 60.0

    print(f"\n[*] mcfinder: {mcfinder}")
    print(f"[*] db:       {args.db}")
    print(f"[*] range:    {args.start}-{args.end} (chunk={args.chunk}, ~{total_targets} целей)")
    print(f"[*] tune:     concurrency={concurrency} per_ip={per_ip} timeout={timeout:.2f}s (оценка ~{est_min:.1f} мин)")

    # Идём сверху вниз (25000-25999 самые плотные)
    cur_end = args.end
    try:
        while cur_end >= args.start:
            cur_start = max(args.start, cur_end - args.chunk + 1)
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            print(f"\n=== [{ts}] Скан {cur_start}-{cur_end} ===", flush=True)
            cmd = [
                sys.executable,
                str(mcfinder),
                "scan",
                "--mode", "aurorix",
                "--aurorix-ports", f"{cur_start}-{cur_end}",
                "--db", args.db,
                "--concurrency", str(concurrency),
                "--per-ip", str(per_ip),
                "--timeout", str(timeout),
                "--handshake-protocol", str(args.handshake_protocol),
                "--limit-results", str(args.limit_results),
            ]
            rc = subprocess.call(cmd)
            if rc != 0:
                print(f"[!] чанк {cur_start}-{cur_end} завершился с кодом {rc}", file=sys.stderr)
                return rc
            cur_end = cur_start - 1
    except KeyboardInterrupt:
        print(f"\n[!] прервано, всё найденное уже сохранено в {args.db}", file=sys.stderr)
        return 130

    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"\n=== [{ts}] Готово. База: {args.db} ===", flush=True)

    if args.out_json:
        subprocess.call([
            sys.executable,
            str(mcfinder),
            "query",
            "--db", args.db,
            "--source", "aurorix",
            "--out", args.out_json,
            "--limit-results", "50000",
        ])
        print(f"[+] JSON экспортирован в {args.out_json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
