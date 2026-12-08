#!/usr/bin/env python3
"""
auth_audit.py — Auditoría de accesos SSH a partir de /var/log/auth.log.

Detecta intentos de fuerza bruta, usuarios inexistentes y accesos correctos
desde IPs que antes fallaron (posible intrusión). Genera un informe por
terminal y, opcionalmente, un JSON para el equipo SOC y las reglas de bloqueo
para UFW o iptables.

Solo usa la biblioteca estándar. Nunca ejecuta reglas de cortafuegos:
las imprime para que el administrador las revise y aplique.

Uso:
    python3 auth_audit.py -f /var/log/auth.log
    python3 auth_audit.py -f auth.log --threshold 5 --json informe.json
    python3 auth_audit.py -f auth.log --block ufw
    zcat /var/log/auth.log.*.gz | python3 auth_audit.py -f -
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, TextIO

# --- Patrones -------------------------------------------------------------

# Cabecera de syslog clásica ("Dec  8 14:23:01 host sshd[123]: ...")
# o ISO 8601 (rsyslog moderno: "2026-12-08T14:23:01.123+01:00 host sshd[123]: ...").
HEADER = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$"
)

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

EVENTS: list[tuple[str, re.Pattern[str]]] = [
    ("failed_invalid", re.compile(rf"^Failed \S+ for invalid user (?P<user>\S*) from {IP} port \d+")),
    ("failed", re.compile(rf"^Failed \S+ for (?P<user>\S+) from {IP} port \d+")),
    ("invalid_user", re.compile(rf"^Invalid user (?P<user>\S*) from {IP}(?: port \d+)?")),
    ("accepted", re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} port \d+")),
]


@dataclass
class IpStats:
    failed: int = 0
    invalid_users: set[str] = field(default_factory=set)
    users_tried: Counter = field(default_factory=Counter)
    accepted: list[dict] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None


@dataclass
class Report:
    lines_read: int = 0
    sshd_lines: int = 0
    by_ip: dict[str, IpStats] = field(default_factory=lambda: defaultdict(IpStats))

    # -- análisis --
    def feed(self, lines: Iterable[str]) -> None:
        for raw in lines:
            self.lines_read += 1
            head = HEADER.match(raw.rstrip("\n"))
            if not head:
                continue
            self.sshd_lines += 1
            msg, ts = head["msg"], head["ts"]
            for kind, pattern in EVENTS:
                m = pattern.match(msg)
                if not m:
                    continue
                ip = m["ip"]
                if not _is_ip(ip):
                    break
                st = self.by_ip[ip]
                st.first_seen = st.first_seen or ts
                st.last_seen = ts
                user = m["user"]
                if kind in ("failed", "failed_invalid"):
                    st.failed += 1
                    st.users_tried[user] += 1
                    if kind == "failed_invalid":
                        st.invalid_users.add(user)
                elif kind == "invalid_user":
                    st.invalid_users.add(user)
                elif kind == "accepted":
                    st.accepted.append({"user": user, "method": m["method"], "time": ts})
                break

    def suspects(self, threshold: int) -> list[tuple[str, IpStats]]:
        rows = [(ip, st) for ip, st in self.by_ip.items() if st.failed >= threshold]
        return sorted(rows, key=lambda r: r[1].failed, reverse=True)

    def compromised(self, threshold: int) -> list[tuple[str, IpStats]]:
        """IPs que superan el umbral de fallos y además consiguieron entrar."""
        return [(ip, st) for ip, st in self.suspects(threshold) if st.accepted]

    def to_dict(self, threshold: int) -> dict:
        def ip_entry(ip: str, st: IpStats) -> dict:
            return {
                "ip": ip,
                "failed_attempts": st.failed,
                "top_users": st.users_tried.most_common(5),
                "invalid_users": sorted(st.invalid_users),
                "successful_logins": st.accepted,
                "first_seen": st.first_seen,
                "last_seen": st.last_seen,
            }

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "threshold": threshold,
            "lines_read": self.lines_read,
            "sshd_lines": self.sshd_lines,
            "unique_ips": len(self.by_ip),
            "total_failed": sum(s.failed for s in self.by_ip.values()),
            "suspects": [ip_entry(ip, st) for ip, st in self.suspects(threshold)],
            "possible_compromise": [ip for ip, _ in self.compromised(threshold)],
        }


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# --- Salida ---------------------------------------------------------------

def block_rules(ips: Iterable[str], backend: str) -> list[str]:
    rules = []
    for ip in ips:
        if backend == "ufw":
            rules.append(f"sudo ufw deny from {ip} to any port 22 proto tcp")
        else:
            cmd = "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"
            rules.append(f"sudo {cmd} -A INPUT -s {ip} -p tcp --dport 22 -j DROP")
    return rules


def print_report(rep: Report, threshold: int, out: TextIO | None = None) -> None:
    data = rep.to_dict(threshold)
    w = (out or sys.stdout).write
    w(f"Líneas leídas: {data['lines_read']}  ·  eventos sshd: {data['sshd_lines']}  ·  "
      f"IPs distintas: {data['unique_ips']}  ·  fallos totales: {data['total_failed']}\n\n")

    if not data["suspects"]:
        w(f"[OK] Ninguna IP supera el umbral de {threshold} intentos fallidos.\n")
        return

    w(f"{'IP':<40} {'FALLOS':>7}  USUARIOS MÁS PROBADOS\n")
    w("-" * 80 + "\n")
    for s in data["suspects"]:
        users = ", ".join(f"{u} ({n})" for u, n in s["top_users"][:3])
        w(f"{s['ip']:<40} {s['failed_attempts']:>7}  {users}\n")
    w("\n")

    for s in data["suspects"]:
        w(f"[ALERT] IP {s['ip']} excedió el límite ({s['failed_attempts']} intentos fallidos)\n")
    for ip in data["possible_compromise"]:
        logins = rep.by_ip[ip].accepted
        who = ", ".join(f"{a['user']} ({a['method']}, {a['time']})" for a in logins)
        w(f"[CRITICAL] {ip} superó el umbral y después inició sesión: {who}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Auditoría de accesos SSH en auth.log")
    ap.add_argument("-f", "--file", required=True, help="ruta a auth.log, o - para leer de stdin")
    ap.add_argument("-t", "--threshold", type=int, default=5, help="fallos por IP para alertar (por defecto 5)")
    ap.add_argument("--json", metavar="RUTA", help="guarda el informe completo en JSON")
    ap.add_argument("--block", choices=["ufw", "iptables"], help="imprime reglas de bloqueo para las IPs sospechosas")
    args = ap.parse_args(argv)

    if args.threshold < 1:
        ap.error("--threshold debe ser 1 o mayor")

    rep = Report()
    try:
        if args.file == "-":
            rep.feed(sys.stdin)
        else:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                rep.feed(fh)
    except FileNotFoundError:
        print(f"No existe el fichero: {args.file}", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"Sin permiso para leer {args.file} (prueba con sudo)", file=sys.stderr)
        return 2

    print_report(rep, args.threshold)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep.to_dict(args.threshold), fh, ensure_ascii=False, indent=2)
        print(f"\n[INFO] Informe guardado en {args.json}")

    if args.block:
        rules = block_rules((ip for ip, _ in rep.suspects(args.threshold)), args.block)
        if rules:
            print("\n# Reglas propuestas (revisar antes de aplicar):")
            print("\n".join(rules))

    # Código de salida útil para cron / monitorización: 1 si hay alertas.
    return 1 if rep.suspects(args.threshold) else 0


if __name__ == "__main__":
    sys.exit(main())
