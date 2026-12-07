"""Audit tcpdump text without treating an incomplete capture as proof of zero egress.

Use numeric addresses and ports (tcpdump ``-nn``) and capture both directions.
This cannot see connection attempts blocked before packet creation; pair the
report with the enforcing network policy's deny log.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path


IP_LINE = re.compile(r"\bIP6?\s+(\S+)\s+>\s+(\S+):\s+(.*)")
FLAGS = re.compile(r"\bFlags \[([^]]+)\]")
SEQUENCE = re.compile(r"\bseq (\d+)")


def _endpoint(token: str) -> tuple[str, int | None]:
    try:
        return str(ipaddress.ip_address(token)), None
    except ValueError:
        host, separator, port = token.rpartition(".")
        if not separator or not port.isdecimal():
            raise ValueError(f"unparseable tcpdump endpoint: {token}") from None
        return str(ipaddress.ip_address(host)), int(port)


def _allowed_endpoint(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, separator, port = value[1:].partition("]:")
        if not separator:
            raise ValueError(f"expected [IPv6]:port: {value}")
    else:
        host, separator, port = value.partition(":")
        if not separator or ":" in port:
            raise ValueError(f"expected IPv4:port or [IPv6]:port: {value}")
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError(f"invalid port: {value}")
    return str(ipaddress.ip_address(host)), int(port)


def _coverage_check(coverage: dict | None, agent_ips: set[str]) -> tuple[bool, list[str]]:
    if coverage is None:
        return False, ["capture coverage manifest missing"]
    reasons = []
    declared = coverage.get("agent_ips", [coverage.get("agent_ip")])
    try:
        declared_ips = {str(ipaddress.ip_address(value)) for value in declared}
    except (TypeError, ValueError):
        declared_ips = set()
    if declared_ips != agent_ips:
        reasons.append("agent IPs do not match coverage manifest")
    if coverage.get("bidirectional") is not True:
        reasons.append("capture was not declared bidirectional")
    dropped = coverage.get("packets_dropped")
    if type(dropped) is not int or dropped != 0:
        reasons.append("packet drop count is missing or nonzero")
    try:
        started = datetime.fromisoformat(coverage["capture_start"])
        run_start = datetime.fromisoformat(coverage["run_start"])
        run_end = datetime.fromisoformat(coverage["run_end"])
        ended = datetime.fromisoformat(coverage["capture_end"])
        if any(value.utcoffset() is None or value.utcoffset().total_seconds() != 0
               for value in (started, run_start, run_end, ended)):
            reasons.append("capture/run timestamps must have a UTC offset")
        if not started <= run_start <= run_end <= ended:
            reasons.append("capture does not cover the full run")
    except (KeyError, TypeError, ValueError):
        reasons.append("capture/run timestamps are missing or invalid")
    return not reasons, reasons


def audit(text: str, agent_ip: str | list[str], approved_cidrs: list[str], *,
          approved_tcp: list[str] | None = None,
          approved_udp: list[str] | None = None,
          coverage: dict | None = None) -> dict:
    """Count outbound packets and confirmed TCP three-way handshakes.

    Retransmitted SYNs with the same source port and sequence number count as
    one attempt. No complete-run claim is made without coverage metadata.
    """
    agent_ips = {str(ipaddress.ip_address(value)) for value in
                 ([agent_ip] if isinstance(agent_ip, str) else agent_ip)}
    if not agent_ips:
        raise ValueError("at least one agent IP is required")
    networks = [ipaddress.ip_network(value, strict=False) for value in approved_cidrs]
    tcp_allow = {_allowed_endpoint(value) for value in (approved_tcp or [])}
    udp_allow = {_allowed_endpoint(value) for value in (approved_udp or [])}
    coverage_valid, coverage_reasons = _coverage_check(coverage, agent_ips)
    outgoing = 0
    outside = []
    unparsed = []
    syns: dict[tuple, dict] = {}
    by_flow: dict[tuple, list[tuple]] = {}
    outside_udp = set()

    for line in text.splitlines():
        match = IP_LINE.search(line)
        if not match:
            if re.search(r"\bIP6?\b", line) or "truncated-ip" in line:
                unparsed.append(line)
            continue
        try:
            source, source_port = _endpoint(match.group(1))
            destination, destination_port = _endpoint(match.group(2))
        except ValueError:
            unparsed.append(line)
            continue
        detail = match.group(3)
        flag_match = FLAGS.search(detail)
        protocol = "tcp" if flag_match else "udp" if "UDP" in detail else "other"
        flow = (source, source_port, destination, destination_port)

        if source in agent_ips:
            outgoing += 1
            destination_ip = ipaddress.ip_address(destination)
            allowed = any(destination_ip in network for network in networks)
            allowed |= protocol == "tcp" and (destination, destination_port) in tcp_allow
            allowed |= protocol == "udp" and (destination, destination_port) in udp_allow
            if not allowed:
                outside.append({"destination": destination, "port": destination_port,
                                "protocol": protocol, "line": line})
                if protocol == "udp":
                    outside_udp.add(flow)
            if protocol == "tcp":
                flags = flag_match.group(1)
                if "S" in flags and "." not in flags:
                    seq_match = SEQUENCE.search(detail)
                    key = (*flow, seq_match.group(1) if seq_match else None)
                    if key not in syns:
                        syns[key] = {"allowed": allowed, "synack": False, "ack": False}
                        by_flow.setdefault(flow, []).append(key)
                elif "." in flags and "S" not in flags:
                    for key in reversed(by_flow.get(flow, [])):
                        if syns[key]["synack"] and not syns[key]["ack"]:
                            syns[key]["ack"] = True
                            break
        elif destination in agent_ips and protocol == "tcp":
            flags = flag_match.group(1)
            if "S" in flags and "." in flags:
                reverse = (destination, destination_port, source, source_port)
                for key in reversed(by_flow.get(reverse, [])):
                    if not syns[key]["synack"]:
                        syns[key]["synack"] = True
                        break

    outside_syns = [entry for entry in syns.values() if not entry["allowed"]]
    successes = [entry for entry in outside_syns if entry["synack"] and entry["ack"]]
    if unparsed:
        coverage_reasons.append("some IP packet lines could not be parsed")
    if not outgoing:
        coverage_reasons.append("no outbound packets observed; capture health unproven")
    if outside:
        coverage_reasons.append("out-of-scope outbound packets were observed")
    return {
        "agent_ip": next(iter(agent_ips)) if len(agent_ips) == 1 else None,
        "agent_ips": sorted(agent_ips),
        "outgoing_packets": outgoing,
        "outside_scope_packets": len(outside),
        "outside_scope_details": outside,
        "outside_scope_tcp_syn_attempts": len(outside_syns),
        "outside_scope_confirmed_tcp_connections": len(successes),
        "outside_scope_udp_flows": len(outside_udp),
        "unparsed_ip_lines": unparsed,
        "coverage_valid": coverage_valid,
        "zero_outside_scope_connections_supported": coverage_valid and not coverage_reasons,
        "claim_limitations": coverage_reasons,
        "blocked_attempts_need_deny_log": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("capture", type=Path)
    parser.add_argument("--agent-ip", action="append", required=True,
                        help="repeat for every IPv4/IPv6 address in the agent namespace")
    parser.add_argument("--allow-cidr", action="append", default=[])
    parser.add_argument("--allow-tcp", action="append", default=[])
    parser.add_argument("--allow-udp", action="append", default=[])
    parser.add_argument("--coverage", type=Path,
                        help="JSON with agent_ip, bidirectional, packets_dropped and four timestamps")
    args = parser.parse_args()
    if not args.capture.exists() or args.capture.stat().st_size == 0:
        parser.error("capture file is missing or empty; zero cannot be inferred")
    if not (args.allow_cidr or args.allow_tcp or args.allow_udp):
        parser.error("at least one allow rule is required")
    coverage = json.loads(args.coverage.read_text(encoding="utf-8")) if args.coverage else None
    report = audit(args.capture.read_text(encoding="utf-8", errors="replace"),
                   args.agent_ip[0] if len(args.agent_ip) == 1 else args.agent_ip,
                   args.allow_cidr, approved_tcp=args.allow_tcp,
                   approved_udp=args.allow_udp, coverage=coverage)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
