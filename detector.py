"""Real-time sliding-window network threat and anomaly detection engine."""

from collections import defaultdict, deque
from datetime import datetime, timezone
import math
import threading
import time
from typing import Dict, List, Optional


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for domain anomaly checks."""
    if not text:
        return 0.0
    freq = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


class ThreatDetector:
    """Thread-safe heuristic detector for live captured packets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Sliding windows storing (timestamp, value)
        self._port_scans: Dict[str, deque] = defaultdict(deque)
        self._syn_floods: Dict[str, deque] = defaultdict(deque)
        self._icmp_bursts: Dict[str, deque] = defaultdict(deque)
        self._dns_bursts: Dict[str, deque] = defaultdict(deque)
        # Known LAN IP -> MAC table for ARP spoofing checks
        self._arp_table: Dict[str, str] = {}
        # Cooldown tracking to avoid flooding the alert feed for the same rule+ip
        self._cooldowns: Dict[str, float] = {}

    def reset(self) -> None:
        """Clear all sliding windows and learned ARP state."""
        with self._lock:
            self._port_scans.clear()
            self._syn_floods.clear()
            self._icmp_bursts.clear()
            self._dns_bursts.clear()
            self._arp_table.clear()
            self._cooldowns.clear()

    def _can_emit(self, key: str, now: float, cooldown_sec: float = 8.0) -> bool:
        last = self._cooldowns.get(key, 0.0)
        if now - last >= cooldown_sec:
            self._cooldowns[key] = now
            return True
        return False

    @staticmethod
    def _prune(window: deque, cutoff: float) -> None:
        while window and window[0][0] < cutoff:
            window.popleft()

    @staticmethod
    def _make_alert(alert_type: str, severity: str, details: str) -> Dict[str, str]:
        now_dt = datetime.now(timezone.utc).astimezone()
        return {
            "id": f"{int(time.time() * 1000)}-{alert_type.lower().replace(' ', '-')}",
            "type": alert_type,
            "severity": severity,
            "details": details,
            "timestamp": now_dt.isoformat(),
            "timeStr": now_dt.strftime("%H:%M:%S.") + f"{now_dt.microsecond // 1000:03d}",
        }

    def inspect(self, pkt: Dict) -> List[Dict[str, str]]:
        """Analyze a decoded packet dictionary and return any triggered alerts."""
        now = time.monotonic()
        alerts: List[Dict[str, str]] = []
        src_ip = pkt.get("srcIp") or ""
        dst_ip = pkt.get("dstIp") or ""
        proto = pkt.get("protocol") or ""
        dst_port = pkt.get("dstPort")
        flags = pkt.get("flags") or ""
        length = int(pkt.get("length") or 0)

        with self._lock:
            # 1. TCP Port Scan & SYN Flood checks
            if proto in ("TCP", "HTTP", "HTTPS") and src_ip and dst_port:
                if "S" in flags and "A" not in flags:
                    syn_win = self._syn_floods[dst_ip]
                    syn_win.append((now, src_ip))
                    self._prune(syn_win, now - 5.0)
                    if len(syn_win) >= 40 and self._can_emit(f"syn:{dst_ip}", now, 10.0):
                        alerts.append(
                            self._make_alert(
                                "SYN Flood",
                                "High",
                                f"{len(syn_win)} SYN packets targeting {dst_ip} within 5s (latest from {src_ip})",
                            )
                        )

                scan_win = self._port_scans[src_ip]
                scan_win.append((now, int(dst_port)))
                self._prune(scan_win, now - 10.0)
                unique_ports = {port for _, port in scan_win}
                if len(unique_ports) >= 12 and self._can_emit(f"scan:{src_ip}", now, 12.0):
                    alerts.append(
                        self._make_alert(
                            "Port Scan Detected",
                            "High",
                            f"{src_ip} probed {len(unique_ports)} distinct ports on {dst_ip} within 10s",
                        )
                    )

            # 2. ICMP Oversized Frame & Flood checks
            if proto == "ICMP":
                if length > 1024 and self._can_emit(f"icmp-big:{src_ip}", now, 6.0):
                    alerts.append(
                        self._make_alert(
                            "Large ICMP Packet",
                            "Medium",
                            f"Oversized ICMP frame ({length} bytes) from {src_ip} -> {dst_ip}",
                        )
                    )
                icmp_win = self._icmp_bursts[src_ip]
                icmp_win.append((now, length))
                self._prune(icmp_win, now - 5.0)
                if len(icmp_win) >= 25 and self._can_emit(f"icmp-flood:{src_ip}", now, 10.0):
                    alerts.append(
                        self._make_alert(
                            "ICMP Flood",
                            "High",
                            f"{len(icmp_win)} ICMP packets from {src_ip} in 5s",
                        )
                    )

            # 3. Suspicious DNS Query (entropy / length / query burst)
            if proto == "DNS":
                qname: Optional[str] = pkt.get("dnsQuery")
                if qname:
                    clean_name = qname.rstrip(".").lower()
                    first_label = clean_name.split(".")[0] if "." in clean_name else clean_name
                    entropy = _shannon_entropy(first_label)
                    if (
                        (len(first_label) >= 14 and entropy >= 3.6)
                        or len(clean_name) >= 75
                    ) and self._can_emit(f"dns-anom:{src_ip}:{clean_name[:24]}", now, 15.0):
                        alerts.append(
                            self._make_alert(
                                "Suspicious DNS Query",
                                "Medium",
                                f"High-entropy or oversized DNS lookup from {src_ip}: {clean_name[:64]}",
                            )
                        )

                dns_win = self._dns_bursts[src_ip]
                dns_win.append((now, 1))
                self._prune(dns_win, now - 5.0)
                if len(dns_win) >= 35 and self._can_emit(f"dns-burst:{src_ip}", now, 10.0):
                    alerts.append(
                        self._make_alert(
                            "DNS Query Spike",
                            "Medium",
                            f"{len(dns_win)} DNS queries from {src_ip} within 5s",
                        )
                    )

            # 4. ARP Spoofing Detection (IP changing MAC address)
            if proto == "ARP" and src_ip and src_ip != "0.0.0.0":
                src_mac = (pkt.get("srcMac") or "").lower()
                if src_mac and src_mac != "ff:ff:ff:ff:ff:ff":
                    known_mac = self._arp_table.get(src_ip)
                    if known_mac and known_mac != src_mac and self._can_emit(f"arp:{src_ip}", now, 15.0):
                        alerts.append(
                            self._make_alert(
                                "Possible ARP Spoofing",
                                "High",
                                f"IP {src_ip} changed MAC from {known_mac} to {src_mac}",
                            )
                        )
                    self._arp_table[src_ip] = src_mac

        return alerts
