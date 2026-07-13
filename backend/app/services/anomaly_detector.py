import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from app.config import settings


class AnomalyDetector:
    def __init__(self):
        self.threshold = settings.ANOMALY_THRESHOLD

    def detect(self, logs: list[dict]) -> list[dict]:
        anomalies = []
        anomalies.extend(self._detect_port_scan(logs))
        anomalies.extend(self._detect_high_frequency_sources(logs))
        anomalies.extend(self._detect_unusual_ports(logs))
        anomalies.extend(self._detect_severity_spikes(logs))
        anomalies.extend(self._detect_authentication_anomalies(logs))
        return anomalies

    def _detect_port_scan(self, logs: list[dict]) -> list[dict]:
        anomalies = []
        source_dest_ports = defaultdict(set)
        for log in logs:
            src = log.get("source_ip")
            dst = log.get("destination_ip")
            port = log.get("destination_port")
            if src and dst and port:
                source_dest_ports[(src, dst)].add(port)

        for (src, dst), ports in source_dest_ports.items():
            if len(ports) > 10:
                anomalies.append({
                    "anomaly_type": "Port Scanning",
                    "score": min(len(ports) / 100, 1.0),
                    "description": f"Source {src} scanned {len(ports)} different ports on {dst}",
                    "risk_level": "high" if len(ports) > 50 else "medium",
                    "source_ip": src,
                    "destination_ip": dst,
                })
        return anomalies

    def _detect_high_frequency_sources(self, logs: list[dict]) -> list[dict]:
        anomalies = []
        source_counts = Counter(log.get("source_ip") for log in logs if log.get("source_ip"))
        if not source_counts:
            return anomalies
        counts = list(source_counts.values())
        if len(counts) < 2:
            return anomalies
        mean = statistics.mean(counts)
        stdev = statistics.stdev(counts) if len(counts) > 1 else 0
        threshold_val = mean + self.threshold * stdev

        for src, count in source_counts.most_common(5):
            if count > threshold_val:
                anomalies.append({
                    "anomaly_type": "High Frequency Source",
                    "score": min((count - mean) / (stdev + 1) / 5, 1.0),
                    "description": f"Source IP {src} generated {count} events (mean: {mean:.1f})",
                    "risk_level": "high" if count > mean + 3 * stdev else "medium",
                    "source_ip": src,
                })
        return anomalies

    def _detect_unusual_ports(self, logs: list[dict]) -> dict:
        anomalies = []
        suspicious_ports = {22, 23, 3389, 445, 135, 1433, 3306, 5900, 8080, 8443}
        for log in logs:
            dport = log.get("destination_port")
            if dport in suspicious_ports:
                anomalies.append({
                    "anomaly_type": "Suspicious Port Activity",
                    "score": 0.7,
                    "description": f"Traffic to suspicious port {dport} from {log.get('source_ip')}",
                    "risk_level": "medium",
                    "source_ip": log.get("source_ip"),
                    "destination_port": dport,
                })
        return anomalies

    def _detect_severity_spikes(self, logs: list[dict]) -> list[dict]:
        anomalies = []
        high_severity = [l for l in logs if l.get("severity", 0) >= 8]
        if len(high_severity) > len(logs) * 0.3:
            anomalies.append({
                "anomaly_type": "Severity Spike",
                "score": min(len(high_severity) / len(logs), 1.0),
                "description": f"{len(high_severity)} high-severity events out of {len(logs)} total",
                "risk_level": "critical" if len(high_severity) > len(logs) * 0.5 else "high",
                "source_ip": "MULTIPLE",
            })
        return anomalies

    def _detect_authentication_anomalies(self, logs: list[dict]) -> list[dict]:
        anomalies = []
        auth_failures = [
            l for l in logs
            if "authentication" in l.get("event_category", "").lower()
            or "failed" in l.get("message", "").lower()
        ]
        if len(auth_failures) > 5:
            sources = Counter(l.get("source_ip") for l in auth_failures)
            for src, count in sources.most_common(3):
                if count >= 3:
                    anomalies.append({
                        "anomaly_type": "Authentication Anomaly",
                        "score": min(count / 10, 1.0),
                        "description": f"{count} authentication failures from {src}",
                        "risk_level": "high" if count >= 5 else "medium",
                        "source_ip": src,
                    })
        return anomalies


anomaly_detector = AnomalyDetector()
