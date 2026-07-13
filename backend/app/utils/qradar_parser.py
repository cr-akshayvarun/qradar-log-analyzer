import csv
import io
import json
import re
from datetime import datetime
from typing import Generator


class QRadarParser:
    LOG_PATTERNS = [
        re.compile(
            r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+"
            r"(?P<source_ip>\d+\.\d+\.\d+\.\d+)\s+"
            r"(?P<destination_ip>\d+\.\d+\.\d+\.\d+)\s+"
            r"(?P<source_port>\d+)\s+"
            r"(?P<destination_port>\d+)\s+"
            r"(?P<protocol>\w+)\s+"
            r"(?P<event_category>[\w\s-]+)\s+"
            r"(?P<severity>\d+)\s*"
            r"(?P<message>.*)"
        ),
        re.compile(
            r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
            r"(?P<message>.*)"
        ),
    ]

    def parse_file(self, content: str, filename: str) -> Generator[dict, None, None]:
        if filename.endswith(".csv"):
            yield from self._parse_csv(content)
        elif filename.endswith(".json"):
            yield from self._parse_json(content)
        else:
            yield from self._parse_text(content)

    def _parse_csv(self, content: str) -> Generator[dict, None, None]:
        reader = csv.DictReader(io.StringIO(content))
        field_map = {
            "timestamp": ["timestamp", "time", "date", "datetime", "log_time"],
            "source_ip": ["source_ip", "src_ip", "sourceip", "srcip", "src"],
            "destination_ip": ["destination_ip", "dest_ip", "dst_ip", "destinationip", "dst"],
            "source_port": ["source_port", "src_port", "sourceport", "srcport"],
            "destination_port": ["destination_port", "dest_port", "dst_port", "destport"],
            "protocol": ["protocol", "proto"],
            "event_category": ["event_category", "category", "eventcategory", "event_type"],
            "severity": ["severity", "priority", "level"],
            "username": ["username", "user", "user_name"],
            "message": ["message", "msg", "description", "log", "event_description"],
        }
        for row in reader:
            log = {}
            for target, aliases in field_map.items():
                for alias in aliases:
                    if alias in row and row[alias]:
                        log[target] = row[alias]
                        break
            if log.get("source_port"):
                try:
                    log["source_port"] = int(log["source_port"])
                except ValueError:
                    log["source_port"] = 0
            if log.get("destination_port"):
                try:
                    log["destination_port"] = int(log["destination_port"])
                except ValueError:
                    log["destination_port"] = 0
            if log.get("severity"):
                try:
                    log["severity"] = int(log["severity"])
                except ValueError:
                    log["severity"] = 5
            if "timestamp" in log:
                log["timestamp"] = self._normalize_timestamp(log["timestamp"])
            log["raw_log"] = json.dumps(row)
            yield log

    def _parse_json(self, content: str) -> Generator[dict, None, None]:
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                data = [data]
            for item in data:
                log = {
                    "timestamp": self._normalize_timestamp(
                        item.get("timestamp") or item.get("time") or ""
                    ),
                    "source_ip": item.get("source_ip") or item.get("src_ip", ""),
                    "destination_ip": item.get("destination_ip") or item.get("dest_ip", ""),
                    "source_port": int(item.get("source_port", 0) or 0),
                    "destination_port": int(item.get("destination_port", 0) or 0),
                    "protocol": item.get("protocol", ""),
                    "event_category": item.get("event_category") or item.get("category", ""),
                    "severity": int(item.get("severity", 5) or 5),
                    "username": item.get("username", ""),
                    "message": item.get("message") or item.get("msg", ""),
                    "raw_log": json.dumps(item),
                }
                yield log
        except json.JSONDecodeError:
            yield from self._parse_text(content)

    def _parse_text(self, content: str) -> Generator[dict, None, None]:
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            log = None
            for pattern in self.LOG_PATTERNS:
                match = pattern.match(line)
                if match:
                    log = match.groupdict()
                    break
            if not log:
                log = {"message": line, "timestamp": datetime.utcnow().isoformat()}
            log["severity"] = int(log.get("severity", 5))
            log["source_port"] = int(log.get("source_port", 0))
            log["destination_port"] = int(log.get("destination_port", 0))
            log["timestamp"] = self._normalize_timestamp(
                log.get("timestamp", datetime.utcnow().isoformat())
            )
            log.setdefault("source_ip", "0.0.0.0")
            log.setdefault("destination_ip", "0.0.0.0")
            log.setdefault("protocol", "unknown")
            log.setdefault("event_category", "unknown")
            log.setdefault("username", "")
            log["raw_log"] = line
            yield log

    def _normalize_timestamp(self, ts: str) -> str:
        if not ts:
            return datetime.utcnow().isoformat()
        for fmt in [
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%b %d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
        ]:
            try:
                return datetime.strptime(ts.strip(), fmt).isoformat()
            except ValueError:
                continue
        return datetime.utcnow().isoformat()


qradar_parser = QRadarParser()
