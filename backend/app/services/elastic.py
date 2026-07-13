from datetime import datetime
from elasticsearch import Elasticsearch, helpers
from elastic_transport import ConnectionError as ESConnectionError
from app.config import settings


class ElasticsearchService:
    def __init__(self):
        self._client = None

    @property
    def client(self):
        if self._client is None:
            self._client = Elasticsearch(settings.ELASTICSEARCH_HOST)
            self._ensure_indices()
        return self._client

    def _ensure_indices(self):
        for index in [
            settings.ELASTICSEARCH_INDEX_LOGS,
            settings.ELASTICSEARCH_INDEX_INCIDENTS,
            settings.ELASTICSEARCH_INDEX_ANOMALIES,
        ]:
            try:
                if not self._client.indices.exists(index=index):
                    self._client.indices.create(index=index)
            except ESConnectionError:
                pass

    def index_logs(self, logs: list[dict]) -> int:
        try:
            actions = [
                {"_index": settings.ELASTICSEARCH_INDEX_LOGS, "_source": log}
                for log in logs
            ]
            success, _ = helpers.bulk(self.client, actions)
            return success
        except ESConnectionError:
            return 0

    def index_incident(self, incident: dict) -> str:
        try:
            resp = self.client.index(
                index=settings.ELASTICSEARCH_INDEX_INCIDENTS,
                body=incident,
            )
            return resp["_id"]
        except ESConnectionError:
            return ""

    def index_anomaly(self, anomaly: dict) -> str:
        try:
            resp = self.client.index(
                index=settings.ELASTICSEARCH_INDEX_ANOMALIES,
                body=anomaly,
            )
            return resp["_id"]
        except ESConnectionError:
            return ""

    def search_logs(
        self, query: str = None, start: str = None, end: str = None, size: int = 100
    ) -> list[dict]:
        try:
            must = []
            if query:
                must.append({"match": {"message": query}})
            if start and end:
                must.append(
                    {
                        "range": {
                            "timestamp": {
                                "gte": start,
                                "lte": end,
                            }
                        }
                    }
                )
            body = {"query": {"bool": {"must": must}}} if must else {"query": {"match_all": {}}}
            resp = self.client.search(
                index=settings.ELASTICSEARCH_INDEX_LOGS,
                body=body,
                size=size,
            )
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except ESConnectionError:
            return []

    def get_dashboard_stats(self) -> dict:
        try:
            log_count = self.client.count(index=settings.ELASTICSEARCH_INDEX_LOGS)["count"]
            incident_count = self.client.count(index=settings.ELASTICSEARCH_INDEX_INCIDENTS)["count"]
            anomaly_count = self.client.count(index=settings.ELASTICSEARCH_INDEX_ANOMALIES)["count"]

            body = {
                "size": 0,
                "aggs": {
                    "severity_counts": {
                        "terms": {"field": "severity", "size": 10}
                    }
                }
            }
            severity_resp = self.client.search(
                index=settings.ELASTICSEARCH_INDEX_INCIDENTS,
                body={"query": {"match_all": {}}, **body},
            )
            buckets = severity_resp["aggregations"]["severity_counts"]["buckets"]
            counts = {b["key"]: b["doc_count"] for b in buckets}
            return {
                "total_logs": log_count,
                "total_incidents": incident_count,
                "total_anomalies": anomaly_count,
                "critical_count": counts.get("critical", 0),
                "high_count": counts.get("high", 0),
                "medium_count": counts.get("medium", 0),
                "low_count": counts.get("low", 0),
            }
        except ESConnectionError:
            return {
                "total_logs": 0, "total_incidents": 0, "total_anomalies": 0,
                "critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0,
            }

    def get_log_timeline(self) -> list[dict]:
        try:
            body = {
                "size": 0,
                "aggs": {
                    "logs_over_time": {
                        "date_histogram": {
                            "field": "timestamp",
                            "fixed_interval": "1h",
                            "format": "yyyy-MM-dd HH:mm:ss",
                        }
                    }
                },
            }
            resp = self.client.search(index=settings.ELASTICSEARCH_INDEX_LOGS, body=body)
            return [{"time": b["key_as_string"], "count": b["doc_count"]} for b in resp["aggregations"]["logs_over_time"]["buckets"]]
        except ESConnectionError:
            return []

    def get_category_distribution(self) -> list[dict]:
        try:
            body = {
                "size": 0,
                "aggs": {
                    "by_category": {
                        "terms": {"field": "event_category.keyword", "size": 20}
                    }
                },
            }
            resp = self.client.search(index=settings.ELASTICSEARCH_INDEX_LOGS, body=body)
            return [{"category": b["key"], "count": b["doc_count"]} for b in resp["aggregations"]["by_category"]["buckets"]]
        except ESConnectionError:
            return []

    def get_top_attackers(self) -> list[dict]:
        try:
            body = {
                "size": 0,
                "aggs": {
                    "top_sources": {
                        "terms": {"field": "source_ip.keyword", "size": 10, "order": {"_count": "desc"}}
                    }
                },
            }
            resp = self.client.search(index=settings.ELASTICSEARCH_INDEX_LOGS, body=body)
            return [{"ip": b["key"], "count": b["doc_count"]} for b in resp["aggregations"]["top_sources"]["buckets"]]
        except ESConnectionError:
            return []


es_service = ElasticsearchService()
