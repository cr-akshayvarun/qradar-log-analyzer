from fastapi import APIRouter, Query
from app.models.schemas import AnalyzeResponse, IncidentSummary, AnomalyResult, SecurityRecommendation
from app.services.elastic import es_service
from app.services.log_cache import log_cache
from app.services.ai_service import ai_service
from app.services.anomaly_detector import anomaly_detector

router = APIRouter(prefix="/api/analysis", tags=["Analysis"])


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_logs(
    query: str = Query(None),
    start: str = Query(None),
    end: str = Query(None),
    size: int = Query(100),
):
    logs = es_service.search_logs(query=query, start=start, end=end, size=size)
    if not logs:
        logs = log_cache.get_all()
    if not logs:
        return AnalyzeResponse(incidents=[], anomalies=[], recommendations=[])

    ai_summary = await ai_service.summarize_incident(logs)
    ai_anomalies_raw = await ai_service.detect_anomalies(logs)
    ai_anomalies = ai_anomalies_raw if isinstance(ai_anomalies_raw, list) else [ai_anomalies_raw]

    rule_anomalies = anomaly_detector.detect(logs)
    all_anomalies_raw = rule_anomalies + ai_anomalies
    seen = set()
    unique_anomalies = []
    for a in all_anomalies_raw:
        key = (a.get("anomaly_type", ""), a.get("source_ip", ""))
        if key not in seen:
            seen.add(key)
            unique_anomalies.append(a)

    source_logs = [
        {
            "timestamp": l.get("timestamp"),
            "source_ip": l.get("source_ip"),
            "event_category": l.get("event_category"),
        }
        for l in logs[:5]
    ]
    recommendations_raw = await ai_service.generate_recommendations(
        [ai_summary], unique_anomalies
    )
    recommendations_list = recommendations_raw if isinstance(recommendations_raw, list) else [recommendations_raw]

    incident = IncidentSummary(
        id="inc-001",
        timestamp=logs[0].get("timestamp", ""),
        title=ai_summary.get("title", "Security Incident"),
        summary=ai_summary.get("summary", ""),
        severity=ai_summary.get("severity", "medium"),
        affected_assets=ai_summary.get("affected_assets", []),
        mitre_techniques=ai_summary.get("mitre_techniques", []),
        recommendations=ai_summary.get("recommendations", []),
        raw_logs=[l.get("raw_log", "") for l in logs[:5]],
    )
    es_service.index_incident(incident.model_dump())

    anomalies_out = []
    for i, a in enumerate(unique_anomalies):
        obj = AnomalyResult(
            id=f"ano-{i:03d}",
            timestamp=logs[0].get("timestamp", ""),
            source_ip=a.get("source_ip", "unknown"),
            anomaly_type=a.get("anomaly_type", "Unknown"),
            score=a.get("score", 0.5),
            description=a.get("description", ""),
            risk_level=a.get("risk_level", "medium"),
        )
        es_service.index_anomaly(obj.model_dump())
        anomalies_out.append(obj)

    recommendations_out = [
        SecurityRecommendation(**r) if isinstance(r, dict) else r
        for r in recommendations_list
    ]

    return AnalyzeResponse(
        incidents=[incident],
        anomalies=anomalies_out,
        recommendations=recommendations_out,
    )
