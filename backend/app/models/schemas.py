from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class QRadarLog(BaseModel):
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    event_category: str
    severity: int = Field(ge=0, le=10)
    username: Optional[str] = None
    message: str
    raw_log: str


class IncidentSummary(BaseModel):
    id: str
    timestamp: datetime
    title: str
    summary: str
    severity: str
    affected_assets: list[str]
    mitre_techniques: list[str]
    recommendations: list[str]
    raw_logs: list[str]


class AnomalyResult(BaseModel):
    id: str
    timestamp: datetime
    source_ip: str
    anomaly_type: str
    score: float
    description: str
    risk_level: str


class SecurityRecommendation(BaseModel):
    category: str
    priority: str
    title: str
    description: str
    action_items: list[str]
    references: list[str]


class DashboardStats(BaseModel):
    total_logs: int
    total_incidents: int
    total_anomalies: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    top_attackers: list[dict]
    log_timeline: list[dict]
    category_distribution: list[dict]


class LogUploadResponse(BaseModel):
    success: bool
    count: int
    message: str
    incidents: list[IncidentSummary] = []


class AnalyzeResponse(BaseModel):
    incidents: list[IncidentSummary]
    anomalies: list[AnomalyResult]
    recommendations: list[SecurityRecommendation]
