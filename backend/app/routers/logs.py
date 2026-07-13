from fastapi import APIRouter, UploadFile, File, Query
from app.models.schemas import LogUploadResponse, DashboardStats
from app.services.elastic import es_service
from app.services.log_cache import log_cache
from app.utils.qradar_parser import qradar_parser

router = APIRouter(prefix="/api/logs", tags=["Logs"])


@router.post("/upload", response_model=LogUploadResponse)
async def upload_logs(file: UploadFile = File(...)):
    content = await file.read()
    text = content.decode("utf-8", errors="replace")
    parsed_logs = list(qradar_parser.parse_file(text, file.filename))
    if not parsed_logs:
        return LogUploadResponse(success=False, count=0, message="No logs could be parsed from the file.")

    parsed_count = len(parsed_logs)
    log_cache.store(parsed_logs)
    indexed = es_service.index_logs(parsed_logs)
    msg = (
        f"Parsed {parsed_count} log entries. Indexed {indexed} into Elasticsearch."
        if indexed < parsed_count
        else f"Successfully indexed {indexed} log entries from {file.filename}."
    )
    return LogUploadResponse(
        success=True,
        count=indexed,
        message=msg,
    )


@router.get("/search")
async def search_logs(
    query: str = Query(None),
    start: str = Query(None),
    end: str = Query(None),
    size: int = Query(100),
):
    results = es_service.search_logs(query=query, start=start, end=end, size=size)
    return {"total": len(results), "logs": results}


@router.get("/dashboard", response_model=DashboardStats)
async def get_dashboard():
    stats = es_service.get_dashboard_stats()
    if stats["total_logs"] == 0 and log_cache.count() > 0:
        cached = log_cache.get_all()
        stats["total_logs"] = len(cached)
    stats["top_attackers"] = es_service.get_top_attackers()
    stats["log_timeline"] = es_service.get_log_timeline()
    stats["category_distribution"] = es_service.get_category_distribution()
    return DashboardStats(**stats)
