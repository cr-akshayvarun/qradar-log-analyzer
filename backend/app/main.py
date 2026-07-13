from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.routers import logs, analysis

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description="AI-Powered security log analyzer for QRadar SIEM logs with anomaly detection, "
    "incident summarization, and security recommendations.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(logs.router)
app.include_router(analysis.router)


@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "app": settings.APP_NAME}
