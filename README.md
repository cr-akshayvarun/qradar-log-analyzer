# QRadar Log Analyzer

An AI-powered security log analyzer designed for QRadar SIEM logs. Ingests, indexes, and searches logs via Elasticsearch, performs anomaly detection, generates incident summaries, and provides security recommendations using OpenAI or a local LLM (Ollama). Comes with a React frontend for visualization.

## Tech Stack

| | |
|---|---|
| Backend | Python, FastAPI, Elasticsearch |
| LLM | OpenAI / Ollama |
| Frontend | React 18, Recharts, Axios |
| Infra | Docker Compose (API + ES 8.15 + Kibana) |

## Features

- **Log Ingestion** — Upload QRadar CSV/JSON logs via API or file upload
- **Elasticsearch Indexing** — Full-text search and aggregation
- **AI Analysis** — LLM-powered incident summarization and anomaly detection
- **Statistical Anomalies** — Rule-based detection (frequency, volume, time-based)
- **Security Recommendations** — Actionable suggestions from AI
- **Dashboard** — Top attackers, log timeline, category distribution charts
- **React Frontend** — Interactive visualizations with Recharts

## Quick Start

### Docker (recommended)

```bash
cd backend
docker compose up --build
```

| Service | URL |
|---|---|
| API | http://localhost:8000 |
| API Docs | http://localhost:8000/docs |
| Kibana | http://localhost:5601 |
| Frontend | http://localhost:3000 |

### Manual

```bash
# Backend
cd backend
pip install -r requirements.txt
# Start Elasticsearch separately (port 9200)
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm install
npm start
```

## API

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/logs/upload` | Upload and index log file (CSV/JSON) |
| GET | `/api/logs/search` | Search indexed logs |
| GET | `/api/logs/dashboard` | Dashboard statistics |
| POST | `/api/analysis/analyze` | Full AI analysis (incidents, anomalies, recommendations) |
| GET | `/api/health` | Service health check |

## Sample Data

A sample QRadar-style CSV log (`sample_logs.csv`) with 41 entries is included covering SSH brute force, C2 communication, port scans, and more.
