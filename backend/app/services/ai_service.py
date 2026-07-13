import json
import httpx
from openai import OpenAI
from app.config import settings


class AIService:
    def __init__(self):
        self.use_local = settings.USE_LOCAL_LLM
        if not self.use_local and settings.OPENAI_API_KEY:
            self.client = OpenAI(api_key=settings.OPENAI_API_KEY)
        else:
            self.client = None

    async def summarize_incident(self, logs: list[dict]) -> dict:
        log_text = "\n".join(
            f"[{l.get('timestamp')}] {l.get('source_ip')} -> {l.get('destination_ip')} "
            f"| {l.get('event_category')} | {l.get('message')}"
            for l in logs[:20]
        )

        prompt = f"""Analyze the following QRadar security logs and provide:
1. A concise incident title
2. A detailed summary of what happened
3. Severity level (critical/high/medium/low)
4. Affected assets (IPs, hosts)
5. MITRE ATT&CK techniques involved
6. Security recommendations

Logs:
{log_text}

Respond in JSON format with keys: title, summary, severity, affected_assets, mitre_techniques, recommendations"""

        if self.use_local:
            return await self._call_local_llm(prompt)
        else:
            return await self._call_openai(prompt)

    async def detect_anomalies(self, logs: list[dict]) -> list[dict]:
        log_text = "\n".join(
            f"[{l.get('timestamp')}] {l.get('source_ip')} port {l.get('source_port')} -> "
            f"{l.get('destination_ip')} port {l.get('destination_port')} | {l.get('event_category')}"
            for l in logs
        )

        prompt = f"""Analyze these QRadar logs for anomalies. Look for:
- Unusual connection patterns
- Port scanning behavior
- Impossible travel / geographic anomalies
- Data exfiltration signs
- Authentication anomalies

Logs:
{log_text}

For each anomaly found, respond in JSON array format with keys: anomaly_type, score (0-1), description, risk_level (critical/high/medium/low).
If no anomalies, return empty array []. Return ONLY the JSON array."""

        if self.use_local:
            return await self._call_local_llm(prompt)
        else:
            return await self._call_openai(prompt)

    async def generate_recommendations(self, incidents: list[dict], anomalies: list[dict]) -> list[dict]:
        context = f"Incidents: {json.dumps(incidents[:5])}\nAnomalies: {json.dumps(anomalies[:5])}"

        prompt = f"""Based on these security incidents and anomalies from QRadar, provide security recommendations.

{context}

Respond in JSON array format with keys: category (e.g., Network Security, Endpoint Security, Access Control, Monitoring, Policy), priority (critical/high/medium/low), title, description, action_items (list), references (list). Return ONLY the JSON array."""

        if self.use_local:
            return await self._call_local_llm(prompt)
        else:
            return await self._call_openai(prompt)

    async def _call_openai(self, prompt: str):
        if not self.client:
            return self._fallback_response()
        try:
            response = self.client.chat.completions.create(
                model=settings.OPENAI_MODEL,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a cybersecurity AI assistant specialized in SIEM and QRadar log analysis.",
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.3,
            )
            content = response.choices[0].message.content.strip()
            return self._parse_json(content)
        except Exception:
            return self._fallback_response()

    async def _call_local_llm(self, prompt: str):
        try:
            async with httpx.AsyncClient(timeout=60) as client:
                resp = await client.post(
                    settings.LOCAL_LLM_URL,
                    json={"model": "llama3", "prompt": prompt, "stream": False},
                )
                data = resp.json()
                return self._parse_json(data.get("response", ""))
        except Exception:
            return self._fallback_response()

    def _parse_json(self, content: str):
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[1].rsplit("```", 1)[0].strip()
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return self._fallback_response()

    def _fallback_response(self):
        return {
            "title": "Potential Security Incident Detected",
            "summary": "Multiple suspicious log entries detected. Manual review recommended.",
            "severity": "medium",
            "affected_assets": ["Unknown"],
            "mitre_techniques": ["T1078 - Valid Accounts"],
            "recommendations": [
                "Review affected systems for compromise",
                "Enable additional logging",
                "Investigate source IP addresses",
            ],
        }


ai_service = AIService()
