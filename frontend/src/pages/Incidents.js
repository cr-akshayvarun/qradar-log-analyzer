import React, { useState } from "react";
import { analyzeLogs } from "../services/api";

function Incidents() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [expanded, setExpanded] = useState(null);

  const fetchIncidents = async () => {
    setLoading(true);
    try {
      const res = await analyzeLogs({ size: 100 });
      setIncidents(res.data.incidents || []);
    } catch {
      setIncidents([]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Security Incidents</h1>
        <button className="btn btn-primary" onClick={fetchIncidents} disabled={loading}>
          {loading ? "Loading..." : "Analyze & Fetch Incidents"}
        </button>
      </div>

      {incidents.length === 0 && !loading && (
        <div className="card" style={{ textAlign: "center", padding: 48 }}>
          <p style={{ color: "#8899aa" }}>
            No incidents found. Upload logs and run analysis to detect incidents.
          </p>
        </div>
      )}

      {loading && <div className="loading-spinner" />}

      <div className="incident-list">
        {incidents.map((inc, i) => (
          <div
            key={i}
            className="card"
            style={{ cursor: "pointer" }}
            onClick={() => setExpanded(expanded === i ? null : i)}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <h3 style={{ fontSize: 16, fontWeight: 600, marginBottom: 4 }}>{inc.title}</h3>
                <p style={{ color: "#8899aa", fontSize: 13 }}>
                  {inc.affected_assets?.join(", ")} | {inc.timestamp}
                </p>
              </div>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
                <span style={{ color: "#8899aa" }}>{expanded === i ? "▲" : "▼"}</span>
              </div>
            </div>

            {expanded === i && (
              <div style={{ marginTop: 16, borderTop: "1px solid #2a3a4e", paddingTop: 16 }}>
                <p style={{ color: "#ccc", lineHeight: 1.6, marginBottom: 12 }}>{inc.summary}</p>

                {inc.mitre_techniques?.length > 0 && (
                  <div style={{ marginBottom: 12 }}>
                    <div style={{ color: "#8899aa", fontSize: 12, textTransform: "uppercase", marginBottom: 6 }}>
                      MITRE ATT&CK Techniques
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {inc.mitre_techniques.map((t, j) => (
                        <span key={j} className="badge badge-medium">{t}</span>
                      ))}
                    </div>
                  </div>
                )}

                {inc.recommendations?.length > 0 && (
                  <div>
                    <div style={{ color: "#8899aa", fontSize: 12, textTransform: "uppercase", marginBottom: 6 }}>
                      Recommendations
                    </div>
                    <ul style={{ paddingLeft: 20, color: "#ccc" }}>
                      {inc.recommendations.map((r, j) => (
                        <li key={j} style={{ marginBottom: 4 }}>{r}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export default Incidents;
