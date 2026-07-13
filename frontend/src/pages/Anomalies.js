import React, { useState } from "react";
import { analyzeLogs } from "../services/api";

function Anomalies() {
  const [anomalies, setAnomalies] = useState([]);
  const [recommendations, setRecommendations] = useState([]);
  const [loading, setLoading] = useState(false);

  const fetchAnomalies = async () => {
    setLoading(true);
    try {
      const res = await analyzeLogs({ size: 100 });
      setAnomalies(res.data.anomalies || []);
      setRecommendations(res.data.recommendations || []);
    } catch {
      setAnomalies([]);
      setRecommendations([]);
    } finally {
      setLoading(false);
    }
  };

  const getScoreColor = (score) => {
    if (score >= 0.7) return "#ff4757";
    if (score >= 0.4) return "#ffa502";
    return "#eccc68";
  };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Anomalies & Security Recommendations</h1>
        <button className="btn btn-primary" onClick={fetchAnomalies} disabled={loading}>
          {loading ? "Scanning..." : "Run Anomaly Detection"}
        </button>
      </div>

      {loading && <div className="loading-spinner" />}

      {!loading && anomalies.length === 0 && recommendations.length === 0 && (
        <div className="card" style={{ textAlign: "center", padding: 48 }}>
          <p style={{ color: "#8899aa" }}>
            No anomalies detected yet. Upload logs and run anomaly detection.
          </p>
        </div>
      )}

      {anomalies.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <div className="card-title">Detected Anomalies ({anomalies.length})</div>
          <div className="anomaly-list">
            {anomalies.map((a, i) => (
              <div key={i} className={`recommendation-card ${a.risk_level}`}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <div>
                    <strong style={{ fontSize: 15 }}>{a.anomaly_type}</strong>
                    <span style={{ marginLeft: 8, color: "#8899aa", fontSize: 13 }}>
                      from {a.source_ip}
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <span className={`badge badge-${a.risk_level}`}>{a.risk_level}</span>
                    <span
                      style={{
                        color: getScoreColor(a.score),
                        fontWeight: 700,
                        fontSize: 14,
                      }}
                    >
                      {(a.score * 100).toFixed(0)}%
                    </span>
                  </div>
                </div>
                <p style={{ color: "#8899aa", fontSize: 13, lineHeight: 1.5 }}>{a.description}</p>
                <div
                  style={{
                    marginTop: 8,
                    height: 4,
                    background: "#2a3a4e",
                    borderRadius: 2,
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      height: "100%",
                      width: `${Math.min(a.score * 100, 100)}%`,
                      background: getScoreColor(a.score),
                      borderRadius: 2,
                      transition: "width 0.5s",
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {recommendations.length > 0 && (
        <div className="card">
          <div className="card-title">Security Recommendations</div>
          {recommendations.map((rec, i) => (
            <div key={i} className={`recommendation-card ${rec.priority}`}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                <div>
                  <strong style={{ fontSize: 14 }}>{rec.title}</strong>
                  <span style={{ marginLeft: 8, color: "#8899aa", fontSize: 12 }}>
                    {rec.category}
                  </span>
                </div>
                <span className={`badge badge-${rec.priority}`}>{rec.priority}</span>
              </div>
              <p style={{ color: "#8899aa", fontSize: 13, lineHeight: 1.5, marginBottom: 8 }}>
                {rec.description}
              </p>
              {rec.action_items?.length > 0 && (
                <div style={{ marginBottom: 8 }}>
                  <div style={{ color: "#8899aa", fontSize: 11, textTransform: "uppercase", marginBottom: 4 }}>
                    Action Items
                  </div>
                  <ul style={{ paddingLeft: 20, color: "#ccc", fontSize: 13 }}>
                    {rec.action_items.map((item, j) => (
                      <li key={j} style={{ marginBottom: 2 }}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default Anomalies;
