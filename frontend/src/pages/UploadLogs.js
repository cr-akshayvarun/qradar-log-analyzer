import React, { useState, useRef } from "react";
import { uploadLogs, analyzeLogs } from "../services/api";

function UploadLogs() {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [analysisResult, setAnalysisResult] = useState(null);
  const fileInputRef = useRef();

  const handleDrop = (e) => {
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (f) setFile(f);
  };

  const handleFileSelect = (e) => {
    const f = e.target.files[0];
    if (f) setFile(f);
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);
    setError("");
    setResult(null);
    try {
      const res = await uploadLogs(file);
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Upload failed. Ensure the backend is running.");
    } finally {
      setUploading(false);
    }
  };

  const handleAnalyze = async () => {
    setAnalyzing(true);
    setAnalysisResult(null);
    try {
      const res = await analyzeLogs({ size: 100 });
      setAnalysisResult(res.data);
    } catch {
      setError("Analysis failed.");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 24 }}>Upload QRadar Logs</h1>

      <div
        className={`file-upload-zone ${file ? "has-file" : ""}`}
        onDrop={handleDrop}
        onDragOver={(e) => e.preventDefault()}
        onClick={() => fileInputRef.current?.click()}
      >
        <div className="upload-icon">
          {file ? "&#9989;" : "&#128196;"}
        </div>
        {file ? (
          <div>
            <p style={{ fontWeight: 600, marginBottom: 4 }}>{file.name}</p>
            <p style={{ color: "#8899aa", fontSize: 13 }}>
              {(file.size / 1024).toFixed(1)} KB
            </p>
          </div>
        ) : (
          <div>
            <p style={{ fontWeight: 600, marginBottom: 4 }}>
              Drop QRadar log file here or click to browse
            </p>
            <p style={{ color: "#8899aa", fontSize: 13 }}>
              Supports CSV, JSON, and text log formats
            </p>
          </div>
        )}
        <input
          ref={fileInputRef}
          type="file"
          onChange={handleFileSelect}
          style={{ display: "none" }}
          accept=".csv,.json,.log,.txt"
        />
      </div>

      <div style={{ display: "flex", gap: 12, marginTop: 20 }}>
        <button
          className="btn btn-primary"
          onClick={handleUpload}
          disabled={!file || uploading}
        >
          {uploading ? "Uploading..." : "Upload & Index Logs"}
        </button>
        <button
          className="btn btn-primary"
          onClick={handleAnalyze}
          disabled={analyzing}
        >
          {analyzing ? "Analyzing..." : "Analyze Logs with AI"}
        </button>
      </div>

      {error && <div className="alert alert-error" style={{ marginTop: 20 }}>{error}</div>}

      {result && (
        <div className="card" style={{ marginTop: 24 }}>
          <div className={`alert ${result.success ? "alert-success" : "alert-error"}`}>
            {result.message}
          </div>
          <p style={{ color: "#8899aa" }}>
            Total log entries indexed: <strong style={{ color: "#fff" }}>{result.count}</strong>
          </p>
        </div>
      )}

      {analysisResult && analysisResult.incidents.length > 0 && (
        <div className="card" style={{ marginTop: 24 }}>
          <div className="card-title">Analysis Results</div>
          {analysisResult.incidents.map((inc, i) => (
            <div key={i} className="recommendation-card" style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                <h3 style={{ fontSize: 16, fontWeight: 600 }}>{inc.title}</h3>
                <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
              </div>
              <p style={{ color: "#8899aa", marginBottom: 8 }}>{inc.summary}</p>
              <div style={{ color: "#8899aa", fontSize: 12, marginBottom: 4 }}>MITRE Techniques:</div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
                {inc.mitre_techniques.map((t, j) => (
                  <span key={j} className="badge badge-medium">{t}</span>
                ))}
              </div>
              <details>
                <summary style={{ color: "#2e86de", cursor: "pointer", fontSize: 13 }}>
                  View Recommendations
                </summary>
                <ul style={{ paddingLeft: 20, marginTop: 8, color: "#ccc" }}>
                  {inc.recommendations.map((r, j) => (
                    <li key={j} style={{ marginBottom: 4, fontSize: 13 }}>{r}</li>
                  ))}
                </ul>
              </details>
            </div>
          ))}

          {analysisResult.anomalies.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <div className="card-title">Detected Anomalies ({analysisResult.anomalies.length})</div>
              <div className="anomaly-list">
                {analysisResult.anomalies.map((a, i) => (
                  <div key={i} className={`recommendation-card ${a.risk_level}`}>
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                      <strong>{a.anomaly_type}</strong>
                      <span className={`badge badge-${a.risk_level}`}>{a.risk_level}</span>
                    </div>
                    <p style={{ color: "#8899aa", fontSize: 13 }}>{a.description}</p>
                    <p style={{ color: "#556", fontSize: 12, marginTop: 4 }}>
                      Source: {a.source_ip} | Score: {(a.score * 100).toFixed(0)}%
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default UploadLogs;
