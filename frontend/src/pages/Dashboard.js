import React, { useEffect, useState } from "react";
import { getDashboard, analyzeLogs } from "../services/api";
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  LineChart, Line, PieChart, Pie, Cell,
} from "recharts";

const COLORS = ["#ff4757", "#ffa502", "#eccc68", "#7bed9f", "#2e86de", "#a55eea"];

function Dashboard() {
  const [stats, setStats] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);

  useEffect(() => {
    fetchDashboard();
  }, []);

  const fetchDashboard = async () => {
    try {
      const res = await getDashboard();
      setStats(res.data);
    } catch {
      setStats({
        total_logs: 0, total_incidents: 0, total_anomalies: 0,
        critical_count: 0, high_count: 0, medium_count: 0, low_count: 0,
        top_attackers: [], log_timeline: [], category_distribution: [],
      });
    } finally {
      setLoading(false);
    }
  };

  const runAnalysis = async () => {
    setAnalyzing(true);
    try {
      const res = await analyzeLogs({ size: 100 });
      setAnalysis(res.data);
    } catch {
      setAnalysis({ incidents: [], anomalies: [], recommendations: [] });
    } finally {
      setAnalyzing(false);
    }
  };

  if (loading) return <div className="loading-spinner" />;

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Security Dashboard</h1>
        <button className="btn btn-primary" onClick={runAnalysis} disabled={analyzing}>
          {analyzing ? "Analyzing..." : "Run AI Analysis"}
        </button>
      </div>

      <div className="stat-grid">
        <div className="stat-card">
          <div className="stat-value">{stats.total_logs}</div>
          <div className="stat-label">Logs Ingested</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.total_incidents}</div>
          <div className="stat-label">Incidents</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.total_anomalies}</div>
          <div className="stat-label">Anomalies</div>
        </div>
        <div className="stat-card critical">
          <div className="stat-value">{stats.critical_count}</div>
          <div className="stat-label">Critical</div>
        </div>
        <div className="stat-card high">
          <div className="stat-value">{stats.high_count}</div>
          <div className="stat-label">High</div>
        </div>
        <div className="stat-card medium">
          <div className="stat-value">{stats.medium_count}</div>
          <div className="stat-label">Medium</div>
        </div>
        <div className="stat-card low">
          <div className="stat-value">{stats.low_count}</div>
          <div className="stat-label">Low</div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 20, marginBottom: 24 }}>
        <div className="card">
          <div className="card-title">Log Timeline</div>
          <div className="chart-container">
            <ResponsiveContainer>
              <BarChart data={stats.log_timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#2a3a4e" />
                <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#8899aa" }} />
                <YAxis tick={{ fill: "#8899aa" }} />
                <Tooltip
                  contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4e", borderRadius: 8 }}
                />
                <Bar dataKey="count" fill="#2e86de" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Event Categories</div>
          <div className="chart-container">
            <ResponsiveContainer>
              <PieChart>
                <Pie
                  data={stats.category_distribution}
                  dataKey="count"
                  nameKey="category"
                  cx="50%"
                  cy="50%"
                  outerRadius={80}
                  label={({ category, percent }) =>
                    `${category} ${(percent * 100).toFixed(0)}%`
                  }
                >
                  {stats.category_distribution.map((_, i) => (
                    <Cell key={i} fill={COLORS[i % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, marginBottom: 24 }}>
        <div className="card">
          <div className="card-title">Top Attackers</div>
          <div className="chart-container">
            <ResponsiveContainer>
              <BarChart data={stats.top_attackers} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#2a3a4e" />
                <XAxis type="number" tick={{ fill: "#8899aa" }} />
                <YAxis dataKey="ip" type="category" tick={{ fontSize: 11, fill: "#8899aa" }} />
                <Tooltip
                  contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4e", borderRadius: 8 }}
                />
                <Bar dataKey="count" fill="#ff4757" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Quick Actions</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <button className="btn btn-primary" onClick={() => window.location.href = "/upload"}>
              Upload QRadar Logs
            </button>
            <button className="btn btn-primary" onClick={runAnalysis} disabled={analyzing}>
              {analyzing ? "Analyzing..." : "Analyze Recent Logs"}
            </button>
          </div>
        </div>
      </div>

      {analysis && analysis.incidents.length > 0 && (
        <div className="card">
          <div className="card-title">Latest AI Analysis Results</div>
          {analysis.incidents.map((inc, i) => (
            <div key={i} className="recommendation-card" style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                <h3 style={{ fontSize: 16, fontWeight: 600 }}>{inc.title}</h3>
                <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
              </div>
              <p style={{ color: "#8899aa", marginBottom: 12, lineHeight: 1.6 }}>{inc.summary}</p>
              {inc.recommendations.length > 0 && (
                <div>
                  <div style={{ fontSize: 12, color: "#8899aa", textTransform: "uppercase", marginBottom: 8 }}>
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
          ))}
        </div>
      )}
    </div>
  );
}

export default Dashboard;
