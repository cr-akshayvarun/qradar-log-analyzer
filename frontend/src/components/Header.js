import React from "react";
import { NavLink } from "react-router-dom";

function Header() {
  return (
    <header
      style={{
        background: "#1a2332",
        borderBottom: "1px solid #2a3a4e",
        padding: "0 32px",
        display: "flex",
        alignItems: "center",
        height: 64,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 12, marginRight: 40 }}>
        <span style={{ fontSize: 24 }}>&#128737;</span>
        <span style={{ fontSize: 18, fontWeight: 700, color: "#fff" }}>
          QRadar AI Analyzer
        </span>
      </div>
      <nav style={{ display: "flex", gap: 8 }}>
        <NavLink to="/" end className="nav-link">Dashboard</NavLink>
        <NavLink to="/upload" className="nav-link">Upload Logs</NavLink>
        <NavLink to="/incidents" className="nav-link">Incidents</NavLink>
        <NavLink to="/anomalies" className="nav-link">Anomalies</NavLink>
      </nav>
    </header>
  );
}

export default Header;
