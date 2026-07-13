import React from "react";
import { BrowserRouter as Router, Routes, Route } from "react-router-dom";
import Header from "./components/Header";
import Dashboard from "./pages/Dashboard";
import UploadLogs from "./pages/UploadLogs";
import Incidents from "./pages/Incidents";
import Anomalies from "./pages/Anomalies";
import "./App.css";

function App() {
  return (
    <Router>
      <div className="app">
        <Header />
        <main className="main-content">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/upload" element={<UploadLogs />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/anomalies" element={<Anomalies />} />
          </Routes>
        </main>
      </div>
    </Router>
  );
}

export default App;
