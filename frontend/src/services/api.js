import axios from "axios";

const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:8000/api";

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    "Content-Type": "application/json",
  },
});

export const healthCheck = () => api.get("/health");

export const uploadLogs = (file) => {
  const formData = new FormData();
  formData.append("file", file);
  return api.post("/logs/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
  });
};

export const searchLogs = (params) => api.get("/logs/search", { params });

export const getDashboard = () => api.get("/logs/dashboard");

export const analyzeLogs = (params) => api.post("/analysis/analyze", null, { params });

export default api;
