# TrustFusion — Dynamic Trust-Weighted Evidence Fusion for Multi-Agent Cybersecurity Risk Assessment

A full-stack AI/ML cybersecurity SOC web application built for a B.Tech CSE final-year IEEE research project.

## Core Research Contribution

> *"Evaluating how much each detection agent can be trusted over time and using that trust to improve the reliability and interpretability of the final cybersecurity risk assessment."*

## Architecture

- **Frontend (`frontend/`)**: React.js, Vite, Tailwind CSS, React Router, Axios, Recharts, Lucide React
- **Backend (`backend/`)**: Python FastAPI, SQLite, PyJWT, PBKDF2-HMAC-SHA256 auth, Scikit-learn (`IsolationForest`), Pandas, NumPy, ReportLab PDF generation
- **Dynamic Trust Manager (`backend/trust_manager.py`)**: Deterministic trust score computed strictly from labeled evaluation records:
  `T_i = 0.35·Accuracy_EW + 0.25·(1 - Brier) + 0.20·Consistency + 0.20·(1 - FPR)`
- **Evidence Fusion Engine (`backend/fusion_engine.py`)**: Shafer-discounted Dempster-Shafer belief fusion with Yager conflict-to-uncertainty fallback when inter-agent conflict `K > 0.60`.

## Project Structure

```text
trustfusion/
├── backend/
│   ├── main.py              # FastAPI REST API server
│   ├── database.py          # SQLite schema & clearly labeled demo seed data
│   ├── auth.py              # JWT authentication & profile dependency
│   ├── agents.py            # Network, Log, Prompt-Injection agents + explainers
│   ├── trust_manager.py     # Deterministic Dynamic Trust Manager
│   ├── fusion_engine.py     # Dempster-Shafer / Yager Evidence Fusion
│   ├── sample_datasets.py   # CIC-IDS2017, Loghub, Prompt sample generators
│   ├── pdf_reports.py       # ReportLab PDF export generator
│   └── requirements.txt
├── frontend/
│   └── src/
│       ├── api/client.js
│       ├── context/AuthContext.jsx
│       ├── components/      # AppShell, GlobalThreatMap, TrustFusionLogo, Badges, Canvas
│       └── pages/           # Landing, Auth, Dashboard, 4 Agents, Trust, Fusion, Risk, Reports, Assets, Settings
└── start.ps1
```

## Quick Start (Windows PowerShell)

### Option 1: One-command launch
```powershell
cd C:\Users\Asus\Downloads\trustfusion
.\start.ps1
```

### Option 2: Manual launch
**Backend (http://127.0.0.1:8000):**
```powershell
cd C:\Users\Asus\Downloads\trustfusion\backend
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend (http://localhost:5173):**
```powershell
cd C:\Users\Asus\Downloads\trustfusion\frontend
npm.cmd run dev
```

## Demo Credentials (Seeded)
- **Email:** `analyst@trustfusion.ai`
- **Password:** `TrustFusion@2026`

## Notes on Data Provenance
- Seeded dashboard events, asset inventory, CTI snapshot, and compliance readiness percentages are **clearly labeled as Demonstration Data / Demo Assessment**.
- Uploading real CSV/log files, running prompt analyses, submitting ground-truth trust evaluations, and triggering evidence fusion store live records in SQLite (`is_demo = 0`).
- Unverified predictions and high-conflict agent disagreements are explicitly flagged for analyst review rather than presented as confirmed threats.
