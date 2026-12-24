# AGENTS.md

## Project Overview
Cloud Security Posture Management (CSPM) tool. Scans AWS and Azure configs, runs security checks mapped to CIS benchmarks, scores posture, stores scan history, and displays a dashboard.

## Tech Stack
- Python 3.11
- boto3
- azure-sdk
- FastAPI
- SQLite (SQLAlchemy)
- Streamlit
- NetworkX
- Plotly
- pytest
- YAML for rules

## Permanent Rules
1. **Read-only cloud access only**: Never perform mutating or write actions against cloud environments.
2. **Fixture mode required**: Every collector must provide a fixture mode that loads JSON instead of calling the cloud.
3. **Small and typed code**: Keep code modular, concise, and strictly typed (type hints everywhere).
4. **Communication style**: No long explanations, no summaries, just do the work and list changed files in one line.
