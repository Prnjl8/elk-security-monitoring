# Log Ingestion, Monitoring & Dashboard Creation using ELK

**Zetavoin Internship Selection — Practical Coding Assignment**

This project implements an end-to-end security log monitoring pipeline using **Elasticsearch, Logstash, and Kibana (8.17.0)** running locally on macOS via **Docker Compose (OrbStack)**. It ingests Linux OpenSSH authentication logs, parses and enriches failed login attempts using Grok, visualizes threats in a Kibana dashboard, triggers a threshold alert on brute-force activity, and documents an enterprise-scale **multi-cluster architecture**.

## Project Structure

```text
elk-security-monitoring/
├── docker-compose.yml               # Single-node ELK 8.17.0 stack (arm64, low memory)
├── kibana/kibana.yml                # Kibana config + Alerting encryption keys
├── logstash/
│   ├── config/logstash.yml          # Pipeline tuning & disabled monitoring noise
│   └── pipeline/logstash.conf       # File input, Grok parsing, date & mutate filters
├── elasticsearch/
│   ├── index-template.json          # Explicit mapping (ip, keyword, boolean, date)
│   └── queries.es                   # Key Elasticsearch Query DSL queries
├── scripts/
│   └── generate_logs.py             # Generates 24h SSH logs + --live-burst trigger
├── logs/auth.log                    # Sample SSH authentication logs
├── docs/
│   ├── local-architecture.svg       # Local Docker architecture diagram
│   └── multicluster-architecture.svg # Enterprise multi-cluster diagram
└── dashboard/                       # Exported Kibana dashboard (.ndjson)
```

## Quick Start

```bash
# 1. Generate realistic 24-hour SSH auth logs
python3 scripts/generate_logs.py

# 2. Start Elasticsearch, Logstash, and Kibana
docker compose up -d

# 3. Apply explicit Elasticsearch index template (before or after first ingest)
curl -X PUT http://localhost:9200/_index_template/security-auth-logs-template \
  -H "Content-Type: application/json" \
  -d @elasticsearch/index-template.json

# 4. Trigger a live brute-force burst (to test the Kibana alert rule)
python3 scripts/generate_logs.py --live-burst
```

- **Elasticsearch:** http://localhost:9200
- **Kibana:** http://localhost:5601

## Cleanup (Reclaim 100% Disk Space)

```bash
docker compose down -v --rmi all
```
