# Log Ingestion, Monitoring & Dashboard Creation using ELK

This repository contains a local security monitoring pipeline built with **Elasticsearch, Logstash, and Kibana 8.17.0** using **Docker Compose**. It ingests OpenSSH authentication logs, parses failed login attempts with Grok, visualizes spikes and attack patterns in Kibana, triggers a per-IP brute-force alert, and includes a multi-cluster architecture diagram.

## Project Structure

```text
elk-security-monitoring/
├── docker-compose.yml               # Single-node ELK 8.17.0 stack (arm64, capped heap)
├── kibana/kibana.yml                # Kibana settings + encryption keys for Alerting
├── logstash/
│   ├── config/logstash.yml          # Pipeline workers, batch size, monitoring off
│   └── pipeline/logstash.conf       # File input, Grok parsing, date & mutate filters
├── elasticsearch/
│   ├── index-template.json          # Explicit mapping (ip, keyword, boolean, date)
│   └── queries.es                   # Elasticsearch Query DSL examples
├── scripts/
│   ├── generate_logs.py             # Generates 24h SSH logs + --live-burst trigger
│   └── setup_kibana.py              # Creates Data View, alert rule & dashboard via API
├── logs/auth.log                    # Sample SSH logs (regenerated anytime)
├── dashboard/elk-dashboard.ndjson   # Exported Kibana dashboard for manual import
└── docs/
    ├── local-architecture.svg       # Local Docker Compose diagram
    ├── multicluster-architecture.svg # Enterprise multi-cluster diagram
    └── screenshots/                 # Dashboard & alert screenshots
```

## Fresh Setup (Step-by-Step)

Run these commands from the repository root. **Important:** apply the Elasticsearch index template *before* starting Logstash so `source_ip` is mapped as type `ip` instead of `text`.

```bash
# 1. Generate fresh 24-hour SSH logs (relative to current UTC time)
python3 scripts/generate_logs.py

# 2. Start Elasticsearch first
docker compose up -d elasticsearch

# 3. Wait until Elasticsearch responds as healthy (green or yellow)
until curl -sf http://localhost:9200/_cluster/health >/dev/null; do
  sleep 2
done

# 4. Apply the explicit index template BEFORE Logstash ingests anything
curl -sf -X PUT http://localhost:9200/_index_template/security-auth-logs-template \
  -H "Content-Type: application/json" \
  -d @elasticsearch/index-template.json

# 5. Start Logstash and Kibana
docker compose up -d

# 6. Wait until Kibana is ready
until curl -sf http://localhost:5601/api/status | grep -q '"level":"available"'; do
  sleep 3
done

# 7. Create Data View, Server Log connector, per-IP Alert Rule, and Dashboard via API
python3 scripts/setup_kibana.py
```

*(Alternatively, instead of step 7 you can manually import `dashboard/elk-dashboard.ndjson` under **Kibana → Stack Management → Saved Objects → Import** and recreate the alert rule under **Rules**.)*

- **Elasticsearch:** http://localhost:9200
- **Kibana Dashboard:** http://localhost:5601/app/dashboards#/view/zetavoin-ssh-security-dashboard
- **Kibana Dev Tools:** http://localhost:5601/app/dev_tools#/console

## Test the Live Alert Rule

```bash
# Append 12 failed SSH logins timestamped right now
python3 scripts/generate_logs.py --live-burst --count 12

# After ~1 minute, check the fired alert in Kibana server logs
docker logs elk-kibana 2>&1 | grep "ALERT" | tail -n 5
```

## Notes

- **Local security:** `xpack.security.enabled=false` is set only for local demo convenience. Production deployments should enable TLS/mTLS, authentication, SSO, and RBAC (see `docs/multicluster-architecture.svg`).
- **Basic license:** Alerting uses the free built-in **Server Log** connector. Features in the multi-cluster diagram such as Slack/Email connectors, CCR, SAML/OIDC SSO, Document/Field-Level Security, and Searchable Snapshots require paid Elastic tiers.
- **Re-running from scratch:**

```bash
docker compose down -v
```

To remove images as well and free disk space:

```bash
docker compose down -v --rmi all
```
