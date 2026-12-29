# ============================================================
# Zetavoin ELK Assignment — Key Elasticsearch Query DSL Queries
# Run any of these in Kibana -> Management -> Dev Tools
# ============================================================

# 1. Cluster health & document count
GET /_cluster/health
GET /security-auth-logs/_count

# 2. Total failed login attempts in the last 24 hours
GET /security-auth-logs/_count
{
  "query": {
    "bool": {
      "filter": [
        { "term":  { "event_type": "failed_login" } },
        { "range": { "@timestamp": { "gte": "now-24h", "lte": "now" } } }
      ]
    }
  }
}

# 3. Top 10 source IP addresses generating failed logins (last 24h)
GET /security-auth-logs/_search
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term":  { "event_type": "failed_login" } },
        { "range": { "@timestamp": { "gte": "now-24h", "lte": "now" } } }
      ]
    }
  },
  "aggs": {
    "top_source_ips": {
      "terms": { "field": "source_ip", "size": 10 },
      "aggs": {
        "targeted_usernames": {
          "terms": { "field": "username", "size": 5 }
        }
      }
    }
  }
}

# 4. Failed logins over time (30-minute buckets — reveals attack spikes)
GET /security-auth-logs/_search
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term":  { "event_type": "failed_login" } },
        { "range": { "@timestamp": { "gte": "now-24h", "lte": "now" } } }
      ]
    }
  },
  "aggs": {
    "failed_over_time": {
      "date_histogram": {
        "field": "@timestamp",
        "fixed_interval": "30m"
      }
    }
  }
}

# 5. Inspect unparsed/malformed log lines caught by Logstash
GET /security-auth-logs/_search
{
  "query": {
    "term": { "tags": "_grokparsefailure_header" }
  }
}
