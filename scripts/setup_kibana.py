#!/usr/bin/env python3
"""Programmatically configure Kibana Data View, Alert Connector, Alert Rule, and Security Dashboard.

Usage:
  python3 scripts/setup_kibana.py
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

BASE = "http://localhost:5601"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}
DV_ID = "security-auth-logs-dv"


def call(method: str, path: str, body: dict | list | None = None) -> tuple[int, dict | list | str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, headers=HEADERS, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def ensure_data_view() -> None:
    code, res = call(
        "POST",
        "/api/data_views/data_view",
        {
            "data_view": {
                "id": DV_ID,
                "title": "security-auth-logs*",
                "name": "Security Auth Logs",
                "timeFieldName": "@timestamp",
            },
            "override": True,
        },
    )
    print(f"[1/4] Data View: HTTP {code}")


def ensure_server_log_connector() -> str:
    code, res = call("GET", "/api/actions/connectors")
    if code == 200 and isinstance(res, list):
        for c in res:
            if c.get("name") == "Security Alert Server Log":
                print(f"[2/4] Server Log Connector already exists: {c['id']}")
                return c["id"]

    code, res = call(
        "POST",
        "/api/actions/connector",
        {
            "name": "Security Alert Server Log",
            "connector_type_id": ".server-log",
            "config": {},
        },
    )
    if code == 200 and isinstance(res, dict):
        print(f"[2/4] Server Log Connector created: {res['id']}")
        return res["id"]
    raise RuntimeError(f"Failed to create connector: HTTP {code} {res}")


def ensure_alert_rule(connector_id: str) -> str:
    # Delete existing rule with same name if re-running
    code, existing = call("GET", "/api/alerting/rules/_find?per_page=100")
    if code == 200 and isinstance(existing, dict):
        for r in existing.get("data", []):
            if r.get("name", "").startswith("SSH Brute-Force Alert"):
                call("DELETE", f"/api/alerting/rule/{r['id']}")

    payload = {
        "name": "SSH Brute-Force Alert (>= 5 Failed Logins in 5m per IP)",
        "tags": ["security", "ssh", "brute-force"],
        "rule_type_id": ".es-query",
        "consumer": "alerts",
        "schedule": {"interval": "1m"},
        "notify_when": "onActiveAlert",
        "params": {
            "index": ["security-auth-logs*"],
            "timeField": "@timestamp",
            "esQuery": json.dumps(
                {
                    "query": {
                        "bool": {
                            "filter": [{"term": {"event_type": "failed_login"}}]
                        }
                    }
                }
            ),
            "size": 5,
            "aggType": "count",
            "groupBy": "top",
            "termField": "source_ip",
            "termSize": 5,
            "threshold": [4],
            "thresholdComparator": ">",
            "timeWindowSize": 5,
            "timeWindowUnit": "m",
        },
        "actions": [
            {
                "id": connector_id,
                "group": "query matched",
                "params": {
                    "level": "warn",
                    "message": (
                        "[ALERT] {{rule.name}} | Source IP: {{alert.id}} | "
                        "Failed Attempts (5m): {{context.value}} | "
                        "Conditions: {{context.conditions}} | Time: {{context.date}}"
                    ),
                },
            }
        ],
    }

    code, res = call("POST", "/api/alerting/rule", payload)
    print(f"[3/4] Alert Rule: HTTP {code}")
    if code not in (200, 201):
        print("  Error detail:", res)
        return ""
    rule_id = res["id"] if isinstance(res, dict) else ""
    print(f"  Alert Rule URL: {BASE}/app/management/insightsAndAlerting/triggersActions/rule/{rule_id}")
    return rule_id


def lens_state(
    layers: dict,
    visualization: dict,
    query: str = "",
) -> dict:
    return {
        "query": {"query": query, "language": "kuery"},
        "filters": [],
        "datasourceStates": {
            "formBased": {"layers": layers},
            "indexpattern": {"layers": {}},
            "textBased": {"layers": {}},
        },
        "internalReferences": [],
        "adHocDataViews": {},
        "visualization": visualization,
    }


def make_lens_panel(
    panel_id: str,
    title: str,
    viz_type: str,
    layers: dict,
    visualization: dict,
    x: int,
    y: int,
    w: int,
    h: int,
    query: str = "",
) -> tuple[dict, dict]:
    ref_name = f"{panel_id}:indexpattern-datasource-layer-main"
    # Attach index pattern reference
    saved_obj_ref = {
        "id": DV_ID,
        "name": "indexpattern-datasource-layer-main",
        "type": "index-pattern",
    }
    panel_json = {
        "version": "8.17.0",
        "type": "lens",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "panelIndex": panel_id,
        "embeddableConfig": {
            "enhancements": {},
            "attributes": {
                "title": title,
                "visualizationType": viz_type,
                "type": "lens",
                "references": [saved_obj_ref],
                "state": lens_state(layers, visualization, query),
            },
        },
    }
    # Panel reference not needed for by-value lens panels, references live inside attributes
    return panel_json, {"id": DV_ID, "name": ref_name, "type": "index-pattern"}


def build_dashboard() -> None:
    dash_id = "zetavoin-ssh-security-dashboard"

    def col_count(label: str = "Count of records") -> dict:
        return {
            "label": label,
            "dataType": "number",
            "operationType": "count",
            "isBucketed": False,
            "scale": "ratio",
            "sourceField": "___records___",
            "params": {"emptyAsNull": True},
        }

    def col_terms(field: str, label: str, size: int = 10, order_col: str = "col_count") -> dict:
        return {
            "label": label,
            "dataType": "string",
            "operationType": "terms",
            "scale": "ordinal",
            "sourceField": field,
            "isBucketed": True,
            "params": {
                "size": size,
                "orderBy": {"type": "column", "columnId": order_col},
                "orderDirection": "desc",
                "otherBucket": False,
                "missingBucket": False,
                "parentFormat": {"id": "terms"},
                "include": [],
                "exclude": [],
                "includeIsRegex": False,
                "excludeIsRegex": False,
            },
        }

    def col_ip_terms(field: str, label: str, size: int = 10, order_col: str = "col_count") -> dict:
        return {
            "label": label,
            "dataType": "ip",
            "operationType": "terms",
            "scale": "ordinal",
            "sourceField": field,
            "isBucketed": True,
            "params": {
                "size": size,
                "orderBy": {"type": "column", "columnId": order_col},
                "orderDirection": "desc",
                "otherBucket": False,
                "missingBucket": False,
                "parentFormat": {"id": "terms"},
                "include": [],
                "exclude": [],
                "includeIsRegex": False,
                "excludeIsRegex": False,
            },
        }

    # Panel 1: Metric — Total Failed Login Attempts
    p1, _ = make_lens_panel(
        "panel-failed-total",
        "Total Failed Logins (24h)",
        "lnsMetric",
        {
            "main": {
                "columns": {"col_count": col_count("Failed Logins")},
                "columnOrder": ["col_count"],
                "sampling": 1,
            }
        },
        {
            "layerId": "main",
            "layerType": "data",
            "metricAccessor": "col_count",
            "color": "#bd271e",
            "maxCols": 1,
            "titlesTextAlign": "center",
            "valuesTextAlign": "center",
        },
        x=0, y=0, w=12, h=8,
        query='event_type: "failed_login"',
    )

    # Panel 2: Metric — Unique Attacking Source IPs
    p2, _ = make_lens_panel(
        "panel-unique-ips",
        "Unique Failed Source IPs",
        "lnsMetric",
        {
            "main": {
                "columns": {
                    "col_ips": {
                        "label": "Unique IPs",
                        "dataType": "number",
                        "operationType": "unique_count",
                        "isBucketed": False,
                        "scale": "ratio",
                        "sourceField": "source_ip",
                        "params": {"emptyAsNull": True},
                    }
                },
                "columnOrder": ["col_ips"],
                "sampling": 1,
            }
        },
        {
            "layerId": "main",
            "layerType": "data",
            "metricAccessor": "col_ips",
            "color": "#d36086",
            "maxCols": 1,
            "titlesTextAlign": "center",
            "valuesTextAlign": "center",
        },
        x=12, y=0, w=12, h=8,
        query='event_type: "failed_login"',
    )

    # Panel 3: Metric — Invalid User Probes
    p3, _ = make_lens_panel(
        "panel-invalid-users",
        "Invalid User Probes",
        "lnsMetric",
        {
            "main": {
                "columns": {"col_count": col_count("Invalid User Events")},
                "columnOrder": ["col_count"],
                "sampling": 1,
            }
        },
        {
            "layerId": "main",
            "layerType": "data",
            "metricAccessor": "col_count",
            "color": "#e7664c",
            "maxCols": 1,
            "titlesTextAlign": "center",
            "valuesTextAlign": "center",
        },
        x=24, y=0, w=12, h=8,
        query='event_type: "invalid_user_attempt"',
    )

    # Panel 4: Donut — Auth Outcome Split
    p4, _ = make_lens_panel(
        "panel-outcome-donut",
        "Auth Outcome Split",
        "lnsPie",
        {
            "main": {
                "columns": {
                    "col_outcome": col_terms("event_outcome", "Outcome", size=4),
                    "col_count": col_count("Events"),
                },
                "columnOrder": ["col_outcome", "col_count"],
                "sampling": 1,
            }
        },
        {
            "shape": "donut",
            "layers": [
                {
                    "layerId": "main",
                    "primaryGroups": ["col_outcome"],
                    "metrics": ["col_count"],
                    "numberDisplay": "percent",
                    "categoryDisplay": "default",
                    "legendDisplay": "show",
                    "legendPosition": "right",
                    "layerType": "data",
                }
            ],
        },
        x=36, y=0, w=12, h=8,
        query='event_type: ("failed_login" or "successful_login")',
    )

    # Panel 5: Bar Chart — Failed Login Attempts Over Time (Spikes!)
    p5, _ = make_lens_panel(
        "panel-failed-over-time",
        "Failed Login Attempts Over Time (Spike & Brute-Force Detection)",
        "lnsXY",
        {
            "main": {
                "columns": {
                    "col_time": {
                        "label": "@timestamp",
                        "dataType": "date",
                        "operationType": "date_histogram",
                        "sourceField": "@timestamp",
                        "isBucketed": True,
                        "scale": "interval",
                        "params": {"interval": "15m", "includeEmptyRows": True, "dropPartials": False},
                    },
                    "col_ip_split": col_ip_terms("source_ip", "Source IP", size=5),
                    "col_count": col_count("Failed Logins"),
                },
                "columnOrder": ["col_time", "col_ip_split", "col_count"],
                "sampling": 1,
            }
        },
        {
            "title": "Failed Login Attempts Over Time",
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide",
            "preferredSeriesType": "bar_stacked",
            "layers": [
                {
                    "layerId": "main",
                    "accessors": ["col_count"],
                    "position": "top",
                    "seriesType": "bar_stacked",
                    "showGridlines": False,
                    "layerType": "data",
                    "xAccessor": "col_time",
                    "splitAccessor": "col_ip_split",
                }
            ],
        },
        x=0, y=8, w=48, h=14,
        query='event_type: "failed_login"',
    )

    # Panel 6: Horizontal Bar — Top Source IPs Generating Failed Logins
    p6, _ = make_lens_panel(
        "panel-top-ips",
        "Top 10 Source IP Addresses (Failed Logins)",
        "lnsXY",
        {
            "main": {
                "columns": {
                    "col_ip": col_ip_terms("source_ip", "Source IP", size=10),
                    "col_count": col_count("Failed Logins"),
                },
                "columnOrder": ["col_ip", "col_count"],
                "sampling": 1,
            }
        },
        {
            "legend": {"isVisible": False, "position": "right"},
            "valueLabels": "show",
            "preferredSeriesType": "bar_horizontal",
            "layers": [
                {
                    "layerId": "main",
                    "accessors": ["col_count"],
                    "position": "top",
                    "seriesType": "bar_horizontal",
                    "showGridlines": False,
                    "layerType": "data",
                    "xAccessor": "col_ip",
                }
            ],
        },
        x=0, y=22, w=24, h=14,
        query='event_type: "failed_login"',
    )

    # Panel 7: Horizontal Bar — Top Targeted Usernames
    p7, _ = make_lens_panel(
        "panel-top-users",
        "Top 10 Targeted Usernames (Failed Logins)",
        "lnsXY",
        {
            "main": {
                "columns": {
                    "col_user": col_terms("username", "Username", size=10),
                    "col_count": col_count("Failed Logins"),
                },
                "columnOrder": ["col_user", "col_count"],
                "sampling": 1,
            }
        },
        {
            "legend": {"isVisible": False, "position": "right"},
            "valueLabels": "show",
            "preferredSeriesType": "bar_horizontal",
            "layers": [
                {
                    "layerId": "main",
                    "accessors": ["col_count"],
                    "position": "top",
                    "seriesType": "bar_horizontal",
                    "showGridlines": False,
                    "layerType": "data",
                    "xAccessor": "col_user",
                }
            ],
        },
        x=24, y=22, w=24, h=14,
        query='event_type: "failed_login"',
    )

    # Panel 8: Data Table — Unusual Patterns (Source IP × Username × Target Host)
    p8, _ = make_lens_panel(
        "panel-ip-user-table",
        "Attack Pattern Breakdown: Source IP × Username × Host",
        "lnsDatatable",
        {
            "main": {
                "columns": {
                    "col_ip": col_ip_terms("source_ip", "Source IP", size=8),
                    "col_user": col_terms("username", "Username", size=6),
                    "col_host": col_terms("host_name", "Target Host", size=3),
                    "col_count": col_count("Failed Attempts"),
                },
                "columnOrder": ["col_ip", "col_user", "col_host", "col_count"],
                "sampling": 1,
            }
        },
        {
            "layerId": "main",
            "layerType": "data",
            "columns": [
                {"columnId": "col_ip"},
                {"columnId": "col_user"},
                {"columnId": "col_host"},
                {"columnId": "col_count"},
            ],
            "sorting": {"columnId": "col_count", "direction": "desc"},
            "paging": {"size": 12, "enabled": True},
        },
        x=0, y=36, w=28, h=14,
        query='event_type: "failed_login"',
    )

    # Panel 9: Stacked Horizontal Bar — Brute-Force vs Password Spraying (IP split by Username)
    p9, _ = make_lens_panel(
        "panel-spray-vs-bruteforce",
        "Brute-Force vs. Password Spraying (Source IP × Username)",
        "lnsXY",
        {
            "main": {
                "columns": {
                    "col_ip": col_ip_terms("source_ip", "Source IP", size=7),
                    "col_user_split": col_terms("username", "Username", size=8),
                    "col_count": col_count("Failed Attempts"),
                },
                "columnOrder": ["col_ip", "col_user_split", "col_count"],
                "sampling": 1,
            }
        },
        {
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide",
            "preferredSeriesType": "bar_horizontal_stacked",
            "layers": [
                {
                    "layerId": "main",
                    "accessors": ["col_count"],
                    "position": "top",
                    "seriesType": "bar_horizontal_stacked",
                    "showGridlines": False,
                    "layerType": "data",
                    "xAccessor": "col_ip",
                    "splitAccessor": "col_user_split",
                }
            ],
        },
        x=28, y=36, w=20, h=14,
        query='event_type: "failed_login"',
    )

    panels = [p1, p2, p3, p4, p5, p6, p7, p8, p9]

    # Kibana 8.17 expects layer references hoisted to top-level dashboard references
    # Rewrite each panel's internal references to match standard Lens-in-dashboard convention
    dash_refs = []
    for p in panels:
        pid = p["panelIndex"]
        ref_key = f"{pid}:indexpattern-datasource-layer-main"
        dash_refs.append({"id": DV_ID, "name": ref_key, "type": "index-pattern"})
        p["embeddableConfig"]["attributes"]["references"] = [
            {"id": DV_ID, "name": "indexpattern-datasource-layer-main", "type": "index-pattern"}
        ]

    # Delete previous if exists, then create
    call("DELETE", f"/api/saved_objects/dashboard/{dash_id}")
    code, res = call(
        "POST",
        f"/api/saved_objects/dashboard/{dash_id}?overwrite=true",
        {
            "attributes": {
                "title": "Zetavoin SSH Security Monitoring Dashboard",
                "description": (
                    "Monitors failed SSH login attempts over the last 24 hours, top attacking source IPs, "
                    "targeted usernames, brute-force spikes, and password spraying patterns."
                ),
                "hits": 0,
                "optionsJSON": json.dumps(
                    {
                        "useMargins": True,
                        "syncColors": False,
                        "syncCursor": True,
                        "syncTooltips": False,
                        "hidePanelTitles": False,
                    }
                ),
                "panelsJSON": json.dumps(panels),
                "timeRestore": True,
                "timeFrom": "now-24h",
                "timeTo": "now",
                "refreshInterval": {"pause": True, "value": 60000},
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps(
                        {"query": {"query": "", "language": "kuery"}, "filter": []}
                    )
                },
            },
            "references": dash_refs,
        },
    )
    print(f"[4/4] Dashboard: HTTP {code}")
    if code not in (200, 201):
        print("  Error detail:", res)
    else:
        print(f"  Dashboard URL: {BASE}/app/dashboards#/view/{dash_id}")


def main() -> None:
    ensure_data_view()
    connector_id = ensure_server_log_connector()
    ensure_alert_rule(connector_id)
    build_dashboard()


if __name__ == "__main__":
    main()
