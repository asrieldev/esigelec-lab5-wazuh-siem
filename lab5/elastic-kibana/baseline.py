#!/usr/bin/env python3
"""Back up the lab's Kibana objects and verify the historical Elasticsearch import."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

INDEX = "lab5-wazuh-alerts"
TITLE = "ESIGELEC Lab 5 — Security Monitoring and Anomaly Detection"
VIEW = "ESIGELEC Lab 5 - Wazuh Alerts"
FROM = "2026-11-29T00:00:00+01:00"
UNTIL = "2026-12-01T00:00:00+01:00"
SERVICES = "wazuh-manager wazuh-indexer wazuh-dashboard filebeat syslog-ng apache2 elasticsearch kibana".split()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def api(origin, authorization, tls=None):
    handlers = [ProxyHandler({}), NoRedirect()]
    if tls:
        handlers.append(HTTPSHandler(context=tls))
    opener = build_opener(*handlers)

    def request(path, body=None, raw=False):
        headers = {"Authorization": authorization, "kbn-xsrf": "lab5", "Content-Type": "application/json"}
        data = None if body is None else json.dumps(body).encode()
        with opener.open(Request(origin + path, data=data, headers=headers), timeout=45) as response:
            return response.read() if raw else json.load(response)
    return request


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def backup(kibana, output):
    views = kibana("/api/data_views")["data_view"]
    candidates = [v for v in views if v.get("title") == INDEX or v.get("name") == VIEW]
    if len(candidates) != 1:
        raise ValueError(f"Expected one lab data view, found {len(candidates)}.")
    view = kibana("/api/data_views/data_view/" + candidates[0]["id"])["data_view"]
    if view["title"] != INDEX or view.get("timeFieldName") != "@timestamp":
        raise ValueError("Unexpected data view index or time field.")
    objects = {("index-pattern", view["id"])}
    dashboards = []
    for kind in ("dashboard", "lens", "visualization", "search"):
        page = 1
        while True:
            query = urlencode({"type": kind, "per_page": 100, "page": page})
            result = kibana("/api/saved_objects/_find?" + query)
            for obj in result["saved_objects"]:
                title = obj["attributes"].get("title", "")
                uses_view = any(r["type"] == "index-pattern" and r["id"] == view["id"]
                                for r in obj.get("references", []))
                if uses_view or (kind == "dashboard" and
                                 (title == TITLE or ("esigelec" in title.lower() and "lab 5" in title.lower()))):
                    objects.add((kind, obj["id"]))
                    if kind == "dashboard":
                        panels = json.loads(obj["attributes"].get("panelsJSON", "[]"))
                        dashboards.append({"id": obj["id"], "title": title, "panels": len(panels)})
            if page * 100 >= result["total"]:
                break
            page += 1
    raw = kibana("/api/saved_objects/_export", {
        "objects": [{"type": t, "id": i} for t, i in sorted(objects)],
        "includeReferencesDeep": True, "excludeExportDetails": False}, raw=True)
    records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    details = records[-1]
    included = {(o["type"], o["id"]) for o in records if "id" in o and "type" in o}
    if not objects <= included or details.get("missingRefCount") != 0 or details.get("exportedCount") != len(included):
        raise ValueError("Kibana export is incomplete.")
    (output / "saved-objects.ndjson").write_bytes(raw)
    return {"space": "default", "data_view": view["id"], "dashboards": dashboards,
            "exported_objects": len(included), "sha256": hashlib.sha256(raw).hexdigest()}


def verify(es):
    fields = es("/" + INDEX + "/_field_caps?fields=lab5_scenario*,rule.*,data.srcip*,syscheck.path*,%40timestamp")["fields"]

    def aggregatable(*names):
        for name in names:
            if any(v.get("aggregatable") for v in fields.get(name, {}).values()):
                return name
        raise ValueError("No aggregatable field among " + ", ".join(names))

    keys = {"scenario": aggregatable("lab5_scenario.keyword"),
            "rule": aggregatable("rule.id.keyword", "rule.id"),
            "severity": aggregatable("rule.level", "rule.level.keyword")}
    date_range = {"range": {"@timestamp": {"gte": FROM, "lt": UNTIL}}}
    aggregations = {key: {"terms": {"field": field, "size": 100}} for key, field in keys.items()}
    aggregations["timeline"] = {"date_histogram": {"field": "@timestamp", "fixed_interval": "3h",
                                                   "time_zone": "Europe/Paris", "min_doc_count": 0}}
    response = es("/" + INDEX + "/_search", {"size": 0, "track_total_hits": True,
                  "query": date_range, "aggs": aggregations})
    counted = es("/" + INDEX + "/_count")
    if response.get("timed_out") or response["_shards"]["failed"] or counted["_shards"]["failed"]:
        raise ValueError("Incomplete Elasticsearch shard response.")
    count = counted["count"]
    buckets = response["aggregations"]
    counts = {key: {str(row["key"]): row["doc_count"] for row in buckets[key]["buckets"]} for key in keys}
    checks = {"index_has_10": count == 10, "window_has_10": response["hits"]["total"] == {"value": 10, "relation": "eq"},
              "seven_scenarios": len(counts["scenario"]) == 7, "seven_rules": len(counts["rule"]) == 7,
              "timeline_sums_to_10": sum(v["doc_count"] for v in buckets["timeline"]["buckets"]) == 10}
    for key in keys:
        checks[key + "_complete"] = sum(counts[key].values()) == 10 and buckets[key].get("sum_other_doc_count") == 0
    return {"index": INDEX, "total": count, "from_inclusive": FROM, "to_exclusive": UNTIL,
            "fields": keys, "available_evidence_fields": sorted(fields), "counts": counts, "checks": checks,
            "cluster_status": es("/_cluster/health")["status"]}


def trusted_context(ca):
    try:
        data = ca.read_bytes()
    except PermissionError:
        print("Ubuntu may prompt for sudo to read the public Elasticsearch HTTP CA.", flush=True)
        data = subprocess.check_output(["sudo", "cat", "--", str(ca)])
    return ssl.create_default_context(cadata=data.decode("ascii"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca", type=Path, default=Path("/etc/elasticsearch/certs/http_ca.crt"))
    parser.add_argument("--output", type=Path, default=Path.home() / "lab5/elastic-kibana/runs")
    args = parser.parse_args()
    os.umask(0o077)
    user = input("Kibana / Elasticsearch username [elastic]: ").strip() or "elastic"
    password = getpass.getpass("Kibana / Elasticsearch password (hidden): ")
    authorization = "Basic " + base64.b64encode((user + ":" + password).encode()).decode()
    del password
    output = args.output / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output.mkdir(parents=True, exist_ok=False)
    kibana = api("http://127.0.0.1:5601", authorization)
    snapshot = backup(kibana, output)
    write_json(output / "backup-summary.json", snapshot)
    print(f"Backup verified: {snapshot['exported_objects']} objects, {len(snapshot['dashboards'])} saved lab dashboards.", flush=True)
    es = api("https://127.0.0.1:9201", authorization, trusted_context(args.ca))
    result = verify(es)
    result["services"] = {s: subprocess.run(["systemctl", "is-active", s], text=True,
                                            capture_output=True).stdout.strip() for s in SERVICES}
    result["kibana_status"] = kibana("/api/status")["status"]["overall"]["level"]
    write_json(output / "verification.json", result)
    print("Verification results:", output / "verification.json")
    return 0 if (all(result["checks"].values()) and all(s == "active" for s in result["services"].values())
                 and result["kibana_status"] == "available" and result["cluster_status"] != "red") else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Lab verification stopped: {error}")
