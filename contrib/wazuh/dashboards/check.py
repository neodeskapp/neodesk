"""Prove the dashboard objects against alerts delivered by a real manager."""

import base64
import copy
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from browser import verify_browser
from saved_objects import inventory

HERE = Path(__file__).resolve().parent
PATTERN = "wazuh-alerts-*"
PATTERN_PATH = "/api/saved_objects/index-pattern/wazuh-alerts-%2A"
PORTABLE_TYPES = {"index-pattern", "search", "visualization", "dashboard"}
NUMBERS = {"byte", "short", "integer", "long", "unsigned_long", "float", "half_float", "scaled_float", "double"}
ALERT_GROUP = {"terms": {"rule.groups": ["neodesk"]}}
TIME = {"range": {"timestamp": {"gte": "now-30m", "lte": "now"}}}
SITE_SEARCH = "search/site-dashboard-check"


class CheckError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise CheckError(message)


class API:
    def __init__(self, base, user, password, context, **headers):
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.base = base
        self.headers = {"Authorization": f"Basic {auth}", **headers}
        self.context = context

    def request(self, path, *, method="GET", body=None, expects=200):
        headers = self.headers.copy()
        if body is not None:
            body = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=30) as reply:
                code, payload = reply.status, reply.read()
        except urllib.error.HTTPError as error:
            code, payload = error.code, error.read()
        require(code == expects, f"{method} {path} returned {code}: {payload.decode(errors='replace')}")
        return json.loads(payload) if payload else None


def apis():
    context = ssl.create_default_context(cafile=os.environ["WAZUH_CA_FILE"])
    user = os.environ["WAZUH_INDEXER_ADMIN_USER"]
    password = os.environ["WAZUH_INDEXER_ADMIN_PASSWORD"]
    dashboard = API(os.environ["WAZUH_DASHBOARD_URL"], user, password, context,
                    **{"osd-xsrf": "true"})
    indexer = API(os.environ["WAZUH_INDEXER_URL"], user, password, context)
    return dashboard, indexer


def run_import(*args, expected_error=None):
    env = os.environ
    cmd = ["bash", HERE / "import.sh", "--url", env["WAZUH_DASHBOARD_URL"],
           "--user", env["WAZUH_INDEXER_ADMIN_USER"], "--cacert", env["WAZUH_CA_FILE"],
           *args]
    result = subprocess.run(cmd, input=env["WAZUH_INDEXER_ADMIN_PASSWORD"] + "\n", text=True,
                            check=expected_error is None, capture_output=expected_error is not None)
    if expected_error is not None:
        require(result.returncode == 1 and expected_error in result.stderr,
                f"expected import.sh to report {expected_error!r}: {result.stderr}")


def find_objects(dashboard):
    query = urllib.parse.urlencode([("type", name) for name in sorted(PORTABLE_TYPES)])
    result = dashboard.request("/api/saved_objects/_find?per_page=1000&" + query)
    objects = result["saved_objects"]
    require(result["total"] == len(objects), "saved object inventory exceeds one page")
    return {f"{obj['type']}/{obj['id']}": obj for obj in objects}


def fetch_fields(dashboard):
    query = urllib.parse.urlencode({"pattern": PATTERN, "meta_fields": '["_id","_index","_score","_source"]'})
    return dashboard.request("/api/index_patterns/_fields_for_wildcard?" + query)["fields"]


def establish_baseline(dashboard):
    # Wazuh's health check in the browser creates its default index pattern
    # on the first visit. Seed that same external dependency on a fresh stack.
    objects = find_objects(dashboard)
    if f"index-pattern/{PATTERN}" not in objects:
        attributes = {"title": PATTERN, "timeFieldName": "timestamp", "fields": json.dumps(fetch_fields(dashboard))}
        # A manually created pattern can have the correct title and a random ID.
        manual_path = "/api/saved_objects/index-pattern/site-alerts"
        dashboard.request(manual_path, method="POST", body={"attributes": attributes})
        run_import(expected_error="missing index pattern with ID wazuh-alerts-*")
        require(find_objects(dashboard).keys() == objects.keys() | {"index-pattern/site-alerts"},
                "import changed saved objects when the default pattern was missing")
        dashboard.request(manual_path, method="DELETE")
        dashboard.request(PATTERN_PATH, method="POST", body={"attributes": attributes})
    pattern = dashboard.request(PATTERN_PATH)
    require(pattern["attributes"]["title"] == PATTERN and pattern["attributes"]["timeFieldName"] == "timestamp",
            "the existing alerts index pattern has an unexpected title or time field")
    formats = {"rule.level": {"id": "number", "params": {"pattern": "0,0"}}}
    dashboard.request(PATTERN_PATH, method="PUT", body={
        "version": pattern["version"], "attributes": {"fieldFormatMap": json.dumps(formats)},
    })
    dashboard.request("/api/saved_objects/" + SITE_SEARCH, method="POST", body={"attributes": {
        "title": "Site-owned saved search", "description": "Dashboard check fixture",
        "kibanaSavedObjectMeta": {"searchSourceJSON": '{"query":{"language":"kuery","query":""},"filter":[]}'},
    }})
    return find_objects(dashboard), formats


def samples():
    with (HERE.parent / "pack/neodesk_vectors.jsonl").open(encoding="utf-8") as file:
        for line in file:
            vector = json.loads(line)
            if vector["case"] != "row":
                continue
            event = json.loads(vector["event"])
            nd = event["neodesk"]
            # The older catalogue's vectors omit these optional fields. Use
            # the real rules with realistic payloads that exercise the panels.
            if nd["event"]["type"] == "session.started":
                nd["session"].setdefault("kind", "remote")
                nd["session"].setdefault("unattended", "no")
            if nd["event"]["type"] == "session.ended":
                nd["session"].setdefault("duration_s", 42)
            rule = {"groups": vector["groups"], "id": str(117000 + vector["offset"]), "level": vector["level"]}
            yield event, {"data": event, "rule": rule}


def wait_for_samples(manager, indexer, rows):
    file = "/var/lib/neodesk/dashboard-samples.jsonl"
    marker = f"Analyzing file: '{file}'"
    subprocess.run(["docker", "exec", manager, "bash", "-ec",
                    'for ((i=0;i<60;i++)); do grep -Fq -- "$1" /var/ossec/logs/ossec.log && exit 0; sleep 1; done; exit 1',
                    "wait-logcollector", marker], check=True)

    def send(events):
        subprocess.run(["docker", "exec", "-i", manager, "sh", "-c", 'cat >> "$1"', "append", file],
                       input="".join(json.dumps(event) + "\n" for event in events), text=True, check=True)

    send(event for event, _ in rows)
    event_id = "data.neodesk.event.id"
    expected = {value(sample, event_id) for _, sample in rows}
    deadline = time.monotonic() + 150
    while True:
        response = indexer.request(f"/{PATTERN}/_search", method="POST", body={
            "size": len(expected) + 1, "query": ALERT_GROUP, "_source": [event_id, "rule.id"],
        })
        require(response["_shards"]["failed"] == 0, "shard failures while waiting for sample alerts")
        hits = response["hits"]["hits"]
        found = {value(hit["_source"], event_id): value(hit["_source"], "rule.id") for hit in hits}
        missing = expected - found.keys()
        if not missing:
            break
        if time.monotonic() > deadline:
            raise CheckError(f"missing {len(missing)} sample IDs from the indexer: {sorted(missing)[:20]}")
        time.sleep(2)
    require(len(hits) == len(expected), f"expected {len(expected)} sample alerts, found {len(hits)}")
    for _, sample in rows:
        key = value(sample, event_id)
        require(found.get(key) == sample["rule"]["id"], f"sample {key} reached the wrong rule")
    print(f"  {len(hits)} catalogue samples reached the indexer through the manager", flush=True)


def value(document, path):
    for part in path.split("."):
        if not isinstance(document, dict):
            return None
        document = document.get(part)
    return document


def field_types(mappings):
    def flatten(mapping, prefix, fields):
        for name, spec in mapping.items():
            field = prefix + name
            if "type" in spec:
                fields.setdefault(field, set()).add(spec["type"])
            flatten(spec.get("properties", {}), field + ".", fields)
            flatten(spec.get("fields", {}), field + ".", fields)

    types = {}
    for entry in mappings.values():
        flatten(entry["mappings"].get("properties", {}), "", types)
    return types


def field_type(field):
    if field == "timestamp":
        return {"date"}
    if field == "rule.level":
        return NUMBERS
    return {"keyword"}


def check_field(field, expected, types, cached):
    actual = types.get(field)
    require(actual is not None, f"{field} is absent from the alerts mapping")
    require(actual <= expected, f"{field} maps to {', '.join(sorted(actual))}, expected {', '.join(sorted(expected))}")
    require(field in cached, f"{field} is absent from the refreshed index pattern")
    record = cached[field]
    require(record["searchable"], f"{field} is not searchable in the index pattern")
    require(record["aggregatable"], f"{field} is not aggregatable in the index pattern")


def filter_matches(clause, doc):
    kind, term = next(iter(clause.items()))
    if kind == "exists":
        return value(doc, term["field"]) is not None
    field, test = next(iter(term.items()))
    data = value(doc, field)
    if kind == "range":
        # The live date window is supplied separately and every sample is fresh.
        return field == "timestamp" or (data is not None and data >= test["gte"])
    require(kind == "terms", f"unsupported filter {kind}")
    if isinstance(data, list):
        return any(item in test for item in data)
    return data in test


def verify_filter(clause, types, cached):
    kind, term = next(iter(clause.items()))
    if kind == "exists":
        check_field(term["field"], field_type(term["field"]), types, cached)
    else:
        require(kind in {"terms", "range"}, f"unsupported filter {kind}")
        field = next(iter(term))
        if kind == "range":
            require(field in {"timestamp", "rule.level"}, f"range on unsupported field {field}")
        check_field(field, field_type(field), types, cached)


def source_filters(obj):
    raw = json.loads(obj["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
    require(raw["query"] == {"language": "kuery", "query": ""}, "unsupported search source query")
    refs = {ref["name"]: ref for ref in obj["references"]}
    require(refs[raw["indexRefName"]]["type"] == "index-pattern" and refs[raw["indexRefName"]]["id"] == PATTERN,
            f"search source must reference {PATTERN}")
    for item in raw["filter"]:
        meta = item["meta"]
        require(not meta["disabled"] and not meta["negate"] and refs[meta["indexRefName"]]["id"] == PATTERN,
                "expected an enabled, positive filter on the alerts index pattern")
    return [item["query"] for item in raw["filter"]]


def visual_query(obj, filters, body, types, cached):
    vis = json.loads(obj["attributes"]["visState"])
    if vis["type"] == "vega":
        # Substitute the same empty dashboard context and time window as the
        # legacy panels. The Vega chart only groups the returned date buckets.
        url = json.loads(vis["params"]["spec"])["data"]["url"]
        require(url["index"] == PATTERN, "hour chart points at a different index")
        body = url["body"]
        condition = body["query"]["bool"]
        require(condition.pop("must") == ["%dashboard_context-must_clause%"] and
                condition.pop("must_not") == ["%dashboard_context-must_not_clause%"], "invalid hour chart context")
        context, date, *clauses = condition["filter"]
        require(context == "%dashboard_context-filter_clause%" and
                date == {"range": {"timestamp": {"%timefilter%": True}}} and clauses == filters,
                "hour chart query differs from its panel filters")
        condition["filter"] = [*clauses, TIME]
        date_histogram = body["aggs"]["hours"]["date_histogram"]
        check_field(date_histogram["field"], {"date"}, types, cached)
        return body, []

    require(vis["type"] in {"histogram", "table"}, f"unsupported visualization type {vis['type']}")
    buckets = []
    metric = {}
    fields = []
    for agg in vis["aggs"]:
        require(agg["enabled"], "found a disabled aggregation")
        kind, params = agg["type"], agg["params"]
        if kind == "count":
            continue
        field = params["field"]
        spec = {"field": field}
        if kind == "terms":
            check_field(field, field_type(field), types, cached)
            order_by, order = ("_key", "asc") if field == "rule.level" else ("1", "desc")
            require((params["orderBy"], params["order"]) == (order_by, order), "unexpected terms sorting")
            spec.update(size=params["size"], order={"_count" if order_by == "1" else order_by: order})
        elif kind == "date_histogram":
            check_field(field, {"date"}, types, cached)
            require(params["interval"] == "auto", "expected an automatic date histogram")
            spec.update(fixed_interval="1m", min_doc_count=params["min_doc_count"])
        elif kind == "top_hits":
            check_field(field, {"keyword"}, types, cached)
            sort_field = params["sortField"]
            check_field(sort_field, {"date"}, types, cached)
            require(params["aggregate"] == "concat" and params["size"] == 1, "expected one string value per top hit")
            metric[agg["id"]] = {kind: {
                "_source": field, "size": params["size"], "sort": [{sort_field: {"order": params["sortOrder"]}}],
                "docvalue_fields": [{"field": field}],
            }}
            continue
        else:
            raise CheckError(f"unsupported aggregation {kind}")
        buckets.append((agg["id"], kind, spec))
        if field != "timestamp":
            fields.append(field)
    for agg_id, kind, spec in reversed(buckets):
        nested = {kind: spec}
        if metric:
            nested["aggs"] = metric
        metric = {agg_id: nested}
    if metric:
        body["aggs"] = metric
    return body, fields


def panel_query(obj, types, cached):
    filters = source_filters(obj)
    require(ALERT_GROUP in filters, "missing the NeoDesk rule group filter")
    for clause in [*filters, TIME]:
        verify_filter(clause, types, cached)
    body = {"size": 0, "query": {"bool": {"filter": [*filters, TIME]}}}
    if obj["type"] == "search":
        attrs = obj["attributes"]
        for field in attrs["columns"]:
            check_field(field, field_type(field), types, cached)
        for field, _ in attrs["sort"]:
            check_field(field, {"date"}, types, cached)
        body["sort"] = [{field: order} for field, order in attrs["sort"]]
        body["size"] = 20
        return body, filters, []
    body, fields = visual_query(obj, filters, body, types, cached)
    return body, filters, fields


def populated(results):
    for cell in results.values():
        if "hits" in cell and cell["hits"]["hits"]:
            return True
        for bucket in cell.get("buckets", []):
            if bucket["doc_count"] > 0 and populated({
                key: value for key, value in bucket.items() if isinstance(value, dict)
            }):
                return True
    return not results


def validate_panels(indexer, imported, rows, refreshed):
    types = field_types(indexer.request(f"/{PATTERN}/_mapping"))
    cached = {field["name"]: field for field in refreshed}
    panels = set()
    for obj in imported.values():
        if obj["type"] != "dashboard":
            continue
        layout = json.loads(obj["attributes"]["panelsJSON"])
        refs = {ref["name"]: ref for ref in obj["references"]}
        for panel in layout:
            require(re.fullmatch(r"\d+\.\d+\.\d+", panel.get("version", "")),
                    f"{obj['id']}: panel {panel['panelIndex']} has no version for the dashboard's browser migration")
            ref = refs[panel["panelRefName"]]
            panels.add(f"{ref['type']}/{ref['id']}")
    require(panels == {key for key, obj in imported.items() if obj["type"] != "dashboard"},
            "dashboards and imported panel references do not agree")
    for key in sorted(panels):
        try:
            body, filters, fields = panel_query(imported[key], types, cached)
            matches = [sample for _, sample in rows if all(filter_matches(f, sample) for f in filters)]
            body["track_total_hits"] = True
            response = indexer.request(f"/{PATTERN}/_search", method="POST", body=body)
            require(response["_shards"]["successful"] > 0 and response["_shards"]["failed"] == 0
                    and not response["timed_out"], "search failed or timed out")
            hits = response["hits"]["total"]["value"]
            require(hits > 0, "query returned no sample alerts")
            require(hits == len(matches), f"query returned {hits} alerts, expected {len(matches)}")
            if any(all(value(sample, field) is not None for field in fields) for sample in matches):
                require(populated(response.get("aggregations", {})), "search found sample alerts but no aggregation values")
            print(f"  {key}: {hits} hits, no shard failures")
        except (CheckError, KeyError) as error:
            raise CheckError(f"{key}: {error}") from error

    panel = imported["visualization/neodesk-top-rules"]
    for field in ("data.neodesk.event.renamed_field", "full_log"):
        broken = copy.deepcopy(panel)
        vis = json.loads(broken["attributes"]["visState"])
        terms_agg = next(agg for agg in vis["aggs"] if agg["type"] == "terms")
        terms_agg["params"]["field"] = field
        broken["attributes"]["visState"] = json.dumps(vis)
        try:
            panel_query(broken, types, cached)
        except CheckError as error:
            require(str(error).startswith(field), f"unexpected fault diagnostic: {error}")
            print(f"  rejected terms field in {panel['id']}: {error}")
        else:
            raise CheckError(f"accepted broken terms field {field}")


def check_broken_ndjson(ndjson):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / ndjson.name
        path.write_text(ndjson.read_text(encoding="utf-8") + "{\n", encoding="utf-8")
        try:
            inventory(path)
        except ValueError as error:
            require("Expecting property name" in str(error), f"unexpected NDJSON diagnostic: {error}")
            print(f"  rejected broken NDJSON: {error}")
        else:
            raise CheckError("accepted broken NDJSON")


def main():
    manager = sys.argv[1]
    dashboard, indexer = apis()
    ndjson = HERE / "neodesk-dashboards.ndjson"
    expected = inventory(ndjson)
    status = dashboard.request("/api/status")
    print(f"  Wazuh {os.environ['WAZUH_VERSION']} reports OpenSearch Dashboards {status['version']['number']}", flush=True)

    baseline, formats = establish_baseline(dashboard)
    cached_before = baseline[f"index-pattern/{PATTERN}"]
    require(cached_before["attributes"].get("fields") and "data.neodesk." not in cached_before["attributes"]["fields"],
            "expected the existing cached field list to predate NeoDesk alerts")
    rows = list(samples())
    wait_for_samples(manager, indexer, rows)
    run_import()
    first = find_objects(dashboard)
    require(first.keys() == baseline.keys() | expected.keys(), "first import did not create exactly our objects")
    run_import()
    second = find_objects(dashboard)
    require(second.keys() == first.keys(), "second import changed the set of object IDs")
    for key in expected:
        require(second[key]["version"] != first[key]["version"], f"second import did not update {key}")
    require(all(second[key]["version"] == baseline[key]["version"] for key in baseline),
            "dashboard import changed an existing site object")
    print(f"  both imports confirmed every object; the second updated all {len(expected)} IDs")

    # Exercise the endpoint used by the index pattern's Refresh field list
    # action. Update the cached fields on the existing pattern only.
    refreshed = fetch_fields(dashboard)
    dashboard.request(PATTERN_PATH, method="PUT", body={
        "version": cached_before["version"], "attributes": {"fields": json.dumps(refreshed)},
    })
    run_import("--link-format")
    pattern = dashboard.request(PATTERN_PATH)
    updated_formats = json.loads(pattern["attributes"]["fieldFormatMap"])
    link_format = updated_formats.pop("data.neodesk.link")
    require(updated_formats == formats and link_format["id"] == "url"
            and link_format["params"]["urlTemplate"] == "{{rawValue}}", "the optional link format changed another format")
    require(json.loads(pattern["attributes"]["fields"]) == refreshed, "the optional link format changed the field list")
    print("  field refresh found the NeoDesk fields; setting the link format preserved the site's other format")

    imported = {key: dashboard.request("/api/saved_objects/" + key) for key in expected}
    validate_panels(indexer, imported, rows, refreshed)
    check_broken_ndjson(ndjson)
    verify_browser(imported)

    before_remove = find_objects(dashboard)
    run_import("--remove")
    after_remove = find_objects(dashboard)
    require(after_remove.keys() == baseline.keys(), "removal changed the set of site objects")
    require(all(after_remove[key]["version"] == before_remove[key]["version"] for key in after_remove),
            "removal changed a site object")
    print(f"  removed {len(expected)} NeoDesk objects and preserved every other object in the tenant")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckError, OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"dashboard check: {error}", file=sys.stderr)
        sys.exit(1)
