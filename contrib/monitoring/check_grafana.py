"""Check the Grafana provisioning and the queries shipped with the stack."""

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import promql_parser as promql
import yaml


def require(condition, location, message):
    if not condition:
        raise ValueError(f"{location}: {message}")


def yaml_files(folder):
    return sorted(path for path in folder.iterdir() if path.suffix in {".yml", ".yaml"})


def read_yaml(path):
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ValueError(f"{path}: {error}") from error


def reject_json_constant(value):
    raise ValueError(f"invalid JSON value {value}")


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error


def check_mount(service, source, target):
    require(any(mount["type"] == "bind"
                and Path(mount["source"]).resolve() == source.resolve()
                and mount["target"] == target
                for mount in service.get("volumes", [])),
            "docker-compose.yml", f"missing bind mount of {source} at {target}")


def provisioned_entries(compose, folder, key):
    path = Path("grafana/provisioning") / folder
    check_mount(compose["services"]["grafana"], path, f"/etc/grafana/provisioning/{folder}")
    files = yaml_files(path)
    require(files, path, "no provisioning files")
    for file in files:
        data = read_yaml(file)
        require(isinstance(data, dict) and type(data.get("apiVersion")) is int
                and data["apiVersion"] == 1, file, "expected apiVersion: 1")
        entries = data.get(key)
        require(isinstance(entries, list) and entries, file, f"expected a nonempty {key} list")
        for entry in entries:
            require(isinstance(entry, dict), file, f"expected a {key} object")
            yield file, entry


def check_provisioning(compose, dashboard_dir):
    grafana = compose["services"]["grafana"]
    prometheus = compose["services"]["prometheus"]
    ports = {port["target"] for port in prometheus.get("ports", [])}
    sources = {"-- Grafana --": "grafana"}
    for path, source in provisioned_entries(compose, "datasources", "datasources"):
        uid = source.get("uid")
        name = source.get("name")
        require(isinstance(uid, str) and uid and uid not in sources, path,
                f"missing or duplicate datasource uid {uid!r}")
        require(isinstance(name, str) and name and name not in sources, path,
                f"{uid}: missing or duplicate datasource name {name!r}")
        require(source.get("type") == "prometheus", path, f"{uid}: expected type prometheus")
        require(source.get("access") == "proxy", path, f"{uid}: expected proxy access")
        url = urlsplit(source.get("url", ""))
        require(url.scheme == "http" and url.hostname == "prometheus" and url.port in ports,
                path, f"{uid}: URL must point to the Compose Prometheus service")
        sources[uid] = "prometheus"
        sources[name] = "prometheus"

    providers = set()
    for path, provider in provisioned_entries(compose, "dashboards", "providers"):
        name = provider.get("name")
        require(name and name not in providers and provider.get("type") == "file", path,
                f"expected a unique named file provider, got {name!r}")
        options = provider.get("options")
        require(isinstance(options, dict), path, f"{name}: expected provider options")
        target = options.get("path")
        require(isinstance(target, str) and target.startswith("/"), path,
                f"{name}: expected an absolute dashboard path")
        check_mount(grafana, dashboard_dir, target)
        providers.add(name)
    return sources


def check_query(query, location, metrics):
    # Grafana expands time macros before sending PromQL to Prometheus.
    query = re.sub(r"\$(?:\{__(?:rate_interval|interval|range)\}|__(?:rate_interval|interval|range)\b)",
                   "5m", query)
    label_values = re.fullmatch(r"label_values\((.+),\s*[a-zA-Z_][\w]*\s*\)", query)
    query_result = re.fullmatch(r"query_result\((.+)\)", query)
    if label_values or query_result:
        query = (label_values or query_result)[1]
    try:
        expression = promql.parse(query)
    except ValueError as error:
        raise ValueError(f"{location}: invalid PromQL: {error}") from error

    def check_selector(node):
        if not isinstance(node, promql.VectorSelector):
            return
        if node.name:
            require(node.name in metrics, location, f"unknown metric {node.name}")
        for matchers in [node.matchers.matchers, *node.matchers.or_matchers]:
            for matcher in matchers:
                if matcher.name != "__name__":
                    continue
                if matcher.op == promql.MatchOp.Equal:
                    require(matcher.value in metrics, location, f"unknown metric {matcher.value}")
                elif matcher.op == promql.MatchOp.Re:
                    require(any(re.fullmatch(matcher.value, metric) for metric in metrics),
                            location, f"metric selector {matcher.value!r} matches no known metrics")

    promql.walk(expression, pre_visit=check_selector)


def objects(value):
    if isinstance(value, dict):
        yield value
        value = value.values()
    elif not isinstance(value, list):
        return
    for item in value:
        yield from objects(item)


def check_dashboards(folder, sources, metrics):
    uids = set()
    files = sorted(folder.rglob("*.json"))
    require(files, folder, "no dashboard JSON files")
    for path in files:
        data = read_json(path)
        require(isinstance(data, dict), path, "expected a dashboard object")
        uid = data.get("uid")
        require(isinstance(uid, str) and uid and uid not in uids, path,
                f"missing or duplicate dashboard uid {uid!r}")
        uids.add(uid)
        variables = data.get("templating", {}).get("list", [])
        dashboard_sources = sources.copy()
        for variable in variables:
            if variable.get("type") == "datasource":
                kind = variable["query"]
                require(kind in sources.values(), path, f"no datasource of type {kind!r}")
                name = variable["name"]
                dashboard_sources["$" + name] = kind
                dashboard_sources["${" + name + "}"] = kind
            if variable.get("type") == "query":
                query = variable["query"]
                if isinstance(query, dict):
                    query = query["query"]
                check_query(query, f"{path} variable {variable['name']!r}", metrics)

        for obj in objects(data):
            if "datasource" in obj:
                source = obj["datasource"]
                ref = source.get("uid") if isinstance(source, dict) else source
                require(ref in dashboard_sources, path, f"unknown datasource {ref!r}")
                if isinstance(source, dict):
                    require(source.get("type") == dashboard_sources[ref], path,
                            f"incorrect type for datasource {ref!r}")
            if "expr" in obj:
                check_query(obj["expr"], f"{path} expression {obj['expr']!r}", metrics)


def check_rules(metrics):
    folder = Path("prometheus")
    config = folder / "prometheus.yml"
    files = {path for path in yaml_files(folder)
             if path != config and not path.stem.endswith(".test")}
    for pattern in read_yaml(config).get("rule_files", []):
        matches = list(folder.glob(pattern))
        require(matches, config, f"rule_files pattern {pattern!r} matches no files")
        files.update(matches)
    rules = [(path, rule) for path in sorted(files) for group in read_yaml(path)["groups"]
             for rule in group["rules"]]
    # Recording rules create their own metric names.
    metrics.update(rule["record"] for _, rule in rules if "record" in rule)
    for path, rule in rules:
        name = rule.get("alert", rule.get("record"))
        check_query(rule["expr"], f"{path} rule {name!r}", metrics)


def main(compose_path, samples):
    # Use emitted sample names, including histogram buckets and summary series.
    metrics = {re.split(r"[{\s]", line, maxsplit=1)[0]
               for line in samples.read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#")}
    metrics.update({"up", "scrape_duration_seconds", "scrape_samples_scraped",
                    "scrape_samples_post_metric_relabeling", "scrape_series_added"})
    dashboard_dir = Path("grafana/dashboards")
    print("Checking Grafana provisioning and dashboard queries")
    sources = check_provisioning(read_json(compose_path), dashboard_dir)
    check_rules(metrics)
    check_dashboards(dashboard_dir, sources, metrics)


if __name__ == "__main__":
    try:
        main(*map(Path, sys.argv[1:]))
    except (OSError, KeyError, TypeError, ValueError, re.error) as error:
        sys.exit(f"Monitoring check failed: {error}")
