# Monitoring NeoDesk with Prometheus and Grafana

This folder has everything to watch a NeoDesk installation with Prometheus
and Grafana:

| Path | What it is |
|---|---|
| `grafana/dashboards/` | Four Grafana dashboards: Overview, API, Relay and rendezvous, Runtime and database |
| `prometheus/neodesk-alerts.yml` | Alert rules |
| `prometheus/neodesk-alerts.test.yml` | Unit tests for the alert rules |
| `prometheus/prometheus.yml` | Scrape config for the server, the console and relay nodes |
| `prometheus/targets/relay-nodes.yml` | List of relay nodes to scrape (empty) |
| `docker-compose.yml` | Prometheus and Grafana next to a NeoDesk Docker stack, with all of the above loaded |

## What NeoDesk exposes

| Target | Address | Default |
|---|---|---|
| Server | `/metrics` on the API port, or on METRICS_LISTEN when set. The API port is 21121 in the Docker image and 21114 for a server started without `-api-port` | on |
| Console | `/metrics` on the console port 3375 (the HTTPS port with TLS) | on (METRICS_CONSOLE) |
| Relay node | `/metrics` on NODE_METRICS_PORT | off until the port is set |

A scrape gets through with any one of these on the NeoDesk side:

- METRICS_TOKEN: Prometheus sends it as `Authorization: Bearer <token>`. The
  example uses this.
- METRICS_IP_ALLOWLIST: the scraper's IP or network is on the list (IPs and
  CIDRs, comma separated).
- METRICS_PUBLIC=on: anyone can read the metrics. Use it only behind a
  firewall.

The settings are read at start, so restart NeoDesk after changing them.
METRICS_ENABLED=off turns every endpoint off.

## Run the example

The compose file starts Prometheus and Grafana and joins the network of a
NeoDesk stack that already runs in Docker, from the install script or from
one of the compose files in `install/`.

1. Make a token and give it to NeoDesk. Add it to the `.env` next to the
   NeoDesk `docker-compose.yml` (`/opt/neodesk/docker/.env` for the install
   script) and restart:

   ```sh
   openssl rand -hex 32
   # in the NeoDesk .env:
   METRICS_TOKEN=<the token>
   # then, in the NeoDesk folder:
   docker compose up -d
   ```

2. In this folder, copy `.env.example` to `.env` and fill in the same
   METRICS_TOKEN and a GRAFANA_ADMIN_PASSWORD.

3. Check the name of the NeoDesk network and put it in NEODESK_NETWORK in
   `.env` if it is not `docker_neodesk-net`:

   ```sh
   docker inspect neodesk --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}'
   ```

   The install script's stack uses `docker_neodesk-net`. In the
   repository's `install/` folder, `docker-compose.quick.single.yml` makes
   `install_neodesk-net` and `docker-compose.single.yml` makes `neodesk-net`.

4. Start it:

   ```sh
   docker compose up -d
   ```

5. Open Grafana at http://localhost:3000 and sign in as `admin` with
   GRAFANA_ADMIN_PASSWORD. The dashboards are in the NeoDesk folder, and the
   Overview is the home page. Prometheus is at http://localhost:9090; Status,
   then Targets, should show the neodesk-server and neodesk-console jobs as
   up.

Both ports listen on 127.0.0.1 only. Set MONITORING_BIND=0.0.0.0 in `.env`
to reach them from other machines, and put them behind TLS when you do.

Prometheus scrapes `neodesk:21121` (the server API in the Docker image) and
`neodesk:3375` (the console). `neodesk` is the container name in the stock
compose files; if yours has another name, change the targets in
`prometheus/prometheus.yml`.

### Use the IP allowlist instead of a token

Every container on the NeoDesk network can then read the metrics.

1. Find the network's subnet:

   ```sh
   docker network inspect docker_neodesk-net --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
   ```

2. Set `METRICS_IP_ALLOWLIST=<subnet>` in the NeoDesk `.env` and restart
   NeoDesk.
3. Delete the three `authorization` blocks in `prometheus/prometheus.yml`,
   and the `secrets` entries in `docker-compose.yml`.

### Relay nodes

Set NODE_METRICS_PORT (for example 21130) and METRICS_TOKEN on each relay
node, open that port to Prometheus only, and list the nodes in
`prometheus/targets/relay-nodes.yml`:

```yaml
- targets:
    - "relay-fra.example.com:21130"
    - "relay-nyc.example.com:21130"
```

Prometheus picks up changes to that file without a restart. The token
travels in plain HTTP, so scrape relay nodes over a private network or a
VPN, or use METRICS_IP_ALLOWLIST on the node instead.

### Separate metrics port on the server

With METRICS_LISTEN=:21130 on the server, `/metrics` moves off the API port
to its own listener. Change the neodesk-server target from `neodesk:21121`
to `neodesk:21130`.
Health details and server stats stay on the API port.

## Dashboards

| Dashboard | Shows |
|---|---|
| NeoDesk / Overview | Versions and uptime of every target, devices by state and transport, relay sessions, registrations, events published and dropped, client API requests dropped, and the background jobs with the time since their last success |
| NeoDesk / API | Requests by status and method, server error share, latency quantiles, top routes, slowest routes, sign-ins by result and two-factor failures |
| NeoDesk / Relay and rendezvous | Open relay sessions, sessions per second, relayed traffic, session duration, bandwidth throttle hits, relay node connection, rendezvous requests, failures by reason and duration |
| NeoDesk / Runtime and database | CPU, memory, file descriptors, goroutines, heap, GC pauses, query latency and errors, and the connection pool |

Each dashboard has two variables at the top: the Prometheus data source and
the NeoDesk instance (all targets that report `neodesk_build_info`). The
links in the top right switch between the dashboards and keep both.

The latency panels leave out websocket, tunnel and stream routes, because
those requests stay open for minutes.

### Import the dashboards by hand

In the Grafana UI: Dashboards, New, Import, then upload a JSON file from
`grafana/dashboards/` (or paste its content), pick a folder and Import. The
dashboards pick a Prometheus data source themselves; choose another one in
the Data source variable.

With the API, one call per file (needs a service account token with the
Editor role or higher):

```sh
for f in grafana/dashboards/*.json; do
  jq '{dashboard: ., overwrite: true, folderUid: ""}' "$f" |
    curl -fsS -X POST -H "Authorization: Bearer $GRAFANA_TOKEN" \
      -H "Content-Type: application/json" --data @- \
      https://grafana.example.com/api/dashboards/db
done
```

To provision them from files instead, copy `grafana/provisioning/dashboards/neodesk.yml`
into Grafana's provisioning folder and point its `path` at a folder with the
JSON files.

## Alert rules

| Alert | Fires when | Severity |
|---|---|---|
| NeoDeskTargetDown | a neodesk-* target can't be scraped for 5 minutes | critical |
| NeoDeskDevicesDroppedOffline | online devices fell by more than 25% against 15 minutes ago, from at least 10 | critical |
| NeoDeskAPIErrorRate | more than 5% of HTTP requests end with 5xx for 10 minutes | warning |
| NeoDeskAPILatencyHigh | p95 request time above 1 second for 10 minutes | warning |
| NeoDeskClientAPIRateLimited | the client API drops more than 1 request per second for 10 minutes | warning |
| NeoDeskRelaySaturated | bandwidth throttle hits above 1 per second for 10 minutes | warning |
| NeoDeskMemoryGrowth | resident memory above 1 GB and over 50% higher than 6 hours ago, for 30 minutes | warning |
| NeoDeskJobFailing | a background job's last run failed and it stays that way for 30 minutes | warning |
| NeoDeskSignInFailures | more than 30 console sign-ins failed in 15 minutes, for 5 minutes | warning |

NeoDesk doesn't export a relay session capacity. The rules file has a
commented-out second NeoDeskRelaySaturated rule for open sessions; set your
own limit in it to use it.

NeoDeskTargetDown and NeoDeskMemoryGrowth match jobs named `neodesk-*`. With
other job names, change the `job=~"neodesk.*"` selector in those two rules.

### Load the rules into Prometheus

Copy `prometheus/neodesk-alerts.yml` next to your `prometheus.yml` and list
it under `rule_files`:

```yaml
rule_files:
  - neodesk-alerts.yml
```

Then reload Prometheus (send it SIGHUP, or POST to `/-/reload` when it runs
with `--web.enable-lifecycle`). Alerts go out through Alertmanager; the
`alerting` block in `prometheus/prometheus.yml` shows where to add it.

### Kubernetes

With the Prometheus Operator, rules are loaded from PrometheusRule
resources. The NeoDesk Helm chart makes one with these alerts when you set
`metrics.prometheusRule.enabled=true`, and `metrics.serviceMonitor.enabled`
or `metrics.podMonitor.enabled` add the scrape targets (see
`deploy/helm/neodesk/README.md`; the plain manifests have the same in
`deploy/kubernetes/monitoring.yaml`). Without the chart, wrap the groups
from `neodesk-alerts.yml` in a resource of your own:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: neodesk
  labels:
    release: prometheus   # whatever your Prometheus selects rules by
spec:
  groups:
    # the groups list from neodesk-alerts.yml, as it is
```

The job names under the operator come from the Service or ServiceMonitor,
so check the `job=~"neodesk.*"` selectors.

## Check the files

Run this from the repository root on Linux with Docker, Python 3.12 and
the Go toolchain in `neodesk-server/go.mod`:

```sh
bash contrib/monitoring/check.sh
```

The script validates the Compose file, the Prometheus config and rule
tests, and the Grafana provisioning and dashboard queries. It compares
queried metric names with samples from the NeoDesk collectors. It uses
placeholder values for `METRICS_TOKEN` and `GRAFANA_ADMIN_PASSWORD` and
does not start the monitoring stack. CI runs it on every change under
`contrib/` and to the server's metrics.
