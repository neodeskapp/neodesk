#!/bin/sh
# Renders neodesk.yaml and monitoring.yaml from the Helm chart with
# values.yaml (and monitoring-values.yaml). CI runs it and fails when the
# committed files differ: run it after every change to the chart.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
chart="$here/../helm/neodesk"
{
    echo "# Rendered from deploy/helm/neodesk with deploy/kubernetes/values.yaml"
    echo "# by deploy/kubernetes/render.sh. Do not edit by hand in the repository."
    helm template neodesk "$chart" --namespace neodesk -f "$here/values.yaml"
} > "$here/neodesk.yaml"
{
    echo "# Rendered from deploy/helm/neodesk with deploy/kubernetes/values.yaml and"
    echo "# monitoring-values.yaml by deploy/kubernetes/render.sh. Do not edit by"
    echo "# hand in the repository. Needs the Prometheus Operator's CRDs."
    helm template neodesk "$chart" --namespace neodesk \
        -f "$here/values.yaml" -f "$here/monitoring-values.yaml" \
        --api-versions monitoring.coreos.com/v1 \
        --show-only templates/metrics.yaml --show-only templates/prometheusrule.yaml
} > "$here/monitoring.yaml"
