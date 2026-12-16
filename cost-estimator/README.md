# Security Command Center Cost Estimator

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https%3A%2F%2Fgithub.com%2FGoogleCloudPlatform%2Fsecurity-command-center-tools&cloudshell_workspace=cost-estimator)

[scc_cost_estimator.py](scc_cost_estimator.py) is a standalone, zero-dependency
Python 3.9+ CLI that estimates monthly costs for Google Cloud Security Command
Center capabilities:

-   **Posture Management** (active monitored resources, normalized into monthly
    resource units across VMs, GKE clusters, Cloud Storage buckets, serverless
    resources, and AI resources)
-   **Workload Threats** (tiered vCPU-months across Compute Engine, GKE Standard
    and Autopilot, and Cloud Run / Cloud Run functions (2nd gen))
-   **Control Plane Threats** (billable Cloud Logging event streams)

You can scan a live Google Cloud organization or list of projects using
read-only API calls, or run offline forecasts with `--manual`. The script is
read-only and does not activate Security Command Center or incur Security
Command Center charges. Cloud Asset Inventory `SearchAllResources` queries are
free; Cloud Monitoring read queries count toward your billing account's monthly
free allotment (1 million returned time series per month) before standard Cloud
Monitoring Read API pricing applies.

## Prerequisites

-   **Python**: Python 3.9 or later (uses only the Python standard library; no
    third-party packages required).
-   **Authentication** (live mode only): Install and authenticate the Google
    Cloud CLI (`gcloud`):

    ```bash
    gcloud auth login
    ```

    If your organization enforces Certificate-Based Access (CBA) or
    Context-Aware Access (CAA) policies that reject user tokens, authenticate
    Application Default Credentials instead:

    ```bash
    gcloud auth application-default login
    ```

-   **IAM roles** (live mode only):

    -   `roles/cloudasset.viewer` on the target organization or projects.
    -   `roles/monitoring.viewer` on the target organization or projects
        (required only for `workload` and `control-plane`).
    -   `roles/serviceusage.serviceUsageConsumer` on the quota project (or on
        each target project when using `--projects` without `--quota-project`).
    -   If you use custom roles instead of predefined roles, grant
        `cloudasset.assets.searchAllResources`, `monitoring.timeSeries.list`,
        and `serviceusage.services.use` on the corresponding scopes above.

-   **Required APIs** (live mode only): Enable `cloudasset.googleapis.com` and
    `monitoring.googleapis.com` on your quota project (or on each target project
    when using `--projects` without `--quota-project`):

    ```bash
    gcloud services enable cloudasset.googleapis.com monitoring.googleapis.com \
      --project=QUOTA_PROJECT_ID
    ```

-   **Quota project behavior (`--quota-project`)**:

    -   In `--organization` mode, omitting `--quota-project` checks
        `gcloud config get-value billing/quota_project` first and falls back to
        `gcloud config get-value project` for `X-Goog-User-Project`. If neither
        is configured, pass `--quota-project=PROJECT_ID` (otherwise Cloud Asset
        Inventory requests omit `X-Goog-User-Project` and typically return HTTP
        403).
    -   In `--projects` mode, omitting `--quota-project` uses each target
        project as its own quota project for both Cloud Asset Inventory and
        Cloud Monitoring calls. Pass `--quota-project=PROJECT_ID` to route all
        API quota to a single project.

## Quick Start

If you launched **Open in Cloud Shell**, your working directory is already
`cost-estimator/`. To run locally instead, clone the repository and enter the
tool directory:

```bash
git clone https://github.com/GoogleCloudPlatform/security-command-center-tools.git
cd security-command-center-tools/cost-estimator
```

When running for the first time, validate your permissions and quota project on
a single project with `--projects` before scanning a full organization.

### Estimate an entire organization

```bash
python3 scc_cost_estimator.py \
  --organization=123456789012 \
  --quota-project=QUOTA_PROJECT_ID
```

### Estimate specific projects

Pass space-separated or comma-separated project IDs:

```bash
python3 scc_cost_estimator.py --projects proj-frontend proj-backend
```

### Fast path for large organizations (Posture only)

Posture Management uses organization-level Cloud Asset Inventory queries without
per-project Cloud Monitoring calls:

```bash
python3 scc_cost_estimator.py \
  --organization=123456789012 \
  --quota-project=QUOTA_PROJECT_ID \
  --capabilities posture
```

### Offline forecast (`--manual`)

Estimate monthly costs without making any Google Cloud API calls:

```bash
python3 scc_cost_estimator.py --manual \
  --vms=100 \
  --clusters=2 \
  --buckets=500 \
  --agent-platform-endpoints=5 \
  --agent-platform-reasoning-engines=2 \
  --gce-vcpus=500 \
  --gke-vcpus=100 \
  --cloud-run-vcpus=50 \
  --log-events-millions=20
```

## CLI Flags

### Core flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--organization` | Unset | Numeric Google Cloud organization ID (or `organizations/<ID>`). Mutually exclusive with `--projects`. |
| `--projects` | Unset | Space- or comma-separated target project IDs (or `projects/<ID>`). Mutually exclusive with `--organization`. |
| `--capabilities` | `posture,workload,control-plane` | Space- or comma-separated capabilities to estimate: `posture`, `workload`, `control-plane`, or `all`. |
| `--quota-project` | Auto-detected | Project ID sent in `X-Goog-User-Project`. In `--organization` mode, checks `gcloud` `billing/quota_project` then `project` (pass `--quota-project=PROJECT_ID` if neither is set). In `--projects` mode, defaults to each target project itself. |
| `--lookback-days` | `30` | Cloud Monitoring lookback window in days (`1`-`42`), extrapolated to a 30-day month. |
| `--workers` | `16` | Maximum concurrent worker threads for per-project Cloud Monitoring queries (`>= 1`). |
| `--csv-out` | `scc_cost_estimate.csv` | Output path for the per-project CSV breakdown. Ignored in `--manual` mode. Pass `--csv-out=""` to disable CSV export in live mode. |
| `--manual` | Disabled | Run offline using the manual forecast flags below without calling Google Cloud APIs. |
| `--version` | N/A | Print the script version and last updated date, then exit. |

### Manual forecast flags (used with `--manual`)

All manual flags accept non-negative values (`int` for resource counts, `float`
for vCPUs and log events) and default to `0`.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--vms` | `0` | Active Compute Engine VM instances (excluding GKE node VMs). |
| `--clusters` | `0` | Active GKE clusters. |
| `--buckets` | `0` | Active Cloud Storage buckets. |
| `--cloud-run-services` | `0` | Active Cloud Run services (excluding Cloud Run functions (2nd gen)). |
| `--cloud-functions` | `0` | Active Cloud Run functions (1st gen and 2nd gen). |
| `--app-engine-apps` | `0` | Active App Engine applications. |
| `--agent-platform-endpoints` | `0` | Active Agent Platform endpoints (with deployed models). |
| `--agent-platform-reasoning-engines` | `0` | Active Agent Platform reasoning engines. |
| `--gce-vcpus` | `0.0` | Monthly Compute Engine vCPU-months (excluding GKE node VMs). |
| `--gke-vcpus` | `0.0` | Monthly GKE Standard and Autopilot vCPU-months. |
| `--cloud-run-vcpus` | `0.0` | Monthly Cloud Run and Cloud Run functions (2nd gen) vCPU-months. |
| `--log-events-millions` | `0.0` | Monthly Control Plane billable log events, in millions. |

## Output and Key Limitations

-   **Terminal summary**: Prints a formatted ASCII table showing per-capability
    subtotals, per-runtime Workload Threats subtotals and tier summary, warnings
    for any skipped projects or Cloud Logging sink exclusions, and the projected
    monthly total.
-   **Per-project CSV**: In live mode, writes a per-project breakdown to
    `scc_cost_estimate.csv` by default (configurable via `--csv-out`, or
    disabled with `--csv-out=""`). Columns for unselected, permission-denied, or
    failed capabilities are written as `N/A`, per-project Workload cost rows use
    a blended scope-wide tier rate, and the `Status` column records `OK`,
    `PERMISSION_DENIED (...)`, or `ERROR (Monitoring)`.
-   **Non-binding estimates (list prices only)**: Outputs are non-binding
    planning estimates (not official quotes) based on hardcoded public list
    prices, excluding custom discounts and taxes. Volume tiering for Workload
    Threats is calculated over the scanned scope, whereas actual billing
    aggregates tiers per billing account. Refer to
    [Security Command Center pricing](https://cloud.google.com/security-command-center/pricing)
    for official pricing details.
-   **Point-in-time Posture snapshot**: Posture Management reflects active
    resources present when the script runs; ephemeral resources not active at
    that moment are excluded.
-   **30-day extrapolation**: Workload Threats and Control Plane Threats query
    Cloud Monitoring over `--lookback-days` (`1`-`42`) and extrapolate linearly
    to a 30-day month.
-   **Stored Cloud Logging buckets**: Control Plane Threats relies on
    `logging.googleapis.com/log_entry_count`, which counts logs stored in
    project-level Cloud Logging buckets. Excluded logs, logs exported only to
    non-bucket destinations (including via intercepting organization or folder
    sinks), and foundational log sources (internal VPC flow telemetry analyzed
    when VPC Flow Logs are disabled) are not reflected. Cross-project,
    organization, or folder sinks that route logs into an in-scope project's
    Cloud Logging bucket without local exclusions can shift or double-count
    logs, and ancestor intercepting sinks are not inspected in `--projects`
    mode. Use `--manual --log-events-millions` to model full billable volume.
-   **Large organizations (>500 projects)**: Workload Threats and Control Plane
    Threats query Cloud Monitoring per project, so runtime scales linearly with
    project count. For organizations with more than 500 active projects, the
    script prints a runtime warning and suggests using `--capabilities posture`,
    `--projects`, or `--manual`.

## Running Unit Tests

From this directory, run the standard-library unit test suite:

```bash
python3 -m unittest discover -s . -p "*_test.py" -v
```

## Contributing, Security, and License

This is not an officially supported Google product; see the
[repository disclaimer](https://github.com/GoogleCloudPlatform/security-command-center-tools/blob/main/README.md#disclaimer)
for details.

-   [Contributing](https://github.com/GoogleCloudPlatform/security-command-center-tools/blob/main/CONTRIBUTING.md)
-   [Security Policy](https://github.com/GoogleCloudPlatform/security-command-center-tools/blob/main/SECURITY.md)
-   [Apache License 2.0](https://github.com/GoogleCloudPlatform/security-command-center-tools/blob/main/LICENSE)
