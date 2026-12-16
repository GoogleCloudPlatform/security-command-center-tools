#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Security Command Center Cost Estimator (Environment-Based & Manual Entry).

Standalone, zero-dependency CLI requiring Python 3.9+ and only the Python
standard library so users can run it directly without installing third-party
packages.
"""

from __future__ import annotations

import argparse
import collections
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
import concurrent.futures
import csv
import dataclasses
import datetime
import http.client
import itertools
import json
import math
import re
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

# --- Shared Constants, Auth, HTTP & Cloud Asset / Monitoring Helpers ---

SCRIPT_VERSION = "1.0.0"
LAST_UPDATED = "2026-12-15"
ALL_CAPABILITIES = ("posture", "workload", "control-plane")
RETRYABLE_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
MAX_API_RETRIES = 3
INITIAL_BACKOFF_SECONDS = 1.0
MAX_LOOKBACK_DAYS = 42
_PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.:-]*\Z")
_GCLOUD_QUOTA_PROJECT_SENTINELS = frozenset({
    "(unset)",
    "CURRENT_PROJECT",
    "CURRENT_PROJECT_WITH_FALLBACK",
    "LEGACY",
})
_TOKEN_LOCK = threading.Lock()
# Token refresh state, shared by all api_get() calls and guarded by
# _TOKEN_LOCK. Module-level so callers can keep passing the original token
# string and still pick up a refresh.
# Maps each token handed to api_get() to its latest replacement.
_REFRESHED_TOKENS: dict[str, str] = {}
# Tokens obtained through the ADC fallback; refreshing one stays on ADC.
_PREFER_ADC_TOKENS: set[str] = set()
# Maps tokens whose refresh failed to their formatted 401 error message.
_FAILED_REFRESH_TOKENS: dict[str, str] = {}
_USER_TOKEN_ARGS = ("auth", "print-access-token")
_ADC_TOKEN_ARGS = ("auth", "application-default", "print-access-token")


class AuthenticationError(RuntimeError):
  """A Google Cloud REST API returned HTTP 401 Unauthorized."""


class PermissionDeniedError(RuntimeError):
  """A Google Cloud REST API returned HTTP 403 Permission Denied."""


class QuotaProjectError(RuntimeError):
  """A Google Cloud REST API rejected the configured quota project."""


def _is_global_quota_or_api_403(err: Exception, quota_project: str) -> bool:
  """Returns True if HTTP 403 affects the whole run, not just one project."""
  message = str(err)
  return "ACCESS_TOKEN_SCOPE_INSUFFICIENT" in message or (
      bool(quota_project)
      and ("SERVICE_DISABLED" in message or "USER_PROJECT_DENIED" in message)
  )


def _run_gcloud(*args: str) -> str:
  """Returns stripped stdout from a gcloud CLI command, or empty on failure."""
  try:
    return subprocess.run(
        ["gcloud", *args], capture_output=True, text=True, check=True
    ).stdout.strip()
  except (subprocess.CalledProcessError, OSError):
    return ""


def get_access_token(prefer_adc: bool = False) -> str:
  """Returns an OAuth2 access token from gcloud.

  Args:
    prefer_adc: If True, queries Application Default Credentials before user
      credentials (used when user tokens are rejected by CBA/mTLS policy).

  Raises:
    RuntimeError: If neither user credentials nor Application Default
      Credentials return a token.
  """
  if prefer_adc:
    token = _run_gcloud(*_ADC_TOKEN_ARGS) or _run_gcloud(*_USER_TOKEN_ARGS)
  else:
    token = _run_gcloud(*_USER_TOKEN_ARGS) or _run_gcloud(*_ADC_TOKEN_ARGS)
  if not token:
    raise RuntimeError(
        "Failed to obtain access token from gcloud. Run 'gcloud auth login' or"
        " 'gcloud auth application-default login'."
    )
  return token


def _try_refresh_token(
    initial_token: str,
    current_token: str,
    *,
    prefer_adc: bool = False,
    failure_message: str,
) -> str:
  """Returns a newly refreshed OAuth2 token, or empty string if unchanged."""
  with _TOKEN_LOCK:
    latest_token = _REFRESHED_TOKENS.get(initial_token, initial_token)
    if latest_token != current_token:
      return "" if latest_token in _FAILED_REFRESH_TOKENS else latest_token
    if current_token in _FAILED_REFRESH_TOKENS:
      return ""
    use_adc = prefer_adc or current_token in _PREFER_ADC_TOKENS
    refreshed = ""
    if not use_adc:
      try:
        refreshed = get_access_token()
      except RuntimeError:
        refreshed = ""
    if not refreshed or refreshed == current_token:
      use_adc = True
      try:
        refreshed = get_access_token(prefer_adc=True)
      except RuntimeError:
        refreshed = ""
    if refreshed and refreshed != current_token:
      for old_token, mapped in list(_REFRESHED_TOKENS.items()):
        if mapped == current_token:
          _REFRESHED_TOKENS[old_token] = refreshed
      _REFRESHED_TOKENS[initial_token] = refreshed
      _REFRESHED_TOKENS[current_token] = refreshed
      if use_adc:
        _PREFER_ADC_TOKENS.add(refreshed)
      return refreshed
    _FAILED_REFRESH_TOKENS[current_token] = failure_message
    return ""


def _format_http_error(url: str, code: int, body: str) -> str:
  """Formats an HTTP error message with auth remediation when applicable."""
  if code == 401:
    if "ACCESS_TOKEN_TYPE_UNSUPPORTED" in body:
      return (
          f"HTTP 401 for {url}: Access token was rejected by Certificate-Based"
          " Access / Context-Aware Access policy"
          " (ACCESS_TOKEN_TYPE_UNSUPPORTED). Run 'gcloud auth"
          f" application-default login' and retry. Details: {body}"
      )
    return (
        f"HTTP 401 for {url}: Access token is invalid or expired. Run 'gcloud"
        " auth login' or 'gcloud auth application-default login' and retry."
        f" Details: {body}"
    )
  return f"HTTP {code} for {url}: {body}"


def api_get(url: str, token: str, quota_project: str) -> dict[str, Any]:
  """Performs an authenticated GET request with retry for transient errors.

  Args:
    url: Full HTTPS endpoint URL to query.
    token: Initial OAuth2 bearer access token.
    quota_project: GCP project ID/number for X-Goog-User-Project, or empty
      string to omit the header.

  Returns:
    Parsed JSON response object as a dictionary.

  Raises:
    AuthenticationError: On HTTP 401 when token refresh fails or repeats.
    PermissionDeniedError: Immediately on HTTP 403 responses.
    QuotaProjectError: Immediately on HTTP 400 USER_PROJECT_DENIED when
      quota_project is set.
    RuntimeError: On non-retryable HTTP errors, invalid JSON, or after
      exhausting retries on transient HTTP or network errors.
  """
  with _TOKEN_LOCK:
    current_token = _REFRESHED_TOKENS.get(token, token)
    if cached_error := _FAILED_REFRESH_TOKENS.get(current_token):
      raise AuthenticationError(cached_error)
  attempt = 0
  refreshed_on_401 = False
  while True:
    headers = {
        "Authorization": f"Bearer {current_token}",
        "Content-Type": "application/json",
    }
    if quota_project:
      headers["X-Goog-User-Project"] = quota_project
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
      with urllib.request.urlopen(req, timeout=60) as response:
        raw_body = response.read().decode("utf-8")
      payload = json.loads(raw_body)
      if not isinstance(payload, dict):
        raise RuntimeError(f"Unexpected non-object JSON response from {url}")
      return payload
    except urllib.error.HTTPError as err:
      try:
        body = err.read().decode("utf-8", errors="replace")
      except (http.client.HTTPException, OSError):
        body = str(err)
      finally:
        err.close()
      if err.code == 403:
        raise PermissionDeniedError(f"HTTP 403 for {url}: {body}") from err
      if err.code == 400 and quota_project and "USER_PROJECT_DENIED" in body:
        raise QuotaProjectError(
            f"HTTP 400 for {url}: Quota project '{quota_project}' was rejected"
            " (deleted or invalid; pass --quota-project=PROJECT_ID)."
            f" Details: {body}"
        ) from err
      if err.code == 401:
        formatted_error = _format_http_error(url, err.code, body)
        if not refreshed_on_401:
          refreshed_on_401 = True
          prefer_adc = "ACCESS_TOKEN_TYPE_UNSUPPORTED" in body
          if refreshed := _try_refresh_token(
              token,
              current_token,
              prefer_adc=prefer_adc,
              failure_message=formatted_error,
          ):
            current_token = refreshed
            continue
        else:
          with _TOKEN_LOCK:
            _FAILED_REFRESH_TOKENS.setdefault(current_token, formatted_error)
        raise AuthenticationError(formatted_error) from err
      if err.code in RETRYABLE_HTTP_CODES and attempt < MAX_API_RETRIES:
        time.sleep(INITIAL_BACKOFF_SECONDS * (2**attempt))
        attempt += 1
        continue
      raise RuntimeError(_format_http_error(url, err.code, body)) from err
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
    ) as err:
      if attempt < MAX_API_RETRIES:
        time.sleep(INITIAL_BACKOFF_SECONDS * (2**attempt))
        attempt += 1
        continue
      raise RuntimeError(f"Network error querying {url}: {err}") from err
    except ValueError as err:
      raise RuntimeError(f"Invalid JSON response from {url}: {err}") from err


def _resource_dict(item: Mapping[str, Any]) -> dict[str, Any]:
  """Returns the first versioned resource payload dict from a CAI asset."""
  versioned = item.get("versionedResources")
  if (
      isinstance(versioned, Sequence)
      and not isinstance(versioned, (str, bytes))
      and versioned
      and isinstance(versioned[0], Mapping)
  ):
    resource = versioned[0].get("resource")
    if isinstance(resource, dict):
      return resource
  return {}


def _first_upper_str(*values: Any) -> str:
  """Returns the first non-empty string value normalized to uppercase."""
  for value in values:
    if isinstance(value, str) and value.strip():
      return value.strip().upper()
  return ""


def search_cai_assets(
    scope: str,
    asset_types: Sequence[str],
    read_mask: str,
    token: str,
    quota_project: str,
) -> Iterator[dict[str, Any]]:
  """Streams Cloud Asset Inventory SearchAllResources results for a scope.

  Args:
    scope: CAI parent scope (for example, 'organizations/123' or
      'projects/my-proj').
    asset_types: CAI asset type names to include.
    read_mask: Comma-separated AssetResult field mask.
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty string if unset.

  Yields:
    AssetResult dictionaries streamed page by page across all pages.

  Raises:
    PermissionDeniedError: On HTTP 403, with remediation instructions.
    QuotaProjectError: On HTTP 400 USER_PROJECT_DENIED for the quota project.
  """
  effective_quota = quota_project or (
      scope.removeprefix("projects/") if scope.startswith("projects/") else ""
  )
  page_token = ""
  while True:
    params = [("pageSize", "500"), ("readMask", read_mask)] + [
        ("assetTypes", asset_type) for asset_type in asset_types
    ]
    if page_token:
      params.append(("pageToken", page_token))
    url = (
        f"https://cloudasset.googleapis.com/v1/{scope}:searchAllResources"
        f"?{urllib.parse.urlencode(params)}"
    )
    try:
      payload = api_get(url, token, effective_quota)
    except PermissionDeniedError as err:
      if quota_project:
        quota_hint = (
            f"Cloud Asset API is enabled on quota project '{quota_project}'."
        )
      elif effective_quota:
        quota_hint = (
            f"Cloud Asset API is enabled on quota project '{effective_quota}'"
            " (or pass --quota-project=PROJECT_ID)."
        )
      else:
        quota_hint = (
            "a quota project with Cloud Asset API enabled is configured (pass"
            " --quota-project=PROJECT_ID or run 'gcloud config set project"
            " PROJECT_ID')."
        )
      raise PermissionDeniedError(
          "Permission denied (HTTP 403) querying Cloud Asset Inventory on"
          f" {scope}. Ensure 'roles/cloudasset.viewer' is granted on {scope}"
          f" and {quota_hint}\nDetails: {err}"
      ) from err
    yield from payload.get("results") or ()
    page_token = payload.get("nextPageToken") or ""
    if not page_token:
      return


def discover_org_projects(
    scope: str, token: str, quota_project: str
) -> dict[str, str]:
  """Returns a map of 'projects/{number}' to active 'project_id' in scope.

  Args:
    scope: Organization scope ('organizations/{org_id}').
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty string if unset.

  Returns:
    Mapping from 'projects/{project_number}' to active project ID, falling back
    to the numeric project number if additionalAttributes.projectId is absent.
  """
  items = search_cai_assets(
      scope,
      ["cloudresourcemanager.googleapis.com/Project"],
      "name,project,state,additionalAttributes",
      token,
      quota_project,
  )
  proj_map: dict[str, str] = {}
  for item in items:
    if _first_upper_str(item.get("state")) not in {"", "ACTIVE"}:
      continue
    raw_name = item.get("name") or ""
    raw_project = item.get("project") or ""
    raw_tail = raw_name.rsplit("/", 1)[-1] or raw_project.removeprefix(
        "projects/"
    )
    proj_ref = raw_project or (f"projects/{raw_tail}" if raw_tail else "")
    attrs = item.get("additionalAttributes")
    attr_proj_id = ""
    if isinstance(attrs, Mapping) and isinstance(attrs.get("projectId"), str):
      candidate = attrs["projectId"].strip()
      if _PROJECT_ID_RE.fullmatch(candidate):
        attr_proj_id = candidate
    proj_id = attr_proj_id or raw_tail
    if proj_ref and _PROJECT_ID_RE.fullmatch(proj_id):
      proj_map[proj_ref] = proj_id
  return proj_map


def _resolve_active_project_id(
    item: Mapping[str, Any],
    proj_num_to_id: Mapping[str, str],
    cai_scope: str,
    active_proj_ids: Collection[str] = (),
) -> str | None:
  """Returns active project_id for item, or None if project is inactive."""
  if cai_scope.startswith("projects/"):
    return cai_scope.removeprefix("projects/")
  proj_ref = item.get("project") or ""
  if mapped_id := proj_num_to_id.get(proj_ref):
    return mapped_id
  raw_id = proj_ref.removeprefix("projects/")
  valid_ids = active_proj_ids or proj_num_to_id.values()
  return raw_id if raw_id and raw_id in valid_ids else None


@dataclasses.dataclass(frozen=True)
class _MonitoringWindow:
  """Scoped Cloud Monitoring query context for a single project and window.

  Attributes:
    project_id: Target GCP project ID or numeric project number.
    lookback_days: Historical telemetry lookback window in days.
    start_str: RFC 3339 UTC start timestamp for Cloud Monitoring queries.
    end_str: RFC 3339 UTC end timestamp for Cloud Monitoring queries.
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty to use project_id.
  """

  project_id: str
  lookback_days: int
  start_str: str
  end_str: str
  token: str
  quota_project: str

  def query(
      self,
      metric_filter: str,
      aligner: str = "ALIGN_MEAN",
      period: str = "86400s",
      group_by: str = "",
      secondary_aligner: str = "",
      secondary_period: str = "",
  ) -> list[dict[str, Any]]:
    """Pages through Cloud Monitoring projects.timeSeries.list."""
    series: list[dict[str, Any]] = []
    page_token = ""
    while True:
      params = [
          ("filter", metric_filter),
          ("interval.startTime", self.start_str),
          ("interval.endTime", self.end_str),
          ("aggregation.alignmentPeriod", period),
          ("aggregation.perSeriesAligner", aligner),
          ("aggregation.crossSeriesReducer", "REDUCE_SUM"),
      ]
      if group_by:
        params.append(("aggregation.groupByFields", group_by))
      if secondary_period:
        params.append(
            ("secondaryAggregation.alignmentPeriod", secondary_period)
        )
      if secondary_aligner:
        params.append(
            ("secondaryAggregation.perSeriesAligner", secondary_aligner)
        )
      if page_token:
        params.append(("pageToken", page_token))
      url = (
          f"https://monitoring.googleapis.com/v3/projects/{self.project_id}"
          f"/timeSeries?{urllib.parse.urlencode(params)}"
      )
      payload = api_get(url, self.token, self.quota_project or self.project_id)
      series.extend(payload.get("timeSeries") or [])
      page_token = payload.get("nextPageToken") or ""
      if not page_token:
        return series


def _sum_ts(series: Sequence[Mapping[str, Any]]) -> float:
  """Sums all point values across a sequence of Cloud Monitoring TimeSeries."""
  points = itertools.chain.from_iterable(
      ts.get("points") or [] for ts in series
  )
  total = 0.0
  for pt in points:
    val = pt.get("value") or {}
    total += float(val.get("doubleValue", val.get("int64Value", 0.0)))
  return total


# --- Capability 1: Posture Management ---

POSTURE_RATE_PER_ARU = 3.75

# (report label, manual flag name, CAI asset type, assets per ARU)
POSTURE_CATEGORIES = (
    ("Compute Engine VMs", "vms", "compute.googleapis.com/Instance", 1),
    ("GKE Clusters", "clusters", "container.googleapis.com/Cluster", 1),
    ("Cloud Storage Buckets", "buckets", "storage.googleapis.com/Bucket", 100),
    (
        "Cloud Run Services",
        "cloud-run-services",
        "run.googleapis.com/Service",
        10,
    ),
    (
        "Cloud Functions",
        "cloud-functions",
        "cloudfunctions.googleapis.com/Function",
        50,
    ),
    (
        "App Engine Applications",
        "app-engine-apps",
        "appengine.googleapis.com/Application",
        10,
    ),
    (
        "Agent Platform Endpoints",
        "agent-platform-endpoints",
        "aiplatform.googleapis.com/Endpoint",
        1,
    ),
    (
        "Agent Platform Reasoning Engines",
        "agent-platform-reasoning-engines",
        "aiplatform.googleapis.com/ReasoningEngine",
        1,
    ),
)
_INSTANCE_ASSET_TYPE = "compute.googleapis.com/Instance"
_GKE_NODE_LABEL = "goog-gke-node"
POSTURE_ASSET_TYPES = tuple(
    asset_type for _, _, asset_type, _ in POSTURE_CATEGORIES
)
POSTURE_LABELED_ASSET_TYPES = (_INSTANCE_ASSET_TYPE,)
POSTURE_DETAILED_ASSET_TYPES = (
    "run.googleapis.com/Service",
    "aiplatform.googleapis.com/Endpoint",
)
POSTURE_LIGHTWEIGHT_ASSET_TYPES = tuple(
    asset_type
    for asset_type in POSTURE_ASSET_TYPES
    if asset_type not in POSTURE_DETAILED_ASSET_TYPES
    and asset_type not in POSTURE_LABELED_ASSET_TYPES
)
_CAI_LIGHTWEIGHT_READ_MASK = "name,assetType,project,state"
_CAI_LABELED_READ_MASK = "name,assetType,project,state,labels"
_CAI_DETAILED_READ_MASK = (
    "name,assetType,project,displayName,labels,state,versionedResources"
)

ACTIVE_STATUS_RULES = {
    "compute.googleapis.com/Instance": frozenset({"RUNNING", "PENDING_STOP"}),
    "container.googleapis.com/Cluster": frozenset({
        "RUNNING",
        "RECONCILING",
        "DEGRADED",
        "PROVISIONING",
        "STOPPING",
    }),
    "cloudfunctions.googleapis.com/Function": frozenset({"ACTIVE"}),
    "appengine.googleapis.com/Application": frozenset({"SERVING"}),
}


def _is_gke_node_instance(
    item: Mapping[str, Any], resource: Mapping[str, Any]
) -> bool:
  """Returns True when a Compute Engine instance carries the GKE node label."""
  return any(
      isinstance(labels, Mapping) and _GKE_NODE_LABEL in labels
      for labels in (item.get("labels"), resource.get("labels"))
  )


def _is_cloudfunctions_backed_run_service(
    item: Mapping[str, Any], resource: Mapping[str, Any]
) -> bool:
  """Returns True when a Cloud Run service backs a 2nd Gen Cloud Function."""
  metadata = resource.get("metadata")
  label_maps = (
      metadata.get("labels") if isinstance(metadata, Mapping) else None,
      resource.get("labels"),
      item.get("labels"),
  )
  return any(
      isinstance(labels, Mapping)
      and _first_upper_str(labels.get("goog-managed-by")) == "CLOUDFUNCTIONS"
      for labels in label_maps
  )


def _has_positive_traffic(entries: Any) -> bool:
  """Returns True if a Cloud Run traffic list has an entry with percent > 0."""
  if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
    return False
  for entry in entries:
    if not isinstance(entry, Mapping):
      continue
    percent = entry.get("percent")
    if (
        isinstance(percent, (int, float))
        and not isinstance(percent, bool)
        and percent > 0
    ):
      return True
  return False


def _is_active_cloud_run_service(
    item: Mapping[str, Any], resource: Mapping[str, Any]
) -> bool:
  """Returns True when a Cloud Run service is active and not CF-backed."""
  if _is_cloudfunctions_backed_run_service(item, resource):
    return False
  status_obj = resource.get("status")
  if isinstance(status_obj, Mapping) and _has_positive_traffic(
      status_obj.get("traffic")
  ):
    return True
  return _has_positive_traffic(resource.get("trafficStatuses"))


def is_active_posture_asset(item: Mapping[str, Any]) -> bool:
  """Returns True when a CAI asset matches SCC Posture active-state rules.

  Args:
    item: Cloud Asset Inventory AssetResult dictionary.
  """
  asset_type = item.get("assetType") or ""
  state = _first_upper_str(item.get("state"))
  resource = _resource_dict(item)

  if asset_type == _INSTANCE_ASSET_TYPE and _is_gke_node_instance(
      item, resource
  ):
    return False

  if allowed := ACTIVE_STATUS_RULES.get(asset_type):
    return (
        _first_upper_str(
            resource.get("status"),
            resource.get("state"),
            resource.get("servingStatus"),
            state,
        )
        in allowed
    )

  if asset_type == "run.googleapis.com/Service":
    return _is_active_cloud_run_service(item, resource)

  if asset_type == "aiplatform.googleapis.com/Endpoint":
    models = resource.get("deployedModels")
    return (
        state not in {"DELETED", "FAILED"}
        and isinstance(models, list)
        and bool(models)
    )

  if asset_type in {
      "storage.googleapis.com/Bucket",
      "aiplatform.googleapis.com/ReasoningEngine",
  }:
    return state not in {"DELETED", "FAILED"}

  return False


def posture_aru(counts: Mapping[str, int]) -> float:
  """Returns normalized Posture Management Active Resource Units (ARUs)."""
  return sum(
      counts.get(asset_type, 0) / divisor
      for _, _, asset_type, divisor in POSTURE_CATEGORIES
  )


_CLUSTER_ASSET_TYPE = "container.googleapis.com/Cluster"
_POSTURE_NON_CLUSTER_LIGHTWEIGHT_ASSET_TYPES = tuple(
    asset_type
    for asset_type in POSTURE_LIGHTWEIGHT_ASSET_TYPES
    if asset_type != _CLUSTER_ASSET_TYPE
)
_POSTURE_AND_CLUSTER_DETAILED_ASSET_TYPES = (
    *POSTURE_DETAILED_ASSET_TYPES,
    _CLUSTER_ASSET_TYPE,
)


def _cai_posture_workload_queries(
    capabilities: Collection[str],
) -> tuple[tuple[tuple[str, ...], str], ...]:
  """Returns (asset_types, read_mask) CAI queries for selected capabilities."""
  want_posture = "posture" in capabilities
  want_workload = "workload" in capabilities
  if want_posture and want_workload:
    return (
        (
            _POSTURE_NON_CLUSTER_LIGHTWEIGHT_ASSET_TYPES,
            _CAI_LIGHTWEIGHT_READ_MASK,
        ),
        (POSTURE_LABELED_ASSET_TYPES, _CAI_LABELED_READ_MASK),
        (_POSTURE_AND_CLUSTER_DETAILED_ASSET_TYPES, _CAI_DETAILED_READ_MASK),
    )
  if want_posture:
    return (
        (POSTURE_LIGHTWEIGHT_ASSET_TYPES, _CAI_LIGHTWEIGHT_READ_MASK),
        (POSTURE_LABELED_ASSET_TYPES, _CAI_LABELED_READ_MASK),
        (POSTURE_DETAILED_ASSET_TYPES, _CAI_DETAILED_READ_MASK),
    )
  if want_workload:
    return (((_CLUSTER_ASSET_TYPE,), _CAI_DETAILED_READ_MASK),)
  return ()


def _collect_cai_posture_and_autopilot(
    cai_scopes: Sequence[str],
    proj_num_to_id: Mapping[str, str],
    capabilities: Collection[str],
    token: str,
    quota_project: str,
) -> tuple[
    dict[str, int], dict[str, dict[str, int]], dict[str, set[str]], list[str]
]:
  """Returns Posture counts, Autopilot clusters, and 403-denied projects.

  A scope that returns HTTP 403 is skipped and its partial counts and Autopilot
  cluster entries are dropped.

  Args:
    cai_scopes: CAI scopes to query ('organizations/{id}' or 'projects/{id}').
    proj_num_to_id: Map of 'projects/{number}' to active project ID (empty in
      --projects mode).
    capabilities: Selected SCC capabilities to estimate.
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty string if unset.

  Raises:
    PermissionDeniedError: If the 403 is a disabled-API or quota-project error,
      if there is only one scope, or if every scope is denied.
    QuotaProjectError: On HTTP 400 USER_PROJECT_DENIED for the quota project.
  """
  totals: dict[str, int] = collections.defaultdict(int)
  by_proj: dict[str, dict[str, int]] = collections.defaultdict(
      lambda: collections.defaultdict(int)
  )
  autopilot: dict[str, set[str]] = collections.defaultdict(set)
  queries = _cai_posture_workload_queries(capabilities)
  if not queries:
    return totals, by_proj, autopilot, []

  active_proj_ids = frozenset(proj_num_to_id.values())
  denied_projects: set[str] = set()
  denied_scopes = 0
  first_permission_error: PermissionDeniedError | None = None
  for cai_scope in cai_scopes:
    scope_totals: dict[str, int] = collections.defaultdict(int)
    scope_by_proj: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: collections.defaultdict(int)
    )
    scope_autopilot: dict[str, set[str]] = collections.defaultdict(set)
    try:
      for asset_types, read_mask in queries:
        for item in search_cai_assets(
            cai_scope, asset_types, read_mask, token, quota_project
        ):
          proj_id = _resolve_active_project_id(
              item, proj_num_to_id, cai_scope, active_proj_ids
          )
          if proj_id is None:
            continue
          asset_type = item.get("assetType") or ""
          if (
              "workload" in capabilities
              and asset_type == _CLUSTER_ASSET_TYPE
              and _first_upper_str(item.get("state")) != "DELETED"
          ):
            resource = _resource_dict(item)
            if bool((resource.get("autopilot") or {}).get("enabled")):
              if cluster_name := (
                  item.get("displayName")
                  or resource.get("name")
                  or (item.get("name") or "").rsplit("/", 1)[-1]
              ):
                scope_autopilot[proj_id].add(cluster_name)
          if "posture" in capabilities and is_active_posture_asset(item):
            scope_totals[asset_type] += 1
            scope_by_proj[proj_id][asset_type] += 1
    except PermissionDeniedError as err:
      if (
          _is_global_quota_or_api_403(err, quota_project)
          or len(cai_scopes) == 1
      ):
        raise
      denied_scopes += 1
      denied_projects.add(cai_scope.removeprefix("projects/"))
      if first_permission_error is None:
        first_permission_error = err
      print(
          "WARNING: Permission denied (HTTP 403) querying CAI for"
          f" '{cai_scope}'. Skipping CAI assets for this scope.",
          file=sys.stderr,
      )
      continue
    for asset_type, count in scope_totals.items():
      totals[asset_type] += count
    for proj_id, proj_counts in scope_by_proj.items():
      for asset_type, count in proj_counts.items():
        by_proj[proj_id][asset_type] += count
    for proj_id, clusters in scope_autopilot.items():
      autopilot[proj_id].update(clusters)
  if first_permission_error is not None and denied_scopes == len(cai_scopes):
    raise first_permission_error
  return totals, by_proj, autopilot, sorted(denied_projects)


# --- Capability 2: Workload Threats ---

_WORKLOAD_PRIMARY_PERIOD = "300s"
_WORKLOAD_BUCKETS_PER_HOUR = 12.0
_WORKLOAD_SECONDARY_PERIOD = "86400s"
# Exclude App Engine flexible environment VMs (aef-*), which emit gce_instance
# reserved_cores metrics but are not billed under Workload Threats.
_VM_RESERVED_CORES_FILTER = (
    'metric.type="compute.googleapis.com/instance/cpu/reserved_cores" AND'
    ' resource.type="gce_instance" AND'
    ' NOT metric.labels.instance_name=starts_with("aef-")'
)
_GKE_CLUSTER_LABEL_FIELD = 'metadata.user_labels."goog-k8s-cluster-name"'
# Stay well below Cloud Monitoring's 100-value one_of() limit and URL bounds.
_WORKLOAD_CLUSTER_FILTER_BATCH_SIZE = 50
# Cloud Monitoring's one_of() rejects boolean-like string literals.
_MONITORING_BOOLEAN_LITERALS = frozenset(
    {"true", "t", "yes", "y", "1", "false", "f", "no", "n", "0"}
)

# (tier label, tier vCPU width, USD per vCPU-month)
WORKLOAD_TIERS = (
    ("Tier 1 (First 500 vCPUs @ $1.50/vCPU):", 500.0, 1.50),
    ("Tier 2 (Next 4,500 vCPUs @ $0.75/vCPU):", 4500.0, 0.75),
    ("Tier 3 (Over 5,000 vCPUs @ $0.25/vCPU):", float("inf"), 0.25),
)


def _monitoring_string_literal(value: str) -> str:
  """Returns value quoted and escaped as a Cloud Monitoring filter literal."""
  escaped = value.replace("\\", "\\\\").replace('"', '\\"')
  return f'"{escaped}"'


def _gke_cluster_name_filters(cluster_names: Collection[str]) -> Sequence[str]:
  """Returns Cloud Monitoring filter clauses matching GKE cluster names."""
  exact_names: list[str] = []
  batchable_names: list[str] = []
  for name in sorted({name for name in cluster_names if name}):
    if name.lower() in _MONITORING_BOOLEAN_LITERALS:
      exact_names.append(name)
    else:
      batchable_names.append(name)
  filters = [
      f"{_GKE_CLUSTER_LABEL_FIELD}={_monitoring_string_literal(name)}"
      for name in exact_names
  ]
  for start in range(
      0, len(batchable_names), _WORKLOAD_CLUSTER_FILTER_BATCH_SIZE
  ):
    batch = batchable_names[start : start + _WORKLOAD_CLUSTER_FILTER_BATCH_SIZE]
    literals = [_monitoring_string_literal(name) for name in batch]
    if len(literals) == 1:
      filters.append(f"{_GKE_CLUSTER_LABEL_FIELD}={literals[0]}")
    else:
      filters.append(
          f"{_GKE_CLUSTER_LABEL_FIELD}=one_of({', '.join(literals)})"
      )
  return filters


def _query_workload_vm_hours(
    window: _MonitoringWindow, extra_filter: str = ""
) -> float:
  """Returns total VM vCPU-hours for a reserved_cores Monitoring query."""
  metric_filter = _VM_RESERVED_CORES_FILTER
  if extra_filter:
    metric_filter = f"{_VM_RESERVED_CORES_FILTER} AND {extra_filter}"
  return (
      _sum_ts(
          window.query(
              metric_filter,
              period=_WORKLOAD_PRIMARY_PERIOD,
              secondary_aligner="ALIGN_SUM",
              secondary_period=_WORKLOAD_SECONDARY_PERIOD,
          )
      )
      / _WORKLOAD_BUCKETS_PER_HOUR
  )


def _k8s_container_cluster_name(ts: Mapping[str, Any]) -> str:
  """Returns the cluster_name resource label from a k8s_container series."""
  labels = (ts.get("resource") or {}).get("labels") or {}
  return labels.get("cluster_name") or ""


def _collect_workload_vcpus(
    window: _MonitoringWindow, autopilot_clusters: Collection[str]
) -> tuple[float, float, float]:
  """Returns average monthly (gce_vcpus, gke_vcpus, crun_vcpus) for project."""
  hours = window.lookback_days * 24
  total_vm_hrs = _query_workload_vm_hours(window)
  # Filter rather than group_by metadata.user_labels: Cloud Monitoring's
  # groupByFields on user_labels combined with secondaryAggregation drops daily
  # buckets when GKE nodes rotate or scale mid-day, leaking GKE vCPUs into GCE.
  gke_vm_hrs = 0.0
  if total_vm_hrs > 0:
    gke_vm_hrs = _query_workload_vm_hours(
        window,
        f'{_GKE_CLUSTER_LABEL_FIELD}=monitoring.regex.full_match(".+")',
    )
  gce_hrs = max(0.0, total_vm_hrs - gke_vm_hrs)

  ap_cluster_set = frozenset(name for name in autopilot_clusters if name)
  gke_ap_node_hrs = 0.0
  if ap_cluster_set and gke_vm_hrs > 0:
    for cluster_filter in _gke_cluster_name_filters(ap_cluster_set):
      gke_ap_node_hrs += _query_workload_vm_hours(window, cluster_filter)
  gke_std_hrs = max(0.0, gke_vm_hrs - gke_ap_node_hrs)

  gke_ap_hrs = 0.0
  if ap_cluster_set:
    ap_ts = window.query(
        'metric.type="kubernetes.io/container/cpu/request_cores" AND'
        ' resource.type="k8s_container" AND'
        ' resource.label.namespace_name!="kube-system" AND'
        ' NOT resource.label.namespace_name=starts_with("gke-")',
        period=_WORKLOAD_PRIMARY_PERIOD,
        group_by="resource.label.cluster_name",
        secondary_aligner="ALIGN_SUM",
        secondary_period=_WORKLOAD_SECONDARY_PERIOD,
    )
    gke_ap_hrs = (
        _sum_ts([
            ts
            for ts in ap_ts
            if _k8s_container_cluster_name(ts) in ap_cluster_set
        ])
        / _WORKLOAD_BUCKETS_PER_HOUR
    )

  crun_ts = window.query(
      'metric.type="run.googleapis.com/container/cpu/allocation_time"',
      aligner="ALIGN_SUM",
  )
  return (
      gce_hrs / hours,
      (gke_std_hrs + gke_ap_hrs) / hours,
      (_sum_ts(crun_ts) / 3600.0) / hours,
  )


def calculate_sku_tiers(vcpus: float) -> list[tuple[float, float]]:
  """Returns [(tier_vcpus, tier_cost), ...] across the 3 graduated tiers."""
  rem, out = max(vcpus, 0.0), []
  for _, width, rate in WORKLOAD_TIERS:
    used = min(rem, width)
    out.append((used, used * rate))
    rem -= used
  return out


def _blended_sku_rate(vcpus: float) -> float:
  """Returns the effective blended per-vCPU rate for CSV cost attribution."""
  if vcpus > 0:
    return sum(cost for _, cost in calculate_sku_tiers(vcpus)) / vcpus
  return 1.50


# --- Capability 3: Control Plane Threats (Event Threat Detection) ---

CONTROL_PLANE_RATE_PER_MILLION = 0.50
LOG_SINK_ASSET_TYPE = "logging.googleapis.com/LogSink"
_LOG_SINK_READ_MASK = "name,project,displayName,versionedResources"
_REASONING_ENGINE_RESOURCE = "aiplatform.googleapis.com/ReasoningEngine"
_REQUIRED_AUDIT_LOG_IDS = frozenset({
    "cloudaudit.googleapis.com/activity",
    "externalaudit.googleapis.com/activity",
    "cloudaudit.googleapis.com/system_event",
    "externalaudit.googleapis.com/system_event",
    "cloudaudit.googleapis.com/access_transparency",
    "externalaudit.googleapis.com/access_transparency",
})
_AND_SPLIT_RE = re.compile(r"\bAND\b")
_NOT_PREFIX_RE = re.compile(r"^NOT\s+(.*)$", re.DOTALL)
_LOG_ID_CALL_RE = re.compile(
    r"^LOG_ID\(\s*([\"'])([^\"']+)\1\s*\)\Z", re.IGNORECASE
)
_SINK_WARNING_FOOTER = (
    "Cloud Monitoring's logging.googleapis.com/log_entry_count only counts"
    " logs stored in Cloud Logging buckets, so excluded Cloud Audit Logs"
    " (such as Data Access) and non-required Control Plane Threats logs"
    " routed to non-bucket export sinks may be undercounted (Admin Activity"
    " and System Event logs in _Required are unaffected; non-audit logs"
    " dropped by all sinks are not billed). Project-routed or intercepting"
    " sinks can also shift or double-count logs when the destination project"
    " is in scope. Use --manual --log-events-millions with total monthly"
    " billable log events (stored plus excluded audit logs and externally"
    " exported logs) to model full volume."
)

# (report label, internal stream key)
STREAM_LABELS = (
    ("Admin Activity Audit Logs", "admin_activity"),
    ("System Event Audit Logs", "system_event"),
    ("Data Access Audit Logs", "data_access"),
    ("VPC Flow Logs (VPC-FL)", "vpc_flows"),
    ("Cloud NAT Logs", "nat_flows"),
    ("VPC Firewall Logs", "firewall"),
    ("DNS Query Logs", "dns_queries"),
    ("Cloud IDS Logs", "cloud_ids"),
    ("HTTP Load Balancer Request Logs", "load_balancer"),
    ("OS / Linux System Logs (Syslog)", "syslogs"),
    ("Cloud SQL & AlloyDB Engine Logs", "database_logs"),
    ("Agent Runtime Logs", "agent_engine"),
)

LOG_TO_STREAM = {
    "cloudaudit.googleapis.com/activity": "admin_activity",
    "cloudaudit.googleapis.com/system_event": "system_event",
    "cloudaudit.googleapis.com/data_access": "data_access",
    "compute.googleapis.com/vpc_flows": "vpc_flows",
    "networkmanagement.googleapis.com/vpc_flows": "vpc_flows",
    "compute.googleapis.com/nat_flows": "nat_flows",
    "compute.googleapis.com/firewall": "firewall",
    "dns.googleapis.com/dns_queries": "dns_queries",
    "ids.googleapis.com/threat": "cloud_ids",
    "ids.googleapis.com/traffic": "cloud_ids",
    "syslog": "syslogs",
    "authlog": "syslogs",
    "securelog": "syslogs",
    "cloudsql.googleapis.com/mysql.err": "database_logs",
    "cloudsql.googleapis.com/postgres.log": "database_logs",
    "cloudsql.googleapis.com/postgres-audit.log": "database_logs",
    "alloydb.googleapis.com/postgres.log": "database_logs",
}

RESOURCE_SCOPED_LOG_TO_STREAM = {
    ("requests", "http_load_balancer"): "load_balancer",
    (
        "aiplatform.googleapis.com/reasoning_engine_stdout",
        _REASONING_ENGINE_RESOURCE,
    ): "agent_engine",
    (
        "aiplatform.googleapis.com/reasoning_engine_stderr",
        _REASONING_ENGINE_RESOURCE,
    ): "agent_engine",
}

ALL_CONTROL_PLANE_LOGS = tuple(
    dict.fromkeys([
        *LOG_TO_STREAM,
        *(log_name for log_name, _ in RESOURCE_SCOPED_LOG_TO_STREAM),
    ])
)


def _collect_control_plane_logs(window: _MonitoringWindow) -> dict[str, int]:
  """Returns 30-day extrapolated Control Plane Threats log counts by stream."""
  effective_days = min(window.lookback_days, MAX_LOOKBACK_DAYS)
  query_window = window
  if effective_days < window.lookback_days:
    end_dt = datetime.datetime.strptime(
        window.end_str, "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=datetime.timezone.utc)
    start_str = (end_dt - datetime.timedelta(days=effective_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    query_window = dataclasses.replace(
        window, lookback_days=effective_days, start_str=start_str
    )
  clauses = " OR ".join(
      f'metric.labels.log="{log_name}"' for log_name in ALL_CONTROL_PLANE_LOGS
  )
  log_ts = query_window.query(
      f'metric.type="logging.googleapis.com/log_entry_count" AND ({clauses})',
      aligner="ALIGN_SUM",
      period=f"{effective_days * 86400}s",
      group_by="metric.labels.log",
  )
  raw_counts = {key: 0.0 for _, key in STREAM_LABELS}
  for ts in log_ts:
    log_name = ((ts.get("metric") or {}).get("labels") or {}).get("log") or ""
    resource_type = (ts.get("resource") or {}).get("type") or ""
    stream = LOG_TO_STREAM.get(log_name) or RESOURCE_SCOPED_LOG_TO_STREAM.get(
        (log_name, resource_type)
    )
    if stream:
      raw_counts[stream] += _sum_ts([ts])
  scale = 30.0 / effective_days
  return {key: int(round(raw_counts[key] * scale)) for _, key in STREAM_LABELS}


def _strip_outer_parens(expression: str) -> str:
  """Strips balanced outer parentheses surrounding the entire expression."""
  text = expression.strip()
  while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
    depth = 0
    quote: str | None = None
    wraps_all = True
    for index, char in enumerate(text):
      if quote is not None:
        if char == quote:
          quote = None
        continue
      if char in ("'", '"'):
        quote = char
      elif char == "(":
        depth += 1
      elif char == ")":
        depth -= 1
        if depth == 0 and index < len(text) - 1:
          wraps_all = False
          break
    if not wraps_all or depth != 0 or quote is not None:
      break
    text = text[1:-1].strip()
  return text


def _is_default_sink_filter(raw_filter: str) -> bool:
  """Returns True when a _Default sink filter only excludes _Required logs."""
  stripped = raw_filter.strip()
  if not stripped:
    return True
  expression = _strip_outer_parens(stripped)
  for clause in _AND_SPLIT_RE.split(expression):
    normalized_clause = _strip_outer_parens(clause)
    not_match = _NOT_PREFIX_RE.match(normalized_clause)
    if not not_match:
      return False
    inner = _strip_outer_parens(not_match.group(1))
    log_id_match = _LOG_ID_CALL_RE.fullmatch(inner)
    if not log_id_match:
      return False
    if log_id_match.group(2).lower() not in _REQUIRED_AUDIT_LOG_IDS:
      return False
  return True


def _sink_scope_label(
    item: Mapping[str, Any],
    proj_num_to_id: Mapping[str, str],
    cai_scope: str,
    active_project_ids: Collection[str],
) -> str | None:
  """Returns parent scope label for a LogSink, or None if project inactive."""
  trimmed = (item.get("name") or "").removeprefix("//logging.googleapis.com/")
  parent = trimmed.split("/sinks/", 1)[0] if "/sinks/" in trimmed else ""
  if parent.startswith(("organizations/", "folders/")):
    return parent
  if cai_scope.startswith("projects/"):
    return cai_scope
  org_scoped = cai_scope.startswith("organizations/") or bool(proj_num_to_id)
  project_ref = item.get("project") or (
      parent if parent.startswith("projects/") else ""
  )
  if project_ref:
    if org_scoped:
      project_id = _resolve_active_project_id(
          {"project": project_ref},
          proj_num_to_id,
          cai_scope,
          active_project_ids,
      )
      return f"projects/{project_id}" if project_id else None
    return project_ref
  return parent or cai_scope or "unknown"


def _default_sink_reasons(resource: Mapping[str, Any]) -> Sequence[str]:
  """Returns warning reasons for a project _Default LogSink resource."""
  if resource.get("disabled"):
    return ["sink disabled"]
  reasons: list[str] = []
  destination = str(resource.get("destination") or "").strip()
  if destination and not destination.startswith("logging.googleapis.com/"):
    reasons.append("non-bucket destination")
  elif destination and "/buckets/" not in destination:
    reasons.append("project-routed destination")
  raw_exclusions = resource.get("exclusions")
  exclusions: Sequence[Any] = ()
  if isinstance(raw_exclusions, Sequence) and not isinstance(
      raw_exclusions, (str, bytes)
  ):
    exclusions = raw_exclusions
  active_names = [
      str(exclusion.get("name") or "unnamed")
      for exclusion in exclusions
      if isinstance(exclusion, Mapping) and not exclusion.get("disabled")
  ]
  if active_names:
    reasons.append(f"active exclusions: {', '.join(active_names)}")
  if not _is_default_sink_filter(str(resource.get("filter") or "")):
    reasons.append("custom filter")
  return reasons


def _sink_finding_reason(
    scope_prefix: str, sink_name: str, resource: Mapping[str, Any]
) -> str:
  """Returns the finding reason for a LogSink, or empty if non-impacting."""
  if not scope_prefix.startswith("projects/"):
    if (
        resource.get("includeChildren")
        and resource.get("interceptChildren")
        and not resource.get("disabled")
    ):
      return "intercepts child project logs"
    return ""
  if sink_name == "_Default" and (reasons := _default_sink_reasons(resource)):
    return "; ".join(reasons)
  return ""


def extract_sink_exclusion_findings(
    items: Iterable[Mapping[str, Any]],
    proj_num_to_id: Mapping[str, str],
    cai_scope: str = "",
) -> Sequence[str]:
  """Returns sorted findings for LogSinks that reduce stored project logs.

  Args:
    items: CAI items for logging.googleapis.com/LogSink resources.
    proj_num_to_id: Map of 'projects/{number}' to active project ID.
    cai_scope: CAI scope queried ('organizations/{id}' or 'projects/{id}').

  Returns:
    Sorted sequence of unique sink finding strings for impacted LogSinks.
  """
  findings: set[str] = set()
  active_project_ids = frozenset(proj_num_to_id.values())
  for item in items:
    resource = _resource_dict(item)
    sink_name = (
        resource.get("name")
        or item.get("displayName")
        or (item.get("name") or "").rsplit("/", 1)[-1]
    )
    if not sink_name or sink_name == "_Required":
      continue
    scope_prefix = _sink_scope_label(
        item, proj_num_to_id, cai_scope, active_project_ids
    )
    if scope_prefix is None:
      continue
    if reason := _sink_finding_reason(scope_prefix, sink_name, resource):
      findings.add(f"{scope_prefix}/sinks/{sink_name} [{reason}]")
  return tuple(sorted(findings))


def format_sink_exclusion_warning(
    sink_findings: Sequence[str], indent: str = "  "
) -> str:
  """Returns a warning for LogSinks that may reduce stored project logs.

  Args:
    sink_findings: Sink finding strings from extract_sink_exclusion_findings().
    indent: Leading indentation applied to each output line.

  Returns:
    Formatted multi-line warning string, or empty string if no findings.
  """
  if not sink_findings:
    return ""
  wrapper = textwrap.TextWrapper(
      width=90,
      initial_indent=indent,
      subsequent_indent=indent,
      break_on_hyphens=False,
  )
  header = wrapper.fill(
      f"WARNING: Cloud Asset Inventory shows {len(sink_findings)} Cloud"
      " Logging sink(s) that may reduce stored project logs (disabled,"
      " filtered, excluded, or redirected _Default sinks, or intercepting"
      " org/folder sinks):"
  )
  bullets = [f"{indent}  - {finding}" for finding in sink_findings[:5]]
  if len(sink_findings) > 5:
    bullets.append(f"{indent}  - ... and {len(sink_findings) - 5} more")
  return "\n".join([header, *bullets, wrapper.fill(_SINK_WARNING_FOOTER)])


def _format_skipped_sink_scopes_warning(skipped_scopes: Sequence[str]) -> str:
  """Returns a warning when the CAI LogSink exclusion check was skipped."""
  if not skipped_scopes:
    return ""
  preview = ", ".join(skipped_scopes[:5])
  if len(skipped_scopes) > 5:
    preview += f", ... and {len(skipped_scopes) - 5} more"
  return (
      "  WARNING: Cloud Logging sink exclusion check was skipped for"
      f" {len(skipped_scopes)} scope(s) due to Cloud Asset Inventory errors"
      f" ({preview}); sink exclusions or redirects could not be verified."
  )


def _warn_sink_query_error(scope: str, err: RuntimeError) -> None:
  """Prints a stderr warning when querying CAI LogSinks fails."""
  if isinstance(err, PermissionDeniedError):
    print(
        "WARNING: Permission denied (HTTP 403) querying LogSinks in CAI for"
        f" '{scope}'. Skipping sink exclusion check. Details: {err}",
        file=sys.stderr,
    )
    return
  print(
      f"WARNING: Failed to check LogSinks in CAI for '{scope}': {err}",
      file=sys.stderr,
  )


def find_cai_sink_exclusions(
    cai_scopes: Sequence[str],
    proj_num_to_id: Mapping[str, str],
    token: str,
    quota_project: str,
) -> tuple[Sequence[str], Sequence[str]]:
  """Queries CAI for LogSinks and returns finding strings and skipped scopes.

  Args:
    cai_scopes: CAI scopes ('organizations/{id}' or 'projects/{id}').
    proj_num_to_id: Map of 'projects/{number}' to active project ID.
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty string if unset.

  Returns:
    Tuple of (findings, skipped_scopes) sorted sequences of unique strings.

  Raises:
    AuthenticationError: On HTTP 401 when token refresh fails or repeats.
  """
  findings: set[str] = set()
  skipped_scopes: set[str] = set()
  asset_types = (LOG_SINK_ASSET_TYPE,)
  for index, scope in enumerate(cai_scopes):
    try:
      items = search_cai_assets(
          scope, asset_types, _LOG_SINK_READ_MASK, token, quota_project
      )
      findings.update(
          extract_sink_exclusion_findings(items, proj_num_to_id, scope)
      )
    except AuthenticationError:
      raise
    except PermissionDeniedError as err:
      _warn_sink_query_error(scope, err)
      if _is_global_quota_or_api_403(err, quota_project):
        skipped_scopes.update(cai_scopes[index:])
        break
      skipped_scopes.add(scope)
    except RuntimeError as err:
      _warn_sink_query_error(scope, err)
      if isinstance(err, QuotaProjectError) and quota_project:
        skipped_scopes.update(cai_scopes[index:])
        break
      skipped_scopes.add(scope)
  return tuple(sorted(findings)), tuple(sorted(skipped_scopes))


# --- Project Telemetry Coordinator, Reporting, CSV Export & CLI ---


def _format_monitoring_permission_error(
    project_id: str, quota_project: str, err: Exception
) -> PermissionDeniedError:
  """Returns a formatted Cloud Monitoring HTTP 403 error with remediation."""
  quota_suffix = (
      "" if quota_project else " (or pass --quota-project=PROJECT_ID)"
  )
  return PermissionDeniedError(
      "Permission denied (HTTP 403) querying Cloud Monitoring on"
      f" projects/{project_id}. Ensure 'roles/monitoring.viewer' is granted"
      " and Cloud Monitoring API is enabled on quota project"
      f" '{quota_project or project_id}'{quota_suffix}.\nDetails: {err}"
  )


def collect_project_telemetry(
    project_id: str,
    autopilot_clusters: Collection[str],
    lookback_days: int,
    token: str,
    quota_project: str,
    capabilities: Collection[str],
) -> dict[str, Any]:
  """Queries Workload Threats and Control Plane Threats metrics for project.

  Args:
    project_id: Target GCP project ID or numeric project number.
    autopilot_clusters: GKE Autopilot cluster names discovered for project_id.
    lookback_days: Historical telemetry lookback window in days.
    token: OAuth2 bearer access token.
    quota_project: Quota project ID/number, or empty to use project_id.
    capabilities: Selected SCC capabilities to estimate.

  Returns:
    Telemetry dictionary with vCPU totals, log counts, and error flags.

  Raises:
    AuthenticationError: On HTTP 401 when token refresh fails or repeats.
    PermissionDeniedError: On HTTP 403 querying Cloud Monitoring.
    QuotaProjectError: On HTTP 400 USER_PROJECT_DENIED when quota_project is
      set.
  """
  now = datetime.datetime.now(datetime.timezone.utc)
  window = _MonitoringWindow(
      project_id=project_id,
      lookback_days=lookback_days,
      start_str=(now - datetime.timedelta(days=lookback_days)).strftime(
          "%Y-%m-%dT%H:%M:%SZ"
      ),
      end_str=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
      token=token,
      quota_project=quota_project,
  )
  gce_vcpus = gke_vcpus = crun_vcpus = 0.0
  logs = {key: 0 for _, key in STREAM_LABELS}
  monitoring_error = False
  monitoring_error_detail = ""
  try:
    if "workload" in capabilities:
      gce_vcpus, gke_vcpus, crun_vcpus = _collect_workload_vcpus(
          window, autopilot_clusters
      )
    if "control-plane" in capabilities:
      logs = _collect_control_plane_logs(window)
  except AuthenticationError:
    raise
  except PermissionDeniedError as err:
    raise _format_monitoring_permission_error(
        project_id, quota_project, err
    ) from err
  except RuntimeError as err:
    if isinstance(err, QuotaProjectError) and quota_project:
      raise
    gce_vcpus = gke_vcpus = crun_vcpus = 0.0
    logs = {key: 0 for _, key in STREAM_LABELS}
    monitoring_error = True
    monitoring_error_detail = str(err)
    print(
        "WARNING: Failed to query Cloud Monitoring for project"
        f" '{project_id}': {err}",
        file=sys.stderr,
    )
  return {
      "project_id": project_id,
      "gce_vcpus": gce_vcpus,
      "gke_vcpus": gke_vcpus,
      "crun_vcpus": crun_vcpus,
      "logs": logs,
      "permission_denied": False,
      "monitoring_error": monitoring_error,
      "monitoring_error_detail": monitoring_error_detail,
  }


def _print_posture_section(
    posture_counts: Mapping[str, int],
    capabilities: Collection[str],
    rule: str,
) -> float:
  """Prints Section 1 (Posture Management) and returns its estimated cost."""
  if "posture" not in capabilities:
    print(
        "\n1. POSTURE MANAGEMENT ESTIMATE: Skipped (not selected in"
        " --capabilities)"
    )
    return 0.0

  total_units = total_cost = 0.0
  print(
      f"\n1. POSTURE MANAGEMENT ESTIMATE (${POSTURE_RATE_PER_ARU:.2f} per"
      f" normalized active resource unit / month)\n{rule}\n "
      f" {'Resource Type':<42} {'Raw Count':>10} {'Ratio':>8} {'Units':>10}"
      f" {'Est. Cost':>12}\n{rule}"
  )
  for label, _, asset_type, divisor in POSTURE_CATEGORIES:
    raw = posture_counts.get(asset_type, 0)
    units = raw / divisor
    cost = units * POSTURE_RATE_PER_ARU
    total_units += units
    total_cost += cost
    print(
        f"  {label:<42} {raw:>10,d} {f'{divisor}:1':>8} {units:>10,.2f}"
        f" ${cost:>11,.2f}"
    )
  print(
      f"{rule}\n  {'SUBTOTAL (Posture Management):':<62}"
      f" {total_units:>10,.2f} ${total_cost:>11,.2f}"
  )
  return total_cost


def _format_skipped_projects_warning(
    capability_label: str,
    skipped_projects: Sequence[str],
    reason: str = "HTTP 403 Permission Denied",
    detail: str = "totals are partial estimates.",
) -> str:
  """Returns a partial-estimate warning for skipped or failed projects."""
  if not skipped_projects:
    return ""
  preview = ", ".join(skipped_projects[:5])
  if len(skipped_projects) > 5:
    preview += f", ... and {len(skipped_projects) - 5} more"
  return (
      f"  WARNING: {len(skipped_projects)} project(s) skipped for"
      f" {capability_label} due to {reason} ({preview}); {detail}"
  )


def _print_workload_section(
    gce_vcpus: float,
    gke_vcpus: float,
    crun_vcpus: float,
    capabilities: Collection[str],
    rule: str,
) -> float:
  """Prints Section 2 (Workload Threats) and returns its estimated cost."""
  if "workload" not in capabilities:
    print(
        "\n2. WORKLOAD THREATS ESTIMATE: Skipped (not selected in"
        " --capabilities)"
    )
    return 0.0

  total_cost = 0.0
  skus = [
      ("GCE VMs:", gce_vcpus, calculate_sku_tiers(gce_vcpus)),
      (
          "GKE Standard & Autopilot:",
          gke_vcpus,
          calculate_sku_tiers(gke_vcpus),
      ),
      (
          "Cloud Run & 2nd Gen Functions:",
          crun_vcpus,
          calculate_sku_tiers(crun_vcpus),
      ),
  ]
  total_vcpus = gce_vcpus + gke_vcpus + crun_vcpus
  print(
      "\n2. WORKLOAD THREATS ESTIMATE (Tiered per workload type per"
      f" vCPU-Month)\n{rule}\n  Total Estimated Billed vCPU-Months:"
      f" {total_vcpus:,.2f} vCPUs"
  )
  for label, vcpus, tiers in skus:
    cost = sum(tier_cost for _, tier_cost in tiers)
    total_cost += cost
    print(f"    - {label:<41}{vcpus:>10,.2f} vCPU-months   ${cost:>11,.2f}")
  print("  Tier Schedule (applied independently to GCE, GKE, and Cloud Run):")
  for i, (tier_label, _, _) in enumerate(WORKLOAD_TIERS):
    t_vcpus = sum(tiers[i][0] for _, _, tiers in skus)
    t_cost = sum(tiers[i][1] for _, _, tiers in skus)
    print(
        f"    - {tier_label:<46}{t_vcpus:>10,.2f} vCPUs  -->  ${t_cost:>10,.2f}"
    )
  print(
      f"{rule}\n  {'SUBTOTAL (Workload Threats):':<62} {total_vcpus:>10,.2f}"
      f" ${total_cost:>11,.2f}"
  )
  return total_cost


def _print_control_plane_section(
    log_counts: Mapping[str, int],
    capabilities: Collection[str],
    is_manual_logs: bool,
    sink_findings: Sequence[str],
    rule: str,
) -> float:
  """Prints Section 3 (Control Plane Threats) and returns its estimated cost."""
  if "control-plane" not in capabilities:
    print(
        "\n3. CONTROL PLANE THREATS ESTIMATE: Skipped (not selected in"
        " --capabilities)"
    )
    return 0.0

  total_events = 0
  total_cost = 0.0
  print(
      "\n3. CONTROL PLANE THREATS ESTIMATE"
      f" (${CONTROL_PLANE_RATE_PER_MILLION:.2f} per 1,000,000 events)\n{rule}\n"
      f"  {'Event Stream':<42} {'Event Count':>15} {'Million Units':>14}"
      f" {'Est. Cost':>12}\n{rule}"
  )
  streams = (
      (("Forecasted Log Events (Manual)", "manual_total"),)
      if is_manual_logs
      else STREAM_LABELS
  )
  for label, key in streams:
    event_count = log_counts.get(key, 0)
    millions = event_count / 1_000_000.0
    cost = millions * CONTROL_PLANE_RATE_PER_MILLION
    total_events += event_count
    total_cost += cost
    print(
        f"  {label:<42} {event_count:>15,d} {millions:>14,.2f} ${cost:>11,.2f}"
    )
  total_millions = total_events / 1_000_000.0
  print(
      f"{rule}\n  {'SUBTOTAL (Control Plane Threats):':<62}"
      f" {f'{total_millions:,.2f}M':>10} ${total_cost:>11,.2f}"
  )
  if sink_warning := format_sink_exclusion_warning(sink_findings):
    print(sink_warning)
  return total_cost


def print_report(
    scope_label: str,
    lookback_label: str,
    posture_counts: Mapping[str, int],
    gce_vcpus: float,
    gke_vcpus: float,
    crun_vcpus: float,
    log_counts: Mapping[str, int],
    capabilities: Collection[str],
    sink_findings: Sequence[str] = (),
    skipped_sink_scopes: Sequence[str] = (),
    project_scoped: bool = False,
    skipped_posture_projects: Sequence[str] = (),
    skipped_monitoring_projects: Sequence[str] = (),
    error_monitoring_projects: Sequence[str] = (),
    skipped_workload_cai_projects: Sequence[str] = (),
) -> None:
  """Prints the formatted Security Command Center cost summary to stdout."""
  banner, rule = "=" * 90, "-" * 90
  skipped_all = (
      frozenset(skipped_posture_projects)
      | frozenset(skipped_monitoring_projects)
      | frozenset(error_monitoring_projects)
      | frozenset(skipped_workload_cai_projects)
  )
  scope_display = (
      f"{scope_label} ({len(skipped_all)} skipped)"
      if skipped_all
      else scope_label
  )
  print(
      f"{banner}\n        GOOGLE CLOUD PLATFORM-NATIVE SECURITY COST ESTIMATE"
      f" (v{SCRIPT_VERSION}, {LAST_UPDATED})\n  Scope: {scope_display} |"
      f" Lookback Period: {lookback_label}\n{banner}"
  )
  total_posture_cost = _print_posture_section(
      posture_counts, capabilities, rule
  )
  total_workload_cost = _print_workload_section(
      gce_vcpus, gke_vcpus, crun_vcpus, capabilities, rule
  )
  is_manual_logs = "manual_total" in log_counts
  total_control_plane_cost = _print_control_plane_section(
      log_counts, capabilities, is_manual_logs, sink_findings, rule
  )
  grand_total = (
      total_posture_cost + total_workload_cost + total_control_plane_cost
  )
  control_plane_note = ""
  if "control-plane" in capabilities and not is_manual_logs:
    control_plane_note = (
        "\n  Control Plane counts stored Cloud Logging entries; cross-project"
        " bucket sinks without local exclusions count in both projects.\n"
        "  Foundational log sources (internal VPC flow telemetry used for Bad"
        " IP detection when VPC Flow Logs are disabled) are not reflected in"
        " Cloud Logging metrics."
    )
    if project_scoped:
      control_plane_note += (
          "\n  In --projects mode, ancestor organization/folder intercepting"
          " LogSinks cannot be inspected."
      )
  monitoring_caps = [
      label
      for cap, label in (
          ("workload", "Workload"),
          ("control-plane", "Control Plane"),
      )
      if cap in capabilities
  ]
  monitoring_label = (
      f"Cloud Monitoring ({', '.join(monitoring_caps)})"
      if monitoring_caps
      else "Cloud Monitoring"
  )
  sink_check_warning = (
      _format_skipped_sink_scopes_warning(skipped_sink_scopes)
      if "control-plane" in capabilities and not is_manual_logs
      else ""
  )
  # Projects whose Cloud Monitoring queries failed have their workload metrics
  # omitted rather than priced by node vCPUs, so exclude them from the terminal
  # Autopilot node-vCPU fallback warning (CSV still records Workload CAI).
  monitoring_failed = set(skipped_monitoring_projects) | set(
      error_monitoring_projects
  )
  workload_cai_only_skipped = [
      proj
      for proj in skipped_workload_cai_projects
      if proj not in monitoring_failed
  ]
  warnings = [
      warning
      for warning in (
          _format_skipped_projects_warning(
              "Posture Management", skipped_posture_projects
          ),
          _format_skipped_projects_warning(
              "GKE Autopilot discovery (CAI)",
              workload_cai_only_skipped,
              detail="Autopilot clusters may be priced by node vCPUs.",
          ),
          _format_skipped_projects_warning(
              monitoring_label, skipped_monitoring_projects
          ),
          _format_skipped_projects_warning(
              monitoring_label,
              error_monitoring_projects,
              reason="API/network errors",
          ),
          sink_check_warning,
      )
      if warning
  ]
  warning_block = "\n" + "\n".join(warnings) if warnings else ""
  print(
      f"{banner}\n  {'TOTAL ESTIMATED MONTHLY COST:':<62}"
      f" ${grand_total:>11,.2f} / month\n  Note: Public list prices before"
      " custom discounts. Posture reflects current active"
      f" assets.{control_plane_note}{warning_block}\n{banner}"
  )


def _csv_status(
    posture_denied: bool,
    monitoring_denied: bool,
    monitoring_error: bool = False,
    workload_cai_denied: bool = False,
) -> str:
  """Returns the CSV Status cell value for a project row."""
  statuses: list[str] = []
  denied_parts: list[str] = []
  if posture_denied:
    denied_parts.append("Posture")
  if workload_cai_denied:
    denied_parts.append("Workload CAI")
  if monitoring_denied:
    denied_parts.append("Monitoring")
  if denied_parts:
    statuses.append(f"PERMISSION_DENIED ({', '.join(denied_parts)})")
  if monitoring_error:
    statuses.append("ERROR (Monitoring)")
  return "; ".join(statuses) if statuses else "OK"


def _write_csv_breakdown(
    csv_out: str,
    target_projects: Sequence[str],
    per_project_posture: Mapping[str, Mapping[str, int]],
    telemetry_by_proj: Mapping[str, Mapping[str, Any]],
    total_gce: float,
    total_gke: float,
    total_crun: float,
    capabilities: Collection[str],
    denied_posture_projects: Collection[str] = (),
    denied_monitoring_projects: Collection[str] = (),
    error_monitoring_projects: Collection[str] = (),
    denied_workload_cai_projects: Collection[str] = (),
) -> None:
  """Writes the per-project cost breakdown CSV file."""
  want_posture = "posture" in capabilities
  want_workload = "workload" in capabilities
  want_control_plane = "control-plane" in capabilities
  want_monitoring = want_workload or want_control_plane
  denied_posture_set = frozenset(denied_posture_projects)
  denied_monitoring_set = frozenset(denied_monitoring_projects)
  error_monitoring_set = frozenset(error_monitoring_projects)
  denied_workload_cai_set = frozenset(denied_workload_cai_projects)
  gce_r, gke_r, crun_r = (
      _blended_sku_rate(total_gce),
      _blended_sku_rate(total_gke),
      _blended_sku_rate(total_crun),
  )
  headers = [
      "Project ID",
      "Posture Units",
      "Posture Cost ($)",
      "Workload GCE vCPUs",
      "Workload GKE vCPUs",
      "Workload Cloud Run vCPUs",
      "Workload Cost ($)",
      "Control Plane Events (M)",
      "Control Plane Cost ($)",
      "Total Estimated Monthly Cost ($)",
      "Status",
  ]
  with open(csv_out, "w", newline="", encoding="utf-8") as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(headers)
    for proj_id in target_projects:
      row = telemetry_by_proj.get(proj_id, {})
      posture_denied = want_posture and proj_id in denied_posture_set
      workload_cai_denied = want_workload and proj_id in denied_workload_cai_set
      monitoring_denied = want_monitoring and (
          proj_id in denied_monitoring_set or bool(row.get("permission_denied"))
      )
      monitoring_error = want_monitoring and (
          proj_id in error_monitoring_set or bool(row.get("monitoring_error"))
      )
      monitoring_incomplete = monitoring_denied or monitoring_error
      if not want_posture or posture_denied:
        posture_cost = 0.0
        posture_cells = ["N/A", "N/A"]
      else:
        posture_units = posture_aru(per_project_posture.get(proj_id, {}))
        posture_cost = posture_units * POSTURE_RATE_PER_ARU
        posture_cells = [f"{posture_units:.2f}", f"{posture_cost:.2f}"]
      if not want_workload or monitoring_incomplete:
        workload_cost = 0.0
        workload_cells = ["N/A", "N/A", "N/A", "N/A"]
      else:
        gce_vcpus, gke_vcpus, crun_vcpus = (
            row.get("gce_vcpus", 0.0),
            row.get("gke_vcpus", 0.0),
            row.get("crun_vcpus", 0.0),
        )
        workload_cost = (
            gce_vcpus * gce_r + gke_vcpus * gke_r + crun_vcpus * crun_r
        )
        workload_cells = [
            f"{gce_vcpus:.2f}",
            f"{gke_vcpus:.2f}",
            f"{crun_vcpus:.2f}",
            f"{workload_cost:.2f}",
        ]
      if not want_control_plane or monitoring_incomplete:
        control_plane_cost = 0.0
        control_plane_cells = ["N/A", "N/A"]
      else:
        events_millions = sum(row.get("logs", {}).values()) / 1_000_000.0
        control_plane_cost = events_millions * CONTROL_PLANE_RATE_PER_MILLION
        control_plane_cells = [
            f"{events_millions:.2f}",
            f"{control_plane_cost:.2f}",
        ]
      total_cell = (
          "N/A"
          if posture_denied or monitoring_incomplete
          else f"{posture_cost + workload_cost + control_plane_cost:.2f}"
      )
      writer.writerow([
          proj_id,
          *posture_cells,
          *workload_cells,
          *control_plane_cells,
          total_cell,
          _csv_status(
              posture_denied,
              monitoring_denied,
              monitoring_error=monitoring_error,
              workload_cai_denied=workload_cai_denied,
          ),
      ])
  print(f"\nExported per-project breakdown to: {csv_out}")


@dataclasses.dataclass(frozen=True)
class _CliConfig:
  """Validated CLI configuration for an estimation run.

  Attributes:
    manual: True when running in manual forecast mode without GCP API calls.
    capabilities: Selected SCC capabilities to estimate.
    posture_counts: Manual active asset counts keyed by CAI asset type.
    gce_vcpus: Manual monthly GCE VM vCPU forecast.
    gke_vcpus: Manual monthly GKE vCPU forecast.
    cloud_run_vcpus: Manual monthly Cloud Run vCPU forecast.
    log_events_millions: Manual monthly Control Plane log events in millions.
    org_scope: Normalized 'organizations/{id}' scope, or empty in project mode.
    target_projects: Normalized project IDs when --projects is specified.
    quota_project_arg: Explicit --quota-project ID, or empty if omitted.
    lookback_days: Historical Cloud Monitoring lookback window in days.
    workers: Maximum concurrent Cloud Monitoring worker threads.
    csv_out: Destination CSV path, or empty string when CSV export is disabled.
  """

  manual: bool
  capabilities: frozenset[str]
  posture_counts: dict[str, int]
  gce_vcpus: float
  gke_vcpus: float
  cloud_run_vcpus: float
  log_events_millions: float
  org_scope: str
  target_projects: tuple[str, ...]
  quota_project_arg: str
  lookback_days: int
  workers: int
  csv_out: str


def _build_arg_parser() -> argparse.ArgumentParser:
  """Returns the command-line ArgumentParser for scc_cost_estimator."""
  parser = argparse.ArgumentParser(
      description="Security Command Center Cost Estimator"
  )
  parser.add_argument(
      "--version",
      action="version",
      version=f"%(prog)s {SCRIPT_VERSION} (last updated {LAST_UPDATED})",
  )
  parser.add_argument("--organization", default=None, help="Target GCP org ID")
  parser.add_argument(
      "--projects", nargs="*", default=None, help="Target project IDs"
  )
  parser.add_argument(
      "--capabilities",
      nargs="*",
      default=list(ALL_CAPABILITIES),
      help=f"Capabilities to estimate: {', '.join(ALL_CAPABILITIES)}",
  )
  parser.add_argument("--quota-project", default=None, help="Quota project ID")
  parser.add_argument(
      "--lookback-days",
      type=int,
      default=30,
      help=f"Lookback days (1-{MAX_LOOKBACK_DAYS}, default: 30)",
  )
  parser.add_argument(
      "--workers", type=int, default=16, help="Max worker threads"
  )
  parser.add_argument(
      "--csv-out", default="scc_cost_estimate.csv", help="CSV path"
  )
  parser.add_argument("--manual", action="store_true", help="Manual entry mode")
  for label, flag, _, _ in POSTURE_CATEGORIES:
    parser.add_argument(
        f"--{flag}",
        type=int,
        default=0,
        help=f"Manual count of active {label}",
    )
  for flag, desc in (
      ("gce-vcpus", "GCE vCPU-months"),
      ("gke-vcpus", "GKE vCPU-months"),
      ("cloud-run-vcpus", "Cloud Run vCPU-months"),
      ("log-events-millions", "Control Plane log events (millions)"),
  ):
    parser.add_argument(
        f"--{flag}", type=float, default=0.0, help=f"Manual {desc}"
    )
  return parser


def _split_csv_tokens(raw_values: Sequence[str] | None) -> list[str]:
  """Splits space- and comma-separated CLI flag values without dropping ''.

  Args:
    raw_values: Raw flag strings from argparse, or None when omitted.

  Returns:
    Stripped token strings, or an empty list when raw_values is None or empty.
  """
  if not raw_values:
    return []
  return [tok.strip() for tok in ",".join(raw_values).split(",")]


def _parse_target_scope(
    parser: argparse.ArgumentParser,
    raw_organization: str | None,
    raw_projects: Sequence[str] | None,
) -> tuple[str, tuple[str, ...]]:
  """Validates and normalizes --organization and --projects flags.

  Args:
    parser: ArgumentParser used to report validation errors.
    raw_organization: Raw --organization value, or None when not specified.
    raw_projects: Raw --projects token sequence, or None when not specified.

  Returns:
    Tuple of (org_scope, target_projects), where the unused scope is empty.
  """
  has_org = raw_organization is not None
  has_projects = raw_projects is not None
  if not has_org and not has_projects:
    parser.error("Must specify --organization, --projects, or --manual.")
  if has_org and has_projects:
    parser.error("Specify either --organization or --projects, not both.")
  if raw_organization is not None:
    org_input = raw_organization.strip()
    org_id = org_input.removeprefix("organizations/")
    if not (org_id and org_id.isascii() and org_id.isdigit()):
      parser.error(
          f"Invalid --organization '{raw_organization}'; expected numeric"
          " organization ID."
      )
    return f"organizations/{org_id}", ()
  proj_tokens = _split_csv_tokens(raw_projects)
  if not proj_tokens or any(not tok for tok in proj_tokens):
    parser.error("Invalid empty project ID in --projects.")
  projects: list[str] = []
  for token in proj_tokens:
    proj_id = token.removeprefix("projects/")
    if not _PROJECT_ID_RE.fullmatch(proj_id):
      parser.error(f"Invalid project ID '{token}' in --projects.")
    projects.append(proj_id)
  return "", tuple(dict.fromkeys(projects))


def _parse_cli_args(argv: Sequence[str] | None) -> _CliConfig:
  """Parses and validates CLI flags into a _CliConfig instance.

  Args:
    argv: Command-line arguments to parse, or None to read sys.argv[1:].

  Returns:
    Validated _CliConfig for the requested execution mode.
  """
  parser = _build_arg_parser()
  args = parser.parse_args(argv)
  if not 1 <= args.lookback_days <= MAX_LOOKBACK_DAYS:
    parser.error(
        f"--lookback-days must be between 1 and {MAX_LOOKBACK_DAYS}"
        " (Cloud Monitoring retains full-resolution and Cloud Run metrics"
        f" for {MAX_LOOKBACK_DAYS} days)."
    )
  if args.workers < 1:
    parser.error("--workers must be at least 1.")

  cap_tokens = [
      tok.lower().replace("_", "-")
      for tok in _split_csv_tokens(args.capabilities)
  ]
  raw_caps = set(cap_tokens)
  valid_caps = set(ALL_CAPABILITIES) | {"all"}
  if not cap_tokens or "" in raw_caps or (raw_caps - valid_caps):
    parser.error(
        f"Invalid --capabilities. Choose from: {', '.join(ALL_CAPABILITIES)}"
    )
  capabilities = frozenset(ALL_CAPABILITIES if "all" in raw_caps else raw_caps)

  arg_values = vars(args)
  posture_counts = {
      asset_type: arg_values[flag.replace("-", "_")]
      for _, flag, asset_type, _ in POSTURE_CATEGORIES
  }
  if args.manual:
    if any(count < 0 for count in posture_counts.values()) or any(
        not math.isfinite(metric) or metric < 0
        for metric in (
            args.gce_vcpus,
            args.gke_vcpus,
            args.cloud_run_vcpus,
            args.log_events_millions,
        )
    ):
      parser.error("Manual input values must be finite and non-negative.")
    return _CliConfig(
        manual=True,
        capabilities=capabilities,
        posture_counts=posture_counts,
        gce_vcpus=args.gce_vcpus,
        gke_vcpus=args.gke_vcpus,
        cloud_run_vcpus=args.cloud_run_vcpus,
        log_events_millions=args.log_events_millions,
        org_scope="",
        target_projects=(),
        quota_project_arg="",
        lookback_days=args.lookback_days,
        workers=args.workers,
        csv_out="",
    )

  quota_project_arg = ""
  if args.quota_project is not None:
    raw_quota = args.quota_project.strip()
    quota_project_arg = raw_quota.removeprefix("projects/")
    if not _PROJECT_ID_RE.fullmatch(quota_project_arg):
      parser.error(f"Invalid --quota-project '{args.quota_project}'.")

  org_scope, target_projects = _parse_target_scope(
      parser, args.organization, args.projects
  )
  return _CliConfig(
      manual=False,
      capabilities=capabilities,
      posture_counts=posture_counts,
      gce_vcpus=0.0,
      gke_vcpus=0.0,
      cloud_run_vcpus=0.0,
      log_events_millions=0.0,
      org_scope=org_scope,
      target_projects=target_projects,
      quota_project_arg=quota_project_arg,
      lookback_days=args.lookback_days,
      workers=args.workers,
      csv_out=args.csv_out,
  )


def _resolve_quota_project(
    quota_project_arg: str, target_projects: Sequence[str]
) -> str:
  """Returns shared quota project from --quota-project or gcloud (org mode).

  Args:
    quota_project_arg: Explicit --quota-project ID, or empty if omitted.
    target_projects: Target project IDs in --projects mode, or empty in org
      mode.

  Returns:
    Shared quota project ID (preferring gcloud billing/quota_project over
    core/project in --organization mode), or empty string when each project
    scope should use itself as quota project (in --projects mode) or when
    gcloud has no valid default project (in --organization mode).
  """
  if quota_project_arg:
    return quota_project_arg
  if target_projects:
    return ""
  for config_property in ("billing/quota_project", "project"):
    configured = _run_gcloud(
        "config", "get-value", config_property
    ).removeprefix("projects/")
    if (
        configured not in _GCLOUD_QUOTA_PROJECT_SENTINELS
        and _PROJECT_ID_RE.fullmatch(configured)
    ):
      return configured
  return ""


def _print_progress(done: int, total: int) -> None:
  """Prints an inline stderr progress counter for Cloud Monitoring queries."""
  if done < 0:
    print("", file=sys.stderr, flush=True)
    return
  print(
      f"\rQuerying Cloud Monitoring: {done:,d}/{total:,d} projects...",
      end="",
      file=sys.stderr,
      flush=True,
  )


def _collect_monitoring_for_project(
    project_id: str,
    autopilot_clusters: Collection[str],
    lookback_days: int,
    token: str,
    quota_project: str,
    capabilities: Collection[str],
    single_project: bool,
) -> tuple[dict[str, Any], PermissionDeniedError | None]:
  """Returns (telemetry_row, permission_error); error is None on success."""
  try:
    return (
        collect_project_telemetry(
            project_id,
            autopilot_clusters,
            lookback_days,
            token,
            quota_project,
            capabilities,
        ),
        None,
    )
  except PermissionDeniedError as err:
    if single_project or _is_global_quota_or_api_403(err, quota_project):
      raise
    print(
        "WARNING: Permission denied (HTTP 403) querying Cloud Monitoring for"
        f" project '{project_id}'. Skipping Monitoring metrics.",
        file=sys.stderr,
    )
    return (
        {
            "project_id": project_id,
            "gce_vcpus": 0.0,
            "gke_vcpus": 0.0,
            "crun_vcpus": 0.0,
            "logs": {key: 0 for _, key in STREAM_LABELS},
            "permission_denied": True,
            "monitoring_error": False,
            "monitoring_error_detail": "",
        },
        err,
    )


def _collect_monitoring_rows(
    target_projects: Sequence[str],
    scope_label: str,
    autopilot_clusters: Mapping[str, Collection[str]],
    lookback_days: int,
    workers: int,
    token: str,
    quota_project: str,
    capabilities: Collection[str],
) -> list[dict[str, Any]]:
  """Queries Cloud Monitoring across all target projects in parallel."""
  if (
      "workload" not in capabilities and "control-plane" not in capabilities
  ) or not target_projects:
    return []
  total_projs = len(target_projects)
  if total_projs > 500:
    sec_per_proj = 1.14 if "control-plane" in capabilities else 0.22
    est_mins = max(1, round((total_projs * sec_per_proj) / 60))
    print(
        f"WARNING: Discovered {total_projs:,d} active projects in"
        f" {scope_label} (~{est_mins} min to query Cloud Monitoring). Use"
        " --capabilities posture, --projects, or --manual for faster runs.\n",
        file=sys.stderr,
    )

  _print_progress(0, total_projs)
  rows: list[dict[str, Any]] = []
  errors_by_proj: dict[str, PermissionDeniedError] = {}
  try:
    if total_projs == 1:
      row, _ = _collect_monitoring_for_project(
          target_projects[0],
          autopilot_clusters.get(target_projects[0], ()),
          lookback_days,
          token,
          quota_project,
          capabilities,
          single_project=True,
      )
      rows.append(row)
      _print_progress(1, total_projs)
    else:
      with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                _collect_monitoring_for_project,
                proj_id,
                autopilot_clusters.get(proj_id, ()),
                lookback_days,
                token,
                quota_project,
                capabilities,
                False,
            )
            for proj_id in target_projects
        ]
        try:
          for done, future in enumerate(
              concurrent.futures.as_completed(futures), start=1
          ):
            row, err = future.result()
            rows.append(row)
            if err is not None:
              errors_by_proj[row["project_id"]] = err
            _print_progress(done, total_projs)
        except BaseException:
          for pending in futures:
            pending.cancel()
          raise
  finally:
    _print_progress(-1, total_projs)

  denied_projects = sorted(
      row["project_id"] for row in rows if row.get("permission_denied")
  )
  failed_projects = sorted(
      row["project_id"] for row in rows if row.get("monitoring_error")
  )
  if rows and all(row.get("permission_denied") for row in rows):
    for proj_id in target_projects:
      if err := errors_by_proj.get(proj_id):
        raise err
    raise PermissionDeniedError(
        "Permission denied (HTTP 403) querying Cloud Monitoring for all"
        f" {total_projs} project(s)."
    )
  if rows and all(
      row.get("permission_denied") or row.get("monitoring_error")
      for row in rows
  ):
    rows_by_proj = {row["project_id"]: row for row in rows}
    detail = next(
        (
            rows_by_proj[proj_id].get("monitoring_error_detail")
            for proj_id in target_projects
            if proj_id in rows_by_proj
            and rows_by_proj[proj_id].get("monitoring_error_detail")
        ),
        "",
    )
    suffix = f" First error: {detail}" if detail else ""
    raise RuntimeError(
        f"Failed to query Cloud Monitoring for all {total_projs}"
        f" project(s).{suffix}"
    )
  if denied_projects:
    print(
        f"WARNING: {len(denied_projects)} project(s) failed Cloud Monitoring"
        " queries (HTTP 403); Workload and Control Plane estimates for those"
        " projects are omitted from totals and marked N/A in CSV.",
        file=sys.stderr,
    )
  if failed_projects:
    print(
        f"WARNING: {len(failed_projects)} project(s) failed Cloud Monitoring"
        " queries due to API/network errors; Workload and Control Plane"
        " estimates for those projects are omitted from totals and marked N/A"
        " in CSV.",
        file=sys.stderr,
    )
  return rows


def _run_live_estimate(config: _CliConfig) -> None:
  """Queries GCP APIs and writes Posture, Workload, and Control Plane costs."""
  with _TOKEN_LOCK:
    _REFRESHED_TOKENS.clear()
    _PREFER_ADC_TOKENS.clear()
    _FAILED_REFRESH_TOKENS.clear()
  token = get_access_token()
  quota_project = _resolve_quota_project(
      config.quota_project_arg, config.target_projects
  )

  if config.org_scope:
    scope_label = config.org_scope
    cai_scopes = [config.org_scope]
    proj_num_to_id = discover_org_projects(
        config.org_scope, token, quota_project
    )
    target_projects = sorted(set(proj_num_to_id.values()))
  else:
    target_projects = list(config.target_projects)
    preview = ", ".join(target_projects[:3]) + (
        "..." if len(target_projects) > 3 else ""
    )
    scope_label = (
        f"projects/{target_projects[0]}"
        if len(target_projects) == 1
        else f"{len(target_projects)} projects ({preview})"
    )
    proj_num_to_id = {}
    cai_scopes = [f"projects/{proj_id}" for proj_id in target_projects]

  (
      posture_counts_total,
      per_project_posture,
      autopilot_clusters,
      denied_cai_projects,
  ) = _collect_cai_posture_and_autopilot(
      cai_scopes, proj_num_to_id, config.capabilities, token, quota_project
  )
  denied_posture_projects = (
      denied_cai_projects if "posture" in config.capabilities else []
  )
  denied_workload_cai_projects = (
      denied_cai_projects if "workload" in config.capabilities else []
  )

  sink_findings: Sequence[str] = ()
  skipped_sink_scopes: Sequence[str] = ()
  if "control-plane" in config.capabilities and target_projects:
    denied_cai_set = frozenset(denied_cai_projects)
    sink_cai_scopes = [
        scope
        for scope in cai_scopes
        if scope.removeprefix("projects/") not in denied_cai_set
    ]
    sink_findings, failed_sink_scopes = find_cai_sink_exclusions(
        sink_cai_scopes,
        proj_num_to_id,
        token,
        quota_project,
    )
    skipped_sink_scopes = tuple(
        sorted(
            set(failed_sink_scopes)
            | {f"projects/{project}" for project in denied_cai_projects}
        )
    )
    if sink_findings:
      print(
          format_sink_exclusion_warning(sink_findings, indent=""),
          file=sys.stderr,
      )

  rows = _collect_monitoring_rows(
      target_projects,
      scope_label,
      autopilot_clusters,
      config.lookback_days,
      config.workers,
      token,
      quota_project,
      config.capabilities,
  )

  telemetry_by_proj = {row["project_id"]: row for row in rows}
  denied_monitoring_projects = sorted(
      row["project_id"] for row in rows if row.get("permission_denied")
  )
  error_monitoring_projects = sorted(
      row["project_id"] for row in rows if row.get("monitoring_error")
  )
  total_gce = sum(row["gce_vcpus"] for row in rows)
  total_gke = sum(row["gke_vcpus"] for row in rows)
  total_crun = sum(row["crun_vcpus"] for row in rows)
  total_logs = {
      key: sum(row["logs"][key] for row in rows) for _, key in STREAM_LABELS
  }
  lookback_label = (
      f"Past {config.lookback_days} Days (Extrapolated to 30-Day Month)"
      if config.capabilities & {"workload", "control-plane"}
      else "Current Active Asset Snapshot"
  )

  print_report(
      scope_label,
      lookback_label,
      posture_counts_total,
      total_gce,
      total_gke,
      total_crun,
      total_logs,
      config.capabilities,
      sink_findings=sink_findings,
      skipped_sink_scopes=skipped_sink_scopes,
      project_scoped=not config.org_scope,
      skipped_posture_projects=denied_posture_projects,
      skipped_monitoring_projects=denied_monitoring_projects,
      error_monitoring_projects=error_monitoring_projects,
      skipped_workload_cai_projects=denied_workload_cai_projects,
  )
  if config.csv_out:
    _write_csv_breakdown(
        config.csv_out,
        target_projects,
        per_project_posture,
        telemetry_by_proj,
        total_gce,
        total_gke,
        total_crun,
        capabilities=config.capabilities,
        denied_posture_projects=denied_posture_projects,
        denied_monitoring_projects=denied_monitoring_projects,
        error_monitoring_projects=error_monitoring_projects,
        denied_workload_cai_projects=denied_workload_cai_projects,
    )


def main(argv: Sequence[str] | None = None) -> None:
  """Parses CLI flags and runs the Security Command Center cost estimation.

  Args:
    argv: Command-line arguments to parse, or None to read sys.argv[1:].
  """
  config = _parse_cli_args(argv)
  if config.manual:
    manual_logs = {
        "manual_total": int(round(config.log_events_millions * 1_000_000))
    }
    print_report(
        "Manual Input Mode",
        "User-Specified Monthly Forecast",
        config.posture_counts,
        config.gce_vcpus,
        config.gke_vcpus,
        config.cloud_run_vcpus,
        manual_logs,
        config.capabilities,
    )
    return
  _run_live_estimate(config)


def _run_cli(argv: Sequence[str] | None = None) -> None:
  """Entry-point wrapper that prints clean error messages on failure.

  Args:
    argv: Command-line arguments to parse, or None to read sys.argv[1:].
  """
  try:
    main(argv)
  except (RuntimeError, OSError) as error:
    print(f"ERROR: {error}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
  _run_cli()
