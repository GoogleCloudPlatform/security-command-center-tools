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
"""Unit tests for scc_cost_estimator.

Uses only the Python 3.9+ standard library so the test suite runs without
installing third-party packages.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import csv
import datetime
import email.message
import http.client
import io
import json
import os
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

import scc_cost_estimator


def _http_error(
    url: str, code: int, body: str = "error"
) -> urllib.error.HTTPError:
  return urllib.error.HTTPError(
      url=url,
      code=code,
      msg=body,
      hdrs=email.message.Message(),
      fp=io.BytesIO(body.encode("utf-8")),
  )


def _json_response(payload: dict[str, Any]) -> mock.MagicMock:
  response = mock.MagicMock()
  response.read.return_value = json.dumps(payload).encode("utf-8")
  response.__enter__.return_value = response
  response.__exit__.return_value = False
  return response


_REAL_DEFAULT_SINK_FILTER = (
    'NOT LOG_ID("cloudaudit.googleapis.com/activity") '
    'AND NOT LOG_ID("externalaudit.googleapis.com/activity") '
    'AND NOT LOG_ID("cloudaudit.googleapis.com/system_event") '
    'AND NOT LOG_ID("externalaudit.googleapis.com/system_event") '
    'AND NOT LOG_ID("cloudaudit.googleapis.com/access_transparency") '
    'AND NOT LOG_ID("externalaudit.googleapis.com/access_transparency")'
)
_DEFAULT_BUCKET_DEST = (
    "logging.googleapis.com/projects/prod-app/locations/global/buckets/_Default"
)
_CENTRAL_BUCKET_DEST = (
    "logging.googleapis.com/projects/sec/locations/global/buckets/c"
)


def _make_log_sink(
    scope: str,
    sink_name: str = "_Default",
    *,
    project: str | None = "",
    **resource_fields: Any,
) -> dict[str, Any]:
  """Builds a CAI logging.googleapis.com/LogSink AssetResult dictionary."""
  item: dict[str, Any] = {
      "name": f"//logging.googleapis.com/{scope}/sinks/{sink_name}",
      "versionedResources": [
          {"resource": {"name": sink_name, **resource_fields}}
      ],
  }
  if project is not None:
    resolved_project = project or (
        scope if scope.startswith("projects/") else ""
    )
    if resolved_project:
      item["project"] = resolved_project
  return item


class SccCostEstimatorTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    scc_cost_estimator._REFRESHED_TOKENS.clear()
    scc_cost_estimator._PREFER_ADC_TOKENS.clear()
    scc_cost_estimator._FAILED_REFRESH_TOKENS.clear()
    self._stack = contextlib.ExitStack()
    self.addCleanup(self._stack.close)

  def test_posture_aru_conversion_ratios_and_canonical_asset_types(self):
    self.assertEqual(len(scc_cost_estimator.POSTURE_ASSET_TYPES), 8)
    self.assertNotIn(
        "cloudfunctions.googleapis.com/CloudFunction",
        scc_cost_estimator.POSTURE_ASSET_TYPES,
    )
    counts = {
        "compute.googleapis.com/Instance": 10,  # 1:1 -> 10.0 ARU
        "container.googleapis.com/Cluster": 3,  # 1:1 -> 3.0 ARU
        "storage.googleapis.com/Bucket": 250,  # 100:1 -> 2.5 ARU
        "run.googleapis.com/Service": 25,  # 10:1 -> 2.5 ARU
        "cloudfunctions.googleapis.com/Function": 75,  # 50:1 -> 1.5 ARU
        "appengine.googleapis.com/Application": 15,  # 10:1 -> 1.5 ARU
        "aiplatform.googleapis.com/Endpoint": 4,  # 1:1 -> 4.0 ARU
        "aiplatform.googleapis.com/ReasoningEngine": 2,  # 1:1 -> 2.0 ARU
    }
    self.assertAlmostEqual(scc_cost_estimator.posture_aru(counts), 27.0)

  def test_calculate_sku_tiers_and_blended_rate(self):
    with self.subTest("zero_and_negative_vcpus"):
      self.assertEqual(
          scc_cost_estimator.calculate_sku_tiers(0.0),
          [(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)],
      )
      self.assertEqual(
          scc_cost_estimator.calculate_sku_tiers(-10.0),
          [(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)],
      )
      self.assertAlmostEqual(scc_cost_estimator._blended_sku_rate(0.0), 1.50)

    with self.subTest("tier_1_only"):
      tiers = scc_cost_estimator.calculate_sku_tiers(200.0)
      self.assertEqual(tiers, [(200.0, 300.0), (0.0, 0.0), (0.0, 0.0)])
      self.assertAlmostEqual(scc_cost_estimator._blended_sku_rate(200.0), 1.50)

    with self.subTest("spans_tier_1_and_tier_2"):
      tiers = scc_cost_estimator.calculate_sku_tiers(1500.0)
      self.assertEqual(tiers, [(500.0, 750.0), (1000.0, 750.0), (0.0, 0.0)])
      self.assertAlmostEqual(scc_cost_estimator._blended_sku_rate(1500.0), 1.00)

    with self.subTest("spans_all_three_tiers"):
      tiers = scc_cost_estimator.calculate_sku_tiers(6000.0)
      self.assertEqual(
          tiers, [(500.0, 750.0), (4500.0, 3375.0), (1000.0, 250.0)]
      )
      self.assertAlmostEqual(
          scc_cost_estimator._blended_sku_rate(6000.0), 4375.0 / 6000.0
      )

  def test_is_active_posture_asset_across_all_asset_types(self):
    cases = [
        (
            "gce_running",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
            },
            True,
        ),
        (
            "gce_running_with_other_labels_active",
            {
                "name": (
                    "//compute.googleapis.com/projects/p/zones/us-central1-a/"
                    "instances/gke-dashboard-vm"
                ),
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
                "labels": {"env": "prod"},
            },
            True,
        ),
        (
            "gce_gke_node_empty_label_value_excluded",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
                "labels": {"goog-gke-node": ""},
            },
            False,
        ),
        (
            "gce_gke_node_non_empty_label_value_excluded",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
                "labels": {"goog-gke-node": "pool-1", "env": "prod"},
            },
            False,
        ),
        (
            "gce_gke_node_resource_labels_excluded",
            {
                "assetType": "compute.googleapis.com/Instance",
                "versionedResources": [{
                    "resource": {
                        "status": "RUNNING",
                        "labels": {"goog-gke-node": ""},
                    }
                }],
            },
            False,
        ),
        (
            "gce_pending_stop_gke_node_excluded",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "PENDING_STOP",
                "labels": {"goog-gke-node": ""},
            },
            False,
        ),
        (
            "gce_non_mapping_labels_ignored",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
                "labels": ["goog-gke-node"],
            },
            True,
        ),
        (
            "gce_pending_stop",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "PENDING_STOP",
            },
            True,
        ),
        (
            "gce_staging_inactive",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "STAGING",
            },
            False,
        ),
        (
            "gce_provisioning_inactive",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "PROVISIONING",
            },
            False,
        ),
        (
            "gce_repairing_inactive",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "REPAIRING",
            },
            False,
        ),
        (
            "gce_terminated",
            {
                "assetType": "compute.googleapis.com/Instance",
                "state": "TERMINATED",
            },
            False,
        ),
        (
            "gke_reconciling",
            {
                "assetType": "container.googleapis.com/Cluster",
                "versionedResources": [{"resource": {"status": "RECONCILING"}}],
            },
            True,
        ),
        (
            "gke_running_top_level_state_only",
            {
                "assetType": "container.googleapis.com/Cluster",
                "state": "RUNNING",
            },
            True,
        ),
        (
            "gke_provisioning_active",
            {
                "assetType": "container.googleapis.com/Cluster",
                "state": "PROVISIONING",
            },
            True,
        ),
        (
            "gke_stopping_active",
            {
                "assetType": "container.googleapis.com/Cluster",
                "versionedResources": [{"resource": {"status": "STOPPING"}}],
            },
            True,
        ),
        (
            "gke_stopping_top_level_state_only",
            {
                "assetType": "container.googleapis.com/Cluster",
                "state": "STOPPING",
            },
            True,
        ),
        (
            "gke_error_inactive",
            {
                "assetType": "container.googleapis.com/Cluster",
                "versionedResources": [{"resource": {"status": "ERROR"}}],
            },
            False,
        ),
        (
            "gke_error_top_level_state_only",
            {
                "assetType": "container.googleapis.com/Cluster",
                "state": "ERROR",
            },
            False,
        ),
        (
            "cloud_function_canonical_active_with_dict_status",
            {
                "assetType": "cloudfunctions.googleapis.com/Function",
                "versionedResources": [
                    {"resource": {"status": {}, "state": "ACTIVE"}}
                ],
            },
            True,
        ),
        (
            "cloud_function_active_top_level_state_only",
            {
                "assetType": "cloudfunctions.googleapis.com/Function",
                "state": "ACTIVE",
            },
            True,
        ),
        (
            "cloud_function_legacy_v1_duplicate_excluded",
            {
                "assetType": "cloudfunctions.googleapis.com/CloudFunction",
                "versionedResources": [
                    {"resource": {"status": {}, "state": "ACTIVE"}}
                ],
            },
            False,
        ),
        (
            "cloud_function_offline",
            {
                "assetType": "cloudfunctions.googleapis.com/Function",
                "state": "OFFLINE",
            },
            False,
        ),
        (
            "appengine_serving",
            {
                "assetType": "appengine.googleapis.com/Application",
                "versionedResources": [
                    {"resource": {"servingStatus": "SERVING"}}
                ],
            },
            True,
        ),
        (
            "appengine_serving_top_level_state_only",
            {
                "assetType": "appengine.googleapis.com/Application",
                "state": "SERVING",
            },
            True,
        ),
        (
            "appengine_disabled",
            {
                "assetType": "appengine.googleapis.com/Application",
                "versionedResources": [
                    {"resource": {"servingStatus": "USER_DISABLED"}}
                ],
            },
            False,
        ),
        (
            "cloud_run_v1_positive_traffic_active",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "metadata": {
                            "labels": {"cloud.googleapis.com/location": "us"}
                        },
                        "status": {"traffic": [{"percent": 100}]},
                    }
                }],
            },
            True,
        ),
        (
            "cloud_run_v1_failed_update_still_serving_traffic",
            {
                "assetType": "run.googleapis.com/Service",
                "state": "FAILED",
                "versionedResources": [{
                    "resource": {
                        "status": {
                            "conditions": [
                                {"type": "Ready", "status": "False"}
                            ],
                            "traffic": [{"percent": 100}],
                        }
                    }
                }],
            },
            True,
        ),
        (
            "cloud_run_v1_zero_percent_preview_traffic_inactive",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "status": {
                            "traffic": [{"percent": 0, "tag": "preview"}]
                        }
                    }
                }],
            },
            False,
        ),
        (
            "cloud_run_v1_spec_traffic_without_status_traffic_inactive",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "spec": {"traffic": [{"percent": 100}]},
                        "status": {
                            "conditions": [{"type": "Ready", "status": "False"}]
                        },
                    }
                }],
            },
            False,
        ),
        (
            "cloud_run_v1_missing_status_fails_closed",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{"resource": {"metadata": {}}}],
            },
            False,
        ),
        (
            "cloud_run_missing_versioned_resources_fails_closed",
            {
                "assetType": "run.googleapis.com/Service",
                "state": "ACTIVE",
            },
            False,
        ),
        (
            "cloud_run_v2_positive_traffic_statuses_active",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [
                    {
                        "resource": {
                            "trafficStatuses": [{"percent": 100}],
                        }
                    }
                ],
            },
            True,
        ),
        (
            "cloud_run_v2_terminal_condition_without_traffic_inactive",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "terminalCondition": {"state": "CONDITION_SUCCEEDED"}
                    }
                }],
            },
            False,
        ),
        (
            "cloud_run_v1_gen2_cf_backed_excluded",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "metadata": {
                            "labels": {"goog-managed-by": "cloudfunctions"}
                        },
                        "status": {"traffic": [{"percent": 100}]},
                    }
                }],
            },
            False,
        ),
        (
            "cloud_run_v2_gen2_cf_backed_excluded",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "labels": {"goog-managed-by": "cloudfunctions"},
                        "trafficStatuses": [{"percent": 100}],
                    }
                }],
            },
            False,
        ),
        (
            "cloud_run_top_level_label_gen2_cf_backed_excluded",
            {
                "assetType": "run.googleapis.com/Service",
                "labels": {"goog-managed-by": "cloudfunctions"},
                "versionedResources": [
                    {"resource": {"status": {"traffic": [{"percent": 100}]}}}
                ],
            },
            False,
        ),
        (
            "cloud_run_other_managed_by_label_still_active",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "metadata": {"labels": {"goog-managed-by": "custom"}},
                        "status": {"traffic": [{"percent": 50}]},
                    }
                }],
            },
            True,
        ),
        (
            "cloud_run_malformed_traffic_values_inactive",
            {
                "assetType": "run.googleapis.com/Service",
                "versionedResources": [{
                    "resource": {
                        "status": {
                            "traffic": [
                                {"percent": True},
                                {"percent": "100"},
                                "not-a-dict",
                            ]
                        }
                    }
                }],
            },
            False,
        ),
        (
            "gce_missing_status_and_state",
            {
                "assetType": "compute.googleapis.com/Instance",
                "versionedResources": [{"resource": {"name": "vm-1"}}],
            },
            False,
        ),
        (
            "gke_null_status",
            {
                "assetType": "container.googleapis.com/Cluster",
                "versionedResources": [{"resource": {"status": None}}],
            },
            False,
        ),
        (
            "gke_non_string_status",
            {
                "assetType": "container.googleapis.com/Cluster",
                "versionedResources": [{"resource": {"status": 2}}],
            },
            False,
        ),
        (
            "cloud_function_missing_status_and_state",
            {
                "assetType": "cloudfunctions.googleapis.com/Function",
                "versionedResources": [{"resource": {"name": "fn-1"}}],
            },
            False,
        ),
        (
            "appengine_null_serving_status",
            {
                "assetType": "appengine.googleapis.com/Application",
                "versionedResources": [{"resource": {"servingStatus": None}}],
            },
            False,
        ),
        (
            "agent_platform_endpoint_automatic_resources_empty_dict_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [
                            {"id": "m1", "automaticResources": {}}
                        ]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_dedicated_min_replica_ge_1_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [{
                            "id": "m1",
                            "dedicatedResources": {"minReplicaCount": 1},
                        }]
                    }
                }],
            },
            True,
        ),
        (
            (
                "agent_platform_endpoint_dedicated_zero_min_with_"
                "available_replicas_active"
            ),
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [{
                            "id": "m1",
                            "dedicatedResources": {"minReplicaCount": 0},
                            "status": {"availableReplicaCount": 2},
                        }]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_dedicated_scaled_to_zero_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [{
                            "id": "m1",
                            "dedicatedResources": {"minReplicaCount": 0},
                            "status": {"availableReplicaCount": 0},
                        }]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_dedicated_zero_min_without_status_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [{
                            "id": "m1",
                            "dedicatedResources": {"minReplicaCount": 0},
                        }]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_dedicated_omitted_min_and_status_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [
                            {"id": "m1", "dedicatedResources": {}}
                        ]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_shared_resources_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{
                    "resource": {
                        "deployedModels": [{
                            "id": "m1",
                            "sharedResources": (
                                "projects/1/locations/us-central1/"
                                "deploymentResourcePools/pool-1"
                            ),
                        }]
                    }
                }],
            },
            True,
        ),
        (
            "agent_platform_endpoint_minimal_model_entry_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [
                    {"resource": {"deployedModels": [{"id": "m1"}]}}
                ],
            },
            True,
        ),
        (
            "agent_platform_endpoint_empty_dict_model_entry_active",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{"resource": {"deployedModels": [{}]}}],
            },
            True,
        ),
        (
            "agent_platform_endpoint_empty_deployed_models_inactive",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{"resource": {"deployedModels": []}}],
            },
            False,
        ),
        (
            "agent_platform_endpoint_deleted_with_deployed_models_inactive",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "state": "DELETED",
                "versionedResources": [
                    {"resource": {"deployedModels": [{"id": "m1"}]}}
                ],
            },
            False,
        ),
        (
            "agent_platform_endpoint_failed_with_deployed_models_inactive",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "state": "FAILED",
                "versionedResources": [
                    {"resource": {"deployedModels": [{"id": "m1"}]}}
                ],
            },
            False,
        ),
        (
            "agent_platform_endpoint_idle_empty_resource_dict",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [{"resource": {}}],
            },
            False,
        ),
        (
            "agent_platform_endpoint_missing_versioned_resources_fails_closed",
            {"assetType": "aiplatform.googleapis.com/Endpoint"},
            False,
        ),
        (
            "agent_platform_endpoint_non_list_deployed_models",
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "versionedResources": [
                    {"resource": {"deployedModels": {"id": "m1"}}}
                ],
            },
            False,
        ),
        ("bucket_active", {"assetType": "storage.googleapis.com/Bucket"}, True),
        (
            "reasoning_engine_active",
            {"assetType": "aiplatform.googleapis.com/ReasoningEngine"},
            True,
        ),
        (
            "unrecognized_asset_type_ignored",
            {"assetType": "compute.googleapis.com/Disk"},
            False,
        ),
    ]
    for name, item, expected in cases:
      with self.subTest(name):
        self.assertEqual(
            scc_cost_estimator.is_active_posture_asset(item), expected
        )

  def _patch_auth(self, quota_project: str | None = None) -> None:
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    if quota_project is not None:
      self._stack.enter_context(
          mock.patch.object(
              scc_cost_estimator,
              "_run_gcloud",
              autospec=True,
              spec_set=True,
              return_value=quota_project,
          )
      )

  def _run_find_sink_exclusions(
      self,
      scopes: list[str],
      side_effect: Any,
      proj_map: dict[str, str] | None = None,
      quota_project: str = "quota-proj",
  ) -> tuple[Any, Any, str, mock.MagicMock]:
    stderr_buf = io.StringIO()
    with contextlib.ExitStack() as stack:
      mock_api = stack.enter_context(
          mock.patch.object(
              scc_cost_estimator,
              "api_get",
              autospec=True,
              spec_set=True,
              side_effect=side_effect,
          )
      )
      stack.enter_context(contextlib.redirect_stderr(stderr_buf))
      findings, skipped = scc_cost_estimator.find_cai_sink_exclusions(
          scopes, proj_map or {}, "tok", quota_project
      )
    return findings, skipped, stderr_buf.getvalue(), mock_api

  def test_extract_sink_exclusion_findings_detects_active_sink_issues(self):
    sink_items = [
        _make_log_sink(
            "projects/111",
            destination=_DEFAULT_BUCKET_DEST,
            filter=_REAL_DEFAULT_SINK_FILTER,
            exclusions=[
                {"name": "drop-data-access", "filter": 'logName:"data_access"'},
                {"name": "inactive-dns-rule", "disabled": True},
            ],
        ),
        _make_log_sink(
            "projects/222",
            destination="storage.googleapis.com/unused-when-off",
            disabled=True,
        ),
        _make_log_sink(
            "projects/333",
            exclusions=[{"name": "drop-vpc"}],
            filter='NOT LOG_ID("cloudaudit.googleapis.com/data_access")',
        ),
        _make_log_sink(
            "organizations/999",
            "org-intercept",
            destination="logging.googleapis.com/projects/sec-central",
            includeChildren=True,
            interceptChildren=True,
            disabled=False,
        ),
        _make_log_sink(
            "folders/777",
            "folder-intercept",
            project="projects/999",
            destination="logging.googleapis.com/projects/folder-central",
            includeChildren=True,
            interceptChildren=True,
            exclusions=[{"name": "pass-through-to-child"}],
        ),
    ]
    proj_map = {
        "projects/111": "prod-app",
        "projects/222": "net-hub",
        "projects/333": "custom-flt-proj",
    }

    self.assertEqual(
        scc_cost_estimator.extract_sink_exclusion_findings(
            sink_items, proj_map, "organizations/999"
        ),
        (
            (
                "folders/777/sinks/folder-intercept"
                " [intercepts child project logs]"
            ),
            (
                "organizations/999/sinks/org-intercept"
                " [intercepts child project logs]"
            ),
            (
                "projects/custom-flt-proj/sinks/_Default [active exclusions:"
                " drop-vpc; custom filter]"
            ),
            "projects/net-hub/sinks/_Default [sink disabled]",
            (
                "projects/prod-app/sinks/_Default [active exclusions:"
                " drop-data-access]"
            ),
        ),
    )

    with self.subTest("uses_project_scope_in_projects_mode"):
      item = _make_log_sink(
          "projects/987654321098", exclusions=[{"name": "drop-dns"}]
      )
      self.assertEqual(
          scc_cost_estimator.extract_sink_exclusion_findings(
              [item], {}, "projects/my-prod-project"
          ),
          (
              (
                  "projects/my-prod-project/sinks/_Default [active exclusions:"
                  " drop-dns]"
              ),
          ),
      )

  def test_extract_sink_exclusion_findings_default_filter_variants(self):
    multiline_default = "\n".join([
        "NOT log_id('externalaudit.googleapis.com/access_transparency')",
        "AND NOT Log_Id('cloudaudit.googleapis.com/activity')",
        "AND NOT LOG_ID('cloudaudit.googleapis.com/system_event')",
    ])
    unmodified = [
        ("empty", ""),
        ("whitespace_only", "   \n\t  "),
        ("real_6_clause_uppercase", _REAL_DEFAULT_SINK_FILTER),
        (
            "real_6_clause_lowercase_log_id",
            _REAL_DEFAULT_SINK_FILTER.replace("LOG_ID", "log_id"),
        ),
        ("single_quotes_reordered_multiline", multiline_default),
        (
            "subset_of_required",
            'NOT LOG_ID("cloudaudit.googleapis.com/activity")',
        ),
        (
            "parenthesized_clauses_and_outer_parens",
            (
                '((NOT LOG_ID("cloudaudit.googleapis.com/activity")) AND (NOT'
                " (LOG_ID('externalaudit.googleapis.com/system_event'))))"
            ),
        ),
        (
            "balanced_clause_parens_without_outer_wrap",
            (
                '(NOT LOG_ID("cloudaudit.googleapis.com/activity"))'
                ' AND (NOT LOG_ID("cloudaudit.googleapis.com/system_event"))'
            ),
        ),
    ]
    for name, filter_expr in unmodified:
      with self.subTest(unmodified=name):
        item = _make_log_sink(
            "projects/111", destination=_DEFAULT_BUCKET_DEST, filter=filter_expr
        )
        self.assertEqual(
            scc_cost_estimator.extract_sink_exclusion_findings(
                [item], {"projects/111": "prod-app"}, "organizations/123"
            ),
            (),
        )

    custom = [
        (
            "lowercase_not_operator",
            'not LOG_ID("cloudaudit.googleapis.com/activity")',
        ),
        (
            "lowercase_and_operator",
            (
                'NOT LOG_ID("cloudaudit.googleapis.com/activity") and'
                ' NOT LOG_ID("cloudaudit.googleapis.com/system_event")'
            ),
        ),
        (
            "not_without_whitespace_before_paren",
            'NOT(LOG_ID("cloudaudit.googleapis.com/activity"))',
        ),
        (
            "newline_appended_append_mode",
            f"{_REAL_DEFAULT_SINK_FILTER}\nseverity>=ERROR",
        ),
        (
            "and_severity_filter",
            f"{_REAL_DEFAULT_SINK_FILTER} AND severity>=ERROR",
        ),
        (
            "or_required_ids",
            (
                'NOT LOG_ID("cloudaudit.googleapis.com/activity")'
                ' OR NOT LOG_ID("externalaudit.googleapis.com/activity")'
            ),
        ),
        (
            "excludes_data_access",
            'NOT LOG_ID("cloudaudit.googleapis.com/data_access")',
        ),
        (
            "dangling_and",
            'NOT LOG_ID("cloudaudit.googleapis.com/activity") AND',
        ),
        ("empty_parens", "()"),
        (
            "mismatched_quotes",
            "NOT LOG_ID(\"cloudaudit.googleapis.com/activity')",
        ),
    ]
    for name, filter_expr in custom:
      with self.subTest(custom=name):
        item = _make_log_sink(
            "projects/111", destination=_DEFAULT_BUCKET_DEST, filter=filter_expr
        )
        self.assertEqual(
            scc_cost_estimator.extract_sink_exclusion_findings(
                [item], {"projects/111": "prod-app"}, "organizations/123"
            ),
            ("projects/prod-app/sinks/_Default [custom filter]",),
        )

  def test_extract_sink_exclusion_findings_ignores_non_impacting_sinks(self):
    cases = [
        (
            "unmodified_default_sink",
            _make_log_sink(
                "projects/111",
                destination=_DEFAULT_BUCKET_DEST,
                filter=_REAL_DEFAULT_SINK_FILTER,
            ),
        ),
        (
            "disabled_exclusion_only",
            _make_log_sink(
                "projects/111",
                exclusions=[{"name": "disabled-rule", "disabled": True}],
            ),
        ),
        ("required_sink", _make_log_sink("projects/111", "_Required")),
        (
            "custom_project_bucket_sink_enabled_with_exclusion",
            _make_log_sink(
                "projects/111",
                "central-route",
                destination=_CENTRAL_BUCKET_DEST,
                exclusions=[{"name": "drop-vpc-flows"}],
            ),
        ),
        (
            "custom_project_bucket_sink_disabled_with_exclusion",
            _make_log_sink(
                "projects/111",
                "old-bucket",
                destination=_DEFAULT_BUCKET_DEST,
                disabled=True,
                exclusions=[{"name": "drop-audit"}],
            ),
        ),
        (
            "cloud_storage_export_sink_with_exclusion",
            _make_log_sink(
                "projects/111",
                "gcs-archive",
                destination="storage.googleapis.com/my-archive-bucket",
                exclusions=[{"name": "drop-debug"}],
            ),
        ),
        (
            "pubsub_export_sink_with_exclusion",
            _make_log_sink(
                "projects/111",
                "siem-export",
                destination="pubsub.googleapis.com/projects/p/topics/siem",
                exclusions=[{"name": "drop-noisy"}],
            ),
        ),
        (
            "non_intercepting_org_sink_with_exclusions",
            _make_log_sink(
                "organizations/123",
                "org-copy",
                destination=_DEFAULT_BUCKET_DEST,
                includeChildren=True,
                interceptChildren=False,
                exclusions=[{"name": "skip-noisy"}],
            ),
        ),
        (
            "disabled_intercepting_folder_sink",
            _make_log_sink(
                "folders/456",
                "off-intercept",
                destination="logging.googleapis.com/projects/folder-central",
                includeChildren=True,
                interceptChildren=True,
                disabled=True,
            ),
        ),
        (
            "non_aggregated_org_default_sink",
            _make_log_sink(
                "organizations/123",
                "_Default",
                destination="logging.googleapis.com/projects/sec-central",
                includeChildren=False,
                interceptChildren=True,
            ),
        ),
        (
            "deleted_project_not_in_active_org_projects",
            _make_log_sink("projects/999", disabled=True),
        ),
        (
            "deleted_project_without_project_field_in_cai_item",
            _make_log_sink("projects/999", project=None, disabled=True),
        ),
        (
            "non_iterable_exclusions_string",
            _make_log_sink("projects/111", exclusions="malformed"),
        ),
        (
            "non_iterable_exclusions_int",
            _make_log_sink("projects/111", exclusions=42),
        ),
        (
            "non_iterable_exclusions_dict",
            _make_log_sink("projects/111", exclusions={"name": "not-a-list"}),
        ),
    ]
    for name, sink_item in cases:
      with self.subTest(name):
        self.assertEqual(
            scc_cost_estimator.extract_sink_exclusion_findings(
                [sink_item], {"projects/111": "prod-app"}, "organizations/123"
            ),
            (),
        )

    with self.subTest("org_with_zero_active_projects_ignores_deleted_sinks"):
      deleted = _make_log_sink("projects/999", disabled=True)
      self.assertEqual(
          scc_cost_estimator.extract_sink_exclusion_findings(
              [deleted], {}, "organizations/123"
          ),
          (),
      )

  def test_extract_sink_exclusion_findings_default_redirect_destinations(self):
    cases = [
        (
            "gcs_destination",
            "storage.googleapis.com/archive-bucket",
            ("projects/prod-app/sinks/_Default [non-bucket destination]",),
        ),
        (
            "bigquery_destination",
            "bigquery.googleapis.com/projects/p/datasets/logs",
            ("projects/prod-app/sinks/_Default [non-bucket destination]",),
        ),
        (
            "pubsub_destination",
            "pubsub.googleapis.com/projects/p/topics/logs",
            ("projects/prod-app/sinks/_Default [non-bucket destination]",),
        ),
        (
            "project_routed_destination",
            "logging.googleapis.com/projects/central-proj",
            ("projects/prod-app/sinks/_Default [project-routed destination]",),
        ),
        ("normal_logging_bucket_destination", _DEFAULT_BUCKET_DEST, ()),
    ]
    for name, destination, expected in cases:
      with self.subTest(name):
        item = _make_log_sink("projects/111", destination=destination)
        self.assertEqual(
            scc_cost_estimator.extract_sink_exclusion_findings(
                [item], {"projects/111": "prod-app"}, "organizations/123"
            ),
            expected,
        )

  def test_format_sink_exclusion_warning_bullets_truncation_and_indent(self):
    self.assertEqual(scc_cost_estimator.format_sink_exclusion_warning(()), "")

    findings = tuple(
        f"projects/p{index}/sinks/_Default [sink disabled]"
        for index in range(6)
    )
    with self.subTest("exact_five_has_no_truncation_line"):
      warning_five = scc_cost_estimator.format_sink_exclusion_warning(
          findings[:5]
      )
      self.assertNotIn("... and", warning_five)
      self.assertIn(
          "    - projects/p4/sinks/_Default [sink disabled]", warning_five
      )

    with self.subTest("six_findings_default_stdout_indent_and_copy"):
      stdout_warning = scc_cost_estimator.format_sink_exclusion_warning(
          findings
      )
      lines = stdout_warning.splitlines()
      bullet_lines = [line for line in lines if line.startswith("    - ")]
      prose_lines = [line for line in lines if not line.startswith("    - ")]
      self.assertTrue(
          lines[0].startswith("  WARNING: Cloud Asset Inventory shows 6")
      )
      self.assertEqual(
          bullet_lines,
          [
              *(f"    - {finding}" for finding in findings[:5]),
              "    - ... and 1 more",
          ],
      )
      self.assertNotIn("projects/p5", stdout_warning)
      for line in prose_lines:
        self.assertTrue(line.startswith("  "))
        self.assertLessEqual(len(line), 90)
      prose_text = " ".join(line.strip() for line in prose_lines)
      self.assertIn("stored in Cloud Logging buckets", prose_text)
      self.assertNotIn("local buckets", prose_text)
      self.assertIn(
          "excluded Cloud Audit Logs (such as Data Access)", prose_text
      )
      self.assertIn(
          "non-required Control Plane Threats logs routed to non-bucket export"
          " sinks",
          prose_text,
      )
      self.assertIn(
          "Admin Activity and System Event logs in _Required are unaffected;"
          " non-audit logs dropped by all sinks are not billed",
          prose_text,
      )
      self.assertIn(
          "Project-routed or intercepting sinks can also shift or double-count"
          " logs when the destination project is in scope.",
          prose_text,
      )
      self.assertIn(
          "--manual --log-events-millions with total monthly billable log"
          " events (stored plus excluded audit logs and externally exported"
          " logs)",
          prose_text,
      )

    with self.subTest("stderr_empty_indent_and_90_col_wrap"):
      stderr_warning = scc_cost_estimator.format_sink_exclusion_warning(
          findings, indent=""
      )
      lines = stderr_warning.splitlines()
      bullet_lines = [line for line in lines if line.startswith("  - ")]
      prose_lines = [line for line in lines if not line.startswith("  - ")]
      self.assertTrue(lines[0].startswith("WARNING: "))
      self.assertEqual(bullet_lines[0], f"  - {findings[0]}")
      self.assertEqual(bullet_lines[-1], "  - ... and 1 more")
      for line in prose_lines:
        self.assertFalse(line.startswith(" "))
        self.assertLessEqual(len(line), 90)

    for scope_count, expect_truncated in ((5, False), (6, True)):
      with self.subTest(skipped_sink_scopes_count=scope_count):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
          scc_cost_estimator.print_report(
              f"{scope_count} projects",
              "Past 30 Days",
              {},
              0.0,
              0.0,
              0.0,
              {},
              {"control-plane"},
              skipped_sink_scopes=tuple(
                  f"projects/p{i}" for i in range(scope_count)
              ),
          )
        report = out.getvalue()
        self.assertIn("projects/p4", report)
        if expect_truncated:
          self.assertIn(
              "6 scope(s) due to Cloud Asset Inventory errors (projects/p0,"
              " projects/p1, projects/p2, projects/p3, projects/p4, ... and"
              " 1 more)",
              report,
          )
          self.assertNotIn("projects/p5", report)
        else:
          self.assertIn(
              "5 scope(s) due to Cloud Asset Inventory errors (projects/p0,"
              " projects/p1, projects/p2, projects/p3, projects/p4)",
              report,
          )
          self.assertNotIn("... and", report)

  def test_search_cai_assets_streams_pages_and_surfaces_permission_denied(self):
    pages = [
        {"results": [{"name": "asset-1"}], "nextPageToken": "tok-page-2"},
        {"results": [{"name": "asset-2"}], "nextPageToken": ""},
    ]
    mock_api = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=pages,
        )
    )

    stream = scc_cost_estimator.search_cai_assets(
        "organizations/123",
        ["compute.googleapis.com/Instance"],
        "name,state",
        "tok",
        "quota-proj",
    )
    self.assertEqual(mock_api.call_count, 0)
    self.assertEqual(next(stream), {"name": "asset-1"})
    self.assertEqual(mock_api.call_count, 1)
    self.assertEqual(list(stream), [{"name": "asset-2"}])
    self.assertEqual(mock_api.call_count, 2)
    self.assertIn("pageToken=tok-page-2", mock_api.call_args_list[1].args[0])

    mock_api.side_effect = scc_cost_estimator.PermissionDeniedError("403")
    with self.assertRaisesRegex(
        scc_cost_estimator.PermissionDeniedError,
        "quota project 'quota-proj'",
    ):
      list(
          scc_cost_estimator.search_cai_assets(
              "organizations/123",
              ["compute.googleapis.com/Instance"],
              "name,state",
              "tok",
              "quota-proj",
          )
      )

    for scope, quota, expected_quota, pattern in (
        (
            "organizations/123",
            "",
            "",
            r"--quota-project=PROJECT_ID.*gcloud config set project PROJECT_ID",
        ),
        (
            "projects/p1",
            "",
            "p1",
            r"quota project 'p1' \(or pass --quota-project=PROJECT_ID\)",
        ),
        (
            "projects/p1",
            "explicit-quota",
            "explicit-quota",
            r"quota project 'explicit-quota'\.",
        ),
    ):
      with self.subTest(scope=scope, quota=quota):
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, pattern
        ):
          list(
              scc_cost_estimator.search_cai_assets(
                  scope,
                  ["compute.googleapis.com/Instance"],
                  "name,state",
                  "tok",
                  quota,
              )
          )
        self.assertEqual(mock_api.call_args.args[2], expected_quota)

  def test_find_cai_sink_exclusions_pagination_read_mask_and_errors(self):
    with self.subTest("multi_page_success_and_read_mask"):
      seen_urls: list[str] = []

      def fake_multi_page(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        seen_urls.append(url)
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        if not params.get("pageToken"):
          return {
              "results": [_make_log_sink("projects/222", disabled=True)],
              "nextPageToken": "page-2",
          }
        return {
            "results": [
                _make_log_sink(
                    "projects/111", exclusions=[{"name": "drop-dns"}]
                )
            ]
        }

      findings, skipped, stderr, _ = self._run_find_sink_exclusions(
          ["organizations/999"],
          fake_multi_page,
          {"projects/111": "alpha-proj", "projects/222": "zeta-proj"},
      )
      self.assertEqual(
          findings,
          (
              (
                  "projects/alpha-proj/sinks/_Default [active exclusions:"
                  " drop-dns]"
              ),
              "projects/zeta-proj/sinks/_Default [sink disabled]",
          ),
      )
      self.assertEqual(skipped, ())
      self.assertEqual(stderr, "")
      self.assertEqual(len(seen_urls), 2)
      first_params = urllib.parse.parse_qs(
          urllib.parse.urlparse(seen_urls[0]).query
      )
      self.assertEqual(
          first_params["readMask"],
          ["name,project,displayName,versionedResources"],
      )
      self.assertNotIn("assetType", first_params["readMask"][0])
      self.assertIn("pageToken=page-2", seen_urls[1])

    with self.subTest("page_two_403_discards_non_empty_page_one_results"):

      def fake_page_two_403(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        if not params.get("pageToken"):
          return {
              "results": [_make_log_sink("projects/p1", disabled=True)],
              "nextPageToken": "page-2",
          }
        raise scc_cost_estimator.PermissionDeniedError("page-2-sink-403")

      findings, skipped, stderr, _ = self._run_find_sink_exclusions(
          ["projects/p1"], fake_page_two_403
      )
      self.assertEqual(findings, ())
      self.assertEqual(skipped, ("projects/p1",))
      self.assertIn("Skipping sink exclusion check", stderr)
      self.assertIn("page-2-sink-403", stderr)

    with self.subTest("runtime_error_warns_records_skipped_and_continues"):

      def fake_runtime_err(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        if "/projects/err-proj:" in urllib.parse.urlparse(url).path:
          raise RuntimeError("HTTP 503 backend unavailable")
        return {"results": [_make_log_sink("projects/ok-proj", disabled=True)]}

      findings, skipped, stderr, _ = self._run_find_sink_exclusions(
          ["projects/err-proj", "projects/ok-proj"], fake_runtime_err
      )
      self.assertEqual(
          findings, ("projects/ok-proj/sinks/_Default [sink disabled]",)
      )
      self.assertEqual(skipped, ("projects/err-proj",))
      self.assertIn(
          "Failed to check LogSinks in CAI for 'projects/err-proj'", stderr
      )
      self.assertIn("HTTP 503 backend unavailable", stderr)

    def fake_mixed_403(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      path = urllib.parse.urlparse(url).path
      if "/projects/denied-proj:" in path:
        raise scc_cost_estimator.PermissionDeniedError(
            "HTTP 403 PERMISSION_DENIED"
        )
      if "/projects/z-proj:" in path:
        return {"results": [_make_log_sink("projects/z-proj", disabled=True)]}
      return {
          "results": [
              _make_log_sink(
                  "projects/allowed-proj", exclusions=[{"name": "drop-audit"}]
              )
          ]
      }

    for scope_order in (
        ["projects/denied-proj", "projects/z-proj", "projects/allowed-proj"],
        ["projects/z-proj", "projects/allowed-proj", "projects/denied-proj"],
    ):
      with self.subTest(scope_order=scope_order):
        findings, skipped, stderr, _ = self._run_find_sink_exclusions(
            scope_order, fake_mixed_403
        )
        self.assertEqual(
            findings,
            (
                (
                    "projects/allowed-proj/sinks/_Default [active exclusions:"
                    " drop-audit]"
                ),
                "projects/z-proj/sinks/_Default [sink disabled]",
            ),
        )
        self.assertEqual(skipped, ("projects/denied-proj",))
        self.assertIn("Skipping sink exclusion check", stderr)
        self.assertIn("HTTP 403 PERMISSION_DENIED", stderr)

    for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED"):
      with self.subTest(global_reason=reason):
        findings, skipped, stderr, mock_api = self._run_find_sink_exclusions(
            ["projects/p1", "projects/p2"],
            scc_cost_estimator.PermissionDeniedError(f"HTTP 403 {reason}"),
        )
        self.assertEqual(findings, ())
        self.assertEqual(skipped, ("projects/p1", "projects/p2"))
        self.assertEqual(mock_api.call_count, 1)
        self.assertEqual(stderr.count("Skipping sink exclusion check"), 1)
        self.assertIn(reason, stderr)

    with self.subTest("global_403_on_second_scope_preserves_first_and_skips"):
      findings, skipped, stderr, mock_api = self._run_find_sink_exclusions(
          ["projects/p0", "projects/p1", "projects/p2"],
          [
              {"results": [_make_log_sink("projects/p0", disabled=True)]},
              scc_cost_estimator.PermissionDeniedError(
                  "HTTP 403 SERVICE_DISABLED"
              ),
          ],
      )
      self.assertEqual(
          findings, ("projects/p0/sinks/_Default [sink disabled]",)
      )
      self.assertEqual(skipped, ("projects/p1", "projects/p2"))
      self.assertEqual(mock_api.call_count, 2)
      self.assertEqual(stderr.count("Skipping sink exclusion check"), 1)

    with self.subTest("all_scopes_per_project_403_records_all_skipped"):
      findings, skipped, stderr, mock_api = self._run_find_sink_exclusions(
          ["projects/p1", "projects/p2"],
          [
              scc_cost_estimator.PermissionDeniedError("sink-denied-1"),
              scc_cost_estimator.PermissionDeniedError("sink-denied-2"),
          ],
      )
      self.assertEqual(findings, ())
      self.assertEqual(skipped, ("projects/p1", "projects/p2"))
      self.assertEqual(mock_api.call_count, 2)
      self.assertIn("sink-denied-1", stderr)
      self.assertIn("sink-denied-2", stderr)

    for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED"):
      with self.subTest(empty_quota_continues=reason):
        findings, skipped, _, mock_api = self._run_find_sink_exclusions(
            ["projects/p1", "projects/p2"],
            [
                scc_cost_estimator.PermissionDeniedError(f"HTTP 403 {reason}"),
                {"results": [_make_log_sink("projects/p2", disabled=True)]},
            ],
            quota_project="",
        )
        self.assertEqual(
            findings, ("projects/p2/sinks/_Default [sink disabled]",)
        )
        self.assertEqual(skipped, ("projects/p1",))
        self.assertEqual(mock_api.call_count, 2)

    with self.subTest("empty_quota_scope_insufficient_breaks_early"):
      findings, skipped, _, mock_api = self._run_find_sink_exclusions(
          ["projects/p1", "projects/p2"],
          scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 ACCESS_TOKEN_SCOPE_INSUFFICIENT"
          ),
          quota_project="",
      )
      self.assertEqual(findings, ())
      self.assertEqual(skipped, ("projects/p1", "projects/p2"))
      self.assertEqual(mock_api.call_count, 1)

  def test_main_warns_when_cai_shows_active_sink_exclusions_and_ignores_deleted_projects(
      self,
  ):
    self._patch_auth("quota-proj")
    queried_urls: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      queried_urls.append(url)
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        asset_types = params.get("assetTypes", [])
        if asset_types == ["cloudresourcemanager.googleapis.com/Project"]:
          return {
              "results": [
                  {
                      "name": (
                          "//cloudresourcemanager.googleapis.com/projects/111"
                      ),
                      "project": "projects/111",
                      "state": "ACTIVE",
                      "additionalAttributes": {"projectId": "prod-app"},
                  },
                  {
                      "name": (
                          "//cloudresourcemanager.googleapis.com/projects/222"
                      ),
                      "project": "projects/222",
                      "state": "DELETE_REQUESTED",
                      "additionalAttributes": {"projectId": "deleted-app"},
                  },
              ]
          }
        if asset_types == ["logging.googleapis.com/LogSink"]:
          return {
              "results": [
                  _make_log_sink(
                      "projects/111",
                      exclusions=[{"name": "exclude-data-access"}],
                  ),
                  _make_log_sink("projects/222", disabled=True),
              ]
          }
        return {"results": []}
      return {
          "timeSeries": [{
              "metric": {
                  "labels": {"log": "cloudaudit.googleapis.com/activity"}
              },
              "points": [{"value": {"int64Value": "2000000"}}],
          }]
      }

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))
    self._stack.enter_context(contextlib.redirect_stderr(stderr_buf))

    scc_cost_estimator.main([
        "--organization=123456",
        "--capabilities=control-plane",
        "--csv-out=",
    ])

    stdout_text = stdout_buf.getvalue()
    stderr_text = stderr_buf.getvalue()
    expected_finding = (
        "projects/prod-app/sinks/_Default [active exclusions:"
        " exclude-data-access]"
    )
    self.assertTrue(
        any("logging.googleapis.com%2FLogSink" in u for u in queried_urls)
    )
    self.assertIn("WARNING: Cloud Asset Inventory shows 1", stderr_text)
    self.assertIn(f"  - {expected_finding}", stderr_text)
    self.assertIn(f"    - {expected_finding}", stdout_text)
    self.assertIn(
        "--manual --log-events-millions", " ".join(stdout_text.split())
    )
    self.assertNotIn("deleted-app", stderr_text)
    self.assertNotIn("projects/222", stderr_text)
    self.assertNotIn("deleted-app", stdout_text)
    self.assertNotIn("projects/222", stdout_text)
    self.assertNotIn("sink exclusion check was skipped", stdout_text)
    self.assertNotIn("ancestor organization/folder intercepting", stdout_text)
    self.assertIn("$       1.00 / month", stdout_text)

  def test_main_control_plane_only_completes_when_cai_returns_403(self):
    self._patch_auth()
    cases = [
        ("single_project_per_project_403", ["proj-a"], "PERMISSION_DENIED", 1),
        ("single_project_service_disabled", ["proj-a"], "SERVICE_DISABLED", 1),
        (
            "multi_project_user_project_denied_breaks_once",
            ["proj-a", "proj-b"],
            "USER_PROJECT_DENIED",
            1,
        ),
    ]
    for name, projects, err_reason, expected_cai_calls in cases:
      with self.subTest(name):
        cai_calls = 0

        def fake_api_get(
            url: str,
            unused_token: str,
            unused_quota: str,
            reason: str = err_reason,
        ) -> dict[str, Any]:
          nonlocal cai_calls
          if "searchAllResources" in urllib.parse.urlparse(url).path:
            cai_calls += 1
            raise scc_cost_estimator.PermissionDeniedError(f"HTTP 403 {reason}")
          return {
              "timeSeries": [{
                  "metric": {
                      "labels": {"log": "cloudaudit.googleapis.com/activity"}
                  },
                  "points": [{"value": {"int64Value": "2000000"}}],
              }]
          }

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "api_get",
                  autospec=True,
                  spec_set=True,
                  side_effect=fake_api_get,
              )
          )
          stack.enter_context(contextlib.redirect_stdout(stdout_buf))
          stack.enter_context(contextlib.redirect_stderr(stderr_buf))
          scc_cost_estimator.main([
              "--projects",
              *projects,
              "--capabilities=control-plane",
              "--quota-project=quota-proj",
              "--csv-out=",
          ])

        stdout_text = stdout_buf.getvalue()
        stderr_text = stderr_buf.getvalue()
        self.assertEqual(cai_calls, expected_cai_calls)
        self.assertIn(err_reason, stderr_text)
        self.assertEqual(stderr_text.count("Skipping sink exclusion check"), 1)
        self.assertIn(
            "Cloud Logging sink exclusion check was skipped for"
            f" {len(projects)} scope(s) due to Cloud Asset Inventory errors",
            stdout_text,
        )
        for project in projects:
          self.assertIn(f"projects/{project}", stdout_text)
        self.assertNotIn("skipped)", stdout_text)
        self.assertIn(
            "In --projects mode, ancestor organization/folder intercepting"
            " LogSinks cannot be inspected.",
            stdout_text,
        )
        self.assertIn(f"${len(projects):>11,.2f} / month", stdout_text)

  def test_main_skips_logsink_query_for_posture_denied_projects(self):
    self._patch_auth()
    logsink_paths: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        asset_types = params.get("assetTypes", [])
        if asset_types == ["logging.googleapis.com/LogSink"]:
          logsink_paths.append(parsed.path)
          return {
              "results": [_make_log_sink("projects/ok-proj", disabled=True)]
          }
        if "/projects/denied-proj:" in parsed.path:
          raise scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 PERMISSION_DENIED"
          )
        return {"results": []}
      return {
          "timeSeries": [{
              "metric": {
                  "labels": {"log": "cloudaudit.googleapis.com/activity"}
              },
              "points": [{"value": {"int64Value": "2000000"}}],
          }]
      }

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    scc_cost_estimator.main([
        "--projects",
        "denied-proj",
        "ok-proj",
        "--capabilities=posture,control-plane",
        "--quota-project=quota-proj",
        "--csv-out=",
    ])

    stdout_text = stdout_buf.getvalue()
    self.assertEqual(len(logsink_paths), 1)
    self.assertIn("/projects/ok-proj:", logsink_paths[0])
    self.assertIn(
        "projects/ok-proj/sinks/_Default [sink disabled]", stdout_text
    )
    self.assertIn(
        "Cloud Logging sink exclusion check was skipped for 1 scope(s) due to"
        " Cloud Asset Inventory errors (projects/denied-proj)",
        stdout_text,
    )
    self.assertIn("(1 skipped)", stdout_text)

  def test_main_skips_logsink_query_when_control_plane_excluded_or_org_empty(
      self,
  ):
    self._patch_auth("quota-proj")
    queried_urls: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      queried_urls.append(url)
      return {"results": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    self._stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    for name, argv in (
        (
            "control_plane_not_selected",
            ["--projects", "prod-app", "--capabilities=posture", "--csv-out="],
        ),
        (
            "empty_org_zero_active_projects",
            [
                "--organization=123456",
                "--capabilities=control-plane",
                "--csv-out=",
            ],
        ),
    ):
      with self.subTest(name):
        queried_urls.clear()
        scc_cost_estimator.main(argv)
        self.assertFalse(
            any("logging.googleapis.com%2FLogSink" in u for u in queried_urls)
        )

  def test_discover_org_projects_ignores_display_name_and_falls_back_to_number(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "search_cai_assets",
            autospec=True,
            spec_set=True,
            return_value=[
                {
                    "name": (
                        "//cloudresourcemanager.googleapis.com/projects/555"
                    ),
                    "displayName": "Alpha Human Name",
                    "state": "ACTIVE",
                    "additionalAttributes": {"projectId": "alpha-proj"},
                },
                {
                    "name": (
                        "//cloudresourcemanager.googleapis.com/projects/"
                        "987654321098"
                    ),
                    "project": "projects/987654321098",
                    "displayName": "Posture Golden Project",
                    "state": "ACTIVE",
                },
                {
                    "name": None,
                    "project": "projects/777777",
                    "displayName": "Null Name Project",
                    "state": "ACTIVE",
                    "additionalAttributes": {"projectId": "Bad Space ID"},
                },
                {
                    "name": (
                        "//cloudresourcemanager.googleapis.com/projects/666"
                    ),
                    "project": "projects/666",
                    "displayName": "deleted-proj",
                    "state": "DELETE_REQUESTED",
                    "additionalAttributes": {"projectId": "deleted-proj"},
                },
            ],
        )
    )

    projects = scc_cost_estimator.discover_org_projects(
        "organizations/123", "tok", "quota-proj"
    )

    self.assertDictEqual(
        projects,
        {
            "projects/555": "alpha-proj",
            "projects/987654321098": "987654321098",
            "projects/777777": "777777",
        },
    )

  def test_api_get_wraps_network_and_midstream_errors_after_retries(self):
    mock_sleep = self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )

    with self.subTest("url_error_exhausts_retries"):
      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=urllib.error.URLError("DNS lookup failed"),
      ) as mock_urlopen:
        with self.assertRaisesRegex(RuntimeError, "Network error querying"):
          scc_cost_estimator.api_get(
              "https://cloudasset.googleapis.com/v1/x", "t", "q"
          )
        self.assertEqual(
            mock_urlopen.call_count, scc_cost_estimator.MAX_API_RETRIES + 1
        )
        self.assertEqual(
            mock_sleep.call_count, scc_cost_estimator.MAX_API_RETRIES
        )

    with self.subTest("incomplete_read_and_connection_reset_retry_cleanly"):
      broken_stream_1 = mock.MagicMock()
      broken_stream_1.read.side_effect = http.client.IncompleteRead(b"part")
      broken_stream_1.__enter__.return_value = broken_stream_1
      broken_stream_1.__exit__.return_value = False

      broken_stream_2 = mock.MagicMock()
      broken_stream_2.read.side_effect = ConnectionResetError("reset")
      broken_stream_2.__enter__.return_value = broken_stream_2
      broken_stream_2.__exit__.return_value = False

      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=[
              broken_stream_1,
              broken_stream_2,
              _json_response({"results": [{"id": "recovered"}]}),
          ],
      ) as mock_urlopen:
        payload = scc_cost_estimator.api_get(
            "https://cloudasset.googleapis.com/v1/x", "t", ""
        )
        self.assertEqual(payload, {"results": [{"id": "recovered"}]})
        self.assertEqual(mock_urlopen.call_count, 3)
        req_sent = mock_urlopen.call_args_list[0].args[0]
        self.assertFalse(req_sent.has_header("X-Goog-User-Project"))

  def test_api_get_retries_429_and_503_then_succeeds(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=[
                _http_error(url, 429, "rate limit"),
                _http_error(url, 503, "unavailable"),
                _json_response({"results": [{"id": "ok"}]}),
            ],
        )
    )

    payload = scc_cost_estimator.api_get(url, "tok", "quota")

    self.assertEqual(payload, {"results": [{"id": "ok"}]})
    self.assertEqual(mock_urlopen.call_count, 3)

  def test_api_get_raises_permission_denied_immediately_on_403(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=_http_error(url, 403, "forbidden"),
        )
    )

    with self.assertRaisesRegex(
        scc_cost_estimator.PermissionDeniedError, "HTTP 403"
    ):
      scc_cost_estimator.api_get(url, "tok", "quota")
    self.assertEqual(mock_urlopen.call_count, 1)

  def test_api_get_refreshes_on_401_even_at_max_retries_and_reuses(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_token = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="refreshed-token",
        )
    )
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=[
                _http_error(url, 429, "rate limit 1"),
                _http_error(url, 429, "rate limit 2"),
                _http_error(url, 429, "rate limit 3"),
                _http_error(url, 401, "expired at max retry"),
                _json_response({"ok": True}),
                _json_response({"ok": "second-call"}),
            ],
        )
    )

    first = scc_cost_estimator.api_get(url, "stale-token", "quota")
    second = scc_cost_estimator.api_get(url, "stale-token", "quota")

    self.assertEqual(first, {"ok": True})
    self.assertEqual(second, {"ok": "second-call"})
    mock_token.assert_called_once()
    self.assertEqual(mock_urlopen.call_count, 6)
    req_last = mock_urlopen.call_args_list[5].args[0]
    self.assertEqual(
        req_last.get_header("Authorization"), "Bearer refreshed-token"
    )

  def test_api_get_unchanged_token_on_401_does_not_retry_and_raises(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_token = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="same-stale-token",
        )
    )
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=_http_error(url, 401, "still invalid"),
        )
    )

    with self.assertRaisesRegex(
        scc_cost_estimator.AuthenticationError, "HTTP 401"
    ):
      scc_cost_estimator.api_get(url, "same-stale-token", "quota")
    self.assertEqual(
        mock_token.call_args_list,
        [mock.call(), mock.call(prefer_adc=True)],
    )
    self.assertEqual(mock_urlopen.call_count, 1)

  def test_api_get_cba_401_falls_back_to_adc_and_persists_adc_mode(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_token = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            side_effect=["adc-token-1", "adc-token-2"],
        )
    )
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=[
                _http_error(
                    url, 401, '{"reason": "ACCESS_TOKEN_TYPE_UNSUPPORTED"}'
                ),
                _json_response({"ok": "via-adc-1"}),
                _http_error(url, 401, "adc-token-1 expired"),
                _json_response({"ok": "via-adc-2"}),
            ],
        )
    )

    first = scc_cost_estimator.api_get(url, "cba-user-token", "quota")
    second = scc_cost_estimator.api_get(url, "cba-user-token", "quota")

    self.assertEqual(first, {"ok": "via-adc-1"})
    self.assertEqual(second, {"ok": "via-adc-2"})
    self.assertEqual(
        mock_token.call_args_list,
        [mock.call(prefer_adc=True), mock.call(prefer_adc=True)],
    )
    self.assertEqual(mock_urlopen.call_count, 4)

  def test_api_get_cba_401_without_adc_raises_adc_login_guidance(self):
    self._stack.enter_context(
        mock.patch.object(time, "sleep", autospec=True, spec_set=True)
    )
    url = "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"
    mock_token = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="cba-user-token",
        )
    )
    mock_urlopen = self._stack.enter_context(
        mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=_http_error(
                url, 401, '{"reason": "ACCESS_TOKEN_TYPE_UNSUPPORTED"}'
            ),
        )
    )

    for _ in range(2):
      with self.assertRaisesRegex(
          scc_cost_estimator.AuthenticationError,
          r"Certificate-Based.*gcloud auth application-default login",
      ):
        scc_cost_estimator.api_get(url, "cba-user-token", "quota")
    mock_token.assert_called_once_with(prefer_adc=True)
    self.assertEqual(mock_urlopen.call_count, 1)

  def test_get_access_token_prefers_user_auth_then_adc_and_raises_if_missing(
      self,
  ):
    with self.subTest("prefers_user_credentials_without_calling_adc"):
      completed = subprocess.CompletedProcess(
          args=["gcloud", "auth", "print-access-token"],
          returncode=0,
          stdout="user-session-token\n",
          stderr="",
      )
      with mock.patch.object(
          subprocess,
          "run",
          autospec=True,
          spec_set=True,
          return_value=completed,
      ) as mock_run:
        self.assertEqual(
            scc_cost_estimator.get_access_token(), "user-session-token"
        )
        mock_run.assert_called_once_with(
            ["gcloud", "auth", "print-access-token"],
            capture_output=True,
            text=True,
            check=True,
        )

    with self.subTest("prefer_adc_queries_adc_before_user_credentials"):
      adc_completed = subprocess.CompletedProcess(
          args=["gcloud", "auth", "application-default", "print-access-token"],
          returncode=0,
          stdout="adc-first-token\n",
          stderr="",
      )
      with mock.patch.object(
          subprocess,
          "run",
          autospec=True,
          spec_set=True,
          return_value=adc_completed,
      ) as mock_run:
        self.assertEqual(
            scc_cost_estimator.get_access_token(prefer_adc=True),
            "adc-first-token",
        )
        mock_run.assert_called_once_with(
            ["gcloud", "auth", "application-default", "print-access-token"],
            capture_output=True,
            text=True,
            check=True,
        )

    with self.subTest("falls_back_to_adc_when_user_auth_unavailable"):
      adc_completed = subprocess.CompletedProcess(
          args=["gcloud", "auth", "application-default", "print-access-token"],
          returncode=0,
          stdout="adc-token\n",
          stderr="",
      )
      with mock.patch.object(
          subprocess,
          "run",
          autospec=True,
          spec_set=True,
          side_effect=[
              subprocess.CalledProcessError(1, ["gcloud"]),
              adc_completed,
          ],
      ) as mock_run:
        self.assertEqual(scc_cost_estimator.get_access_token(), "adc-token")
        self.assertEqual(mock_run.call_count, 2)

    with self.subTest("raises_runtime_error_when_gcloud_missing"):
      with mock.patch.object(
          subprocess,
          "run",
          autospec=True,
          spec_set=True,
          side_effect=FileNotFoundError("gcloud"),
      ):
        with self.assertRaisesRegex(
            RuntimeError, "Failed to obtain access token from gcloud"
        ):
          scc_cost_estimator.get_access_token()

  def test_collect_project_telemetry_filters_gke_nodes_without_group_by(
      self,
  ):
    recorded_queries: list[dict[str, list[str]]] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
      recorded_queries.append(params)
      metric_filter = params.get("filter", [""])[0]
      # 15 daily points, each summing 288 five-minute buckets (24h * 12/h).
      if (
          "reserved_cores" in metric_filter
          and "goog-k8s-cluster-name" not in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 50.0 * 288.0}} for _ in range(15)
                ]
            }]
        }
      if (
          "reserved_cores" in metric_filter
          and 'monitoring.regex.full_match(".+")' in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 30.0 * 288.0}} for _ in range(15)
                ]
            }]
        }
      if "reserved_cores" in metric_filter and '="ap-cluster"' in metric_filter:
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 20.0 * 288.0}} for _ in range(15)
                ]
            }]
        }
      if "request_cores" in metric_filter:
        return {
            "timeSeries": [
                {
                    "resource": {"labels": {"cluster_name": "ap-cluster"}},
                    "points": [
                        {"value": {"doubleValue": 12.0 * 144.0}}
                        for _ in range(15)
                    ],
                },
                {
                    "resource": {"labels": {"cluster_name": "std-cluster"}},
                    "points": [
                        {"value": {"doubleValue": 8.0 * 288.0}}
                        for _ in range(15)
                    ],
                },
                {
                    "resource": {"labels": {}},
                    "points": [
                        {"value": {"doubleValue": 99.0 * 288.0}}
                        for _ in range(15)
                    ],
                },
                {
                    "resource": {"labels": {"cluster_name": ""}},
                    "points": [
                        {"value": {"doubleValue": 50.0 * 288.0}}
                        for _ in range(15)
                    ],
                },
            ]
        }
      if "allocation_time" in metric_filter:
        return {
            "timeSeries": [
                {
                    "resource": {"type": res_type},
                    "points": [{"value": {"doubleValue": 324000.0}}],
                }
                for res_type in (
                    "cloud_run_revision",
                    "cloud_run_job",
                    "cloud_run_worker_pool",
                    "cloud_run_instance",
                )
            ]
        }
      if "log_entry_count" in metric_filter:
        return {
            "timeSeries": [{
                "metric": {
                    "labels": {"log": "cloudaudit.googleapis.com/data_access"}
                },
                "points": [{"value": {"int64Value": "5000000"}}],
            }]
        }
      return {"timeSeries": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )

    telemetry = scc_cost_estimator.collect_project_telemetry(
        project_id="mixed-gke-proj",
        autopilot_clusters={"ap-cluster"},
        lookback_days=15,
        token="tok",
        quota_project="quota-proj",
        capabilities={"workload", "control-plane"},
    )

    # 15d=360h: GCE=(50-30)=20, GKE=(30-20)+(12*0.5)=16, Cloud Run=4*90h/360h=1.
    self.assertAlmostEqual(telemetry["gce_vcpus"], 20.0)
    self.assertAlmostEqual(telemetry["gke_vcpus"], 16.0)
    self.assertAlmostEqual(telemetry["crun_vcpus"], 1.0)
    self.assertEqual(telemetry["logs"]["data_access"], 10_000_000)
    self.assertFalse(telemetry["monitoring_error"])
    self.assertFalse(telemetry["permission_denied"])
    self.assertEqual(telemetry["monitoring_error_detail"], "")
    self.assertEqual(len(recorded_queries), 6)
    for params in recorded_queries[:4]:
      self.assertEqual(params.get("aggregation.alignmentPeriod"), ["300s"])
      self.assertEqual(
          params.get("aggregation.perSeriesAligner"), ["ALIGN_MEAN"]
      )
      self.assertEqual(
          params.get("aggregation.crossSeriesReducer"), ["REDUCE_SUM"]
      )
      self.assertEqual(
          params.get("secondaryAggregation.alignmentPeriod"), ["86400s"]
      )
      self.assertEqual(
          params.get("secondaryAggregation.perSeriesAligner"), ["ALIGN_SUM"]
      )
      self.assertNotIn("secondaryAggregation.crossSeriesReducer", params)
    for params in recorded_queries[:3]:
      self.assertNotIn("aggregation.groupByFields", params)
    vm_base = (
        'metric.type="compute.googleapis.com/instance/cpu/reserved_cores" AND'
        ' resource.type="gce_instance" AND'
        ' NOT metric.labels.instance_name=starts_with("aef-")'
    )
    self.assertEqual(recorded_queries[0].get("filter"), [vm_base])
    self.assertEqual(
        recorded_queries[1].get("filter"),
        [
            f"{vm_base} AND"
            ' metadata.user_labels."goog-k8s-cluster-name"'
            '=monitoring.regex.full_match(".+")'
        ],
    )
    self.assertEqual(
        recorded_queries[2].get("filter"),
        [
            f"{vm_base} AND"
            ' metadata.user_labels."goog-k8s-cluster-name"="ap-cluster"'
        ],
    )
    ap_filter = recorded_queries[3].get("filter", [""])[0]
    self.assertIn('resource.label.namespace_name!="kube-system"', ap_filter)
    self.assertIn(
        'NOT resource.label.namespace_name=starts_with("gke-")', ap_filter
    )
    crun_params = recorded_queries[4]
    self.assertEqual(
        crun_params.get("filter"),
        ['metric.type="run.googleapis.com/container/cpu/allocation_time"'],
    )
    self.assertEqual(
        crun_params.get("aggregation.perSeriesAligner"), ["ALIGN_SUM"]
    )
    self.assertEqual(crun_params.get("aggregation.alignmentPeriod"), ["86400s"])
    self.assertNotIn("secondaryAggregation.alignmentPeriod", crun_params)
    self.assertNotIn("secondaryAggregation.perSeriesAligner", crun_params)
    self.assertEqual(
        recorded_queries[5].get("aggregation.alignmentPeriod"), ["1296000s"]
    )

  def test_collect_project_telemetry_paginates_and_logs_warning_on_runtime_error(
      self,
  ):
    with self.subTest(
        "paginates_allocation_time_and_logs_when_queries_succeed"
    ):

      def fake_paginated_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        metric_filter = params.get("filter", [""])[0]
        page_token = params.get("pageToken", [""])[0]
        if "allocation_time" in metric_filter:
          self.assertNotIn("resource.type", metric_filter)
          if not page_token:
            return {
                "timeSeries": [
                    {
                        "resource": {"type": "cloud_run_revision"},
                        "points": [{"value": {"doubleValue": 54000.0}}],
                    },
                    {
                        "resource": {"type": "cloud_run_job"},
                        "points": [{"value": {"doubleValue": 54000.0}}],
                    },
                ],
                "nextPageToken": "crun-page-2",
            }
          return {
              "timeSeries": [
                  {
                      "resource": {"type": "cloud_run_worker_pool"},
                      "points": [{"value": {"doubleValue": 108000.0}}],
                  },
                  {
                      "resource": {"type": "cloud_run_instance"},
                      "points": [{"value": {"doubleValue": 108000.0}}],
                  },
              ]
          }
        if "log_entry_count" in metric_filter:
          if not page_token:
            return {
                "timeSeries": [{
                    "metric": {
                        "labels": {"log": "cloudaudit.googleapis.com/activity"}
                    },
                    "points": [{"value": {"int64Value": "1000000"}}],
                }],
                "nextPageToken": "page-2",
            }
          return {
              "timeSeries": [{
                  "metric": {
                      "labels": {"log": "cloudaudit.googleapis.com/data_access"}
                  },
                  "points": [{"value": {"int64Value": "3000000"}}],
              }],
          }
        return {"timeSeries": []}

      stderr_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_paginated_api_get,
            )
        )
        stack.enter_context(contextlib.redirect_stderr(stderr_buf))
        telemetry = scc_cost_estimator.collect_project_telemetry(
            project_id="paginated-proj",
            autopilot_clusters=set(),
            lookback_days=30,
            token="tok",
            quota_project="quota-proj",
            capabilities={"workload", "control-plane"},
        )

      # (54000 + 54000 + 108000 + 108000) / 3600 = 90.0 vCPU-h / 720h = 0.125
      self.assertAlmostEqual(telemetry["crun_vcpus"], 0.125)
      self.assertEqual(telemetry["gce_vcpus"], 0.0)
      self.assertEqual(telemetry["gke_vcpus"], 0.0)
      self.assertEqual(telemetry["logs"]["admin_activity"], 1_000_000)
      self.assertEqual(telemetry["logs"]["data_access"], 3_000_000)
      self.assertFalse(telemetry["monitoring_error"])
      self.assertFalse(telemetry["permission_denied"])
      self.assertEqual(telemetry["monitoring_error_detail"], "")
      self.assertEqual(stderr_buf.getvalue(), "")

    with self.subTest("runtime_error_zeros_row_and_sets_monitoring_error"):

      def fake_failing_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        metric_filter = params.get("filter", [""])[0]
        if (
            "reserved_cores" in metric_filter
            and "goog-k8s-cluster-name" not in metric_filter
        ):
          return {
              "timeSeries": [{"points": [{"value": {"doubleValue": 2880.0}}]}]
          }
        if (
            "reserved_cores" in metric_filter
            or "allocation_time" in metric_filter
        ):
          return {"timeSeries": []}
        raise RuntimeError("HTTP 500 Internal Server Error")

      stderr_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_failing_api_get,
            )
        )
        stack.enter_context(contextlib.redirect_stderr(stderr_buf))
        telemetry = scc_cost_estimator.collect_project_telemetry(
            project_id="paginated-proj",
            autopilot_clusters=set(),
            lookback_days=1,
            token="tok",
            quota_project="quota-proj",
            capabilities={"workload", "control-plane"},
        )

      self.assertEqual(telemetry["gce_vcpus"], 0.0)
      self.assertEqual(telemetry["gke_vcpus"], 0.0)
      self.assertEqual(telemetry["crun_vcpus"], 0.0)
      self.assertEqual(
          telemetry["logs"],
          {key: 0 for _, key in scc_cost_estimator.STREAM_LABELS},
      )
      self.assertTrue(telemetry["monitoring_error"])
      self.assertEqual(
          telemetry["monitoring_error_detail"],
          "HTTP 500 Internal Server Error",
      )
      self.assertFalse(telemetry["permission_denied"])
      self.assertIn(
          "WARNING: Failed to query Cloud Monitoring for project"
          " 'paginated-proj'",
          stderr_buf.getvalue(),
      )

    with self.subTest("permission_denied_raises_formatted_error"):
      with mock.patch.object(
          scc_cost_estimator,
          "api_get",
          autospec=True,
          spec_set=True,
          side_effect=scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 PERMISSION_DENIED"
          ),
      ):
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, "roles/monitoring.viewer"
        ):
          scc_cost_estimator.collect_project_telemetry(
              project_id="denied-proj",
              autopilot_clusters=set(),
              lookback_days=1,
              token="tok",
              quota_project="quota-proj",
              capabilities={"workload", "control-plane"},
          )

  def test_main_deduplicates_error_autopilot_cluster_nodes_without_counting_in_posture(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        if "container.googleapis.com/Cluster" not in params.get(
            "assetTypes", []
        ):
          return {"results": []}
        return {
            "results": [{
                "name": (
                    "//container.googleapis.com/projects/ap-proj/locations/"
                    "us-central1/clusters/ap-error"
                ),
                "assetType": "container.googleapis.com/Cluster",
                "project": "projects/111",
                "displayName": "ap-error",
                "state": "ERROR",
                "versionedResources": [{
                    "resource": {
                        "status": "ERROR",
                        "autopilot": {"enabled": True},
                    }
                }],
            }]
        }
      metric_filter = params.get("filter", [""])[0]
      if "reserved_cores" in metric_filter:
        self.assertNotIn("aggregation.groupByFields", params)
        self.assertEqual(params.get("aggregation.alignmentPeriod"), ["300s"])
        self.assertEqual(
            params.get("aggregation.perSeriesAligner"), ["ALIGN_MEAN"]
        )
        self.assertEqual(
            params.get("secondaryAggregation.alignmentPeriod"), ["86400s"]
        )
        self.assertEqual(
            params.get("secondaryAggregation.perSeriesAligner"), ["ALIGN_SUM"]
        )
        if (
            "goog-k8s-cluster-name" not in metric_filter
            or 'monitoring.regex.full_match(".+")' in metric_filter
            or '="ap-error"' in metric_filter
        ):
          return {
              "timeSeries": [{
                  "points": [
                      {"value": {"doubleValue": 20.0 * 288.0}}
                      for _ in range(30)
                  ]
              }]
          }
      if "request_cores" in metric_filter:
        self.assertEqual(params.get("aggregation.alignmentPeriod"), ["300s"])
        self.assertEqual(
            params.get("secondaryAggregation.alignmentPeriod"), ["86400s"]
        )
        self.assertEqual(
            params.get("secondaryAggregation.perSeriesAligner"), ["ALIGN_SUM"]
        )
        return {
            "timeSeries": [{
                "resource": {"labels": {"cluster_name": "ap-error"}},
                "points": [
                    {"value": {"doubleValue": 8.0 * 288.0}} for _ in range(30)
                ],
            }]
        }
      return {"timeSeries": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    scc_cost_estimator.main([
        "--projects=ap-proj",
        "--capabilities=posture,workload",
        "--csv-out=",
    ])

    report = stdout_buf.getvalue()
    self.assertIn("SUBTOTAL (Posture Management):", report)
    self.assertIn("Total Estimated Billed vCPU-Months: 8.00 vCPUs", report)
    self.assertIn("$      12.00 / month", report)

  def test_manual_mode_computes_estimate_without_api_calls(self):
    mock_api = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator, "api_get", autospec=True, spec_set=True
        )
    )
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))

    scc_cost_estimator.main([
        "--manual",
        "--vms=10",
        "--buckets=200",
        "--gce-vcpus=600",
        "--log-events-millions=25",
    ])

    mock_api.assert_not_called()
    report = stdout_buf.getvalue()
    with self.subTest("uses_manual_forecast_label"):
      self.assertIn("Forecasted Log Events (Manual)", report)
      self.assertNotIn("Admin Activity Audit Logs", report)
      self.assertNotIn("Foundational log sources", report)
    with self.subTest("computes_total_monthly_cost"):
      # Posture: $45.00 + Workload: $825.00 + Control Plane: $12.50 = $882.50
      self.assertIn("$     882.50 / month", report)

  def test_manual_mode_agent_platform_flags_and_report_labels(self):
    mock_api = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator, "api_get", autospec=True, spec_set=True
        )
    )
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))

    scc_cost_estimator.main([
        "--manual",
        "--capabilities=posture",
        "--agent-platform-endpoints=4",
        "--agent-platform-reasoning-engines=2",
    ])

    mock_api.assert_not_called()
    report = stdout_buf.getvalue()
    with self.subTest("renders_agent_platform_posture_rows"):
      self.assertIn(
          "  Agent Platform Endpoints                            4      1:1"
          "       4.00 $      15.00",
          report,
      )
      self.assertIn(
          "  Agent Platform Reasoning Engines                    2      1:1"
          "       2.00 $       7.50",
          report,
      )
    with self.subTest("computes_agent_platform_aru_and_cost"):
      # (4 + 2) ARU * $3.75 = $22.50
      self.assertIn(
          f"  {'SUBTOTAL (Posture Management):':<62}       6.00 $      22.50",
          report,
      )
      self.assertIn("$      22.50 / month", report)

  def test_report_labels_fit_table_column_width(self):
    for label, _, _, _ in scc_cost_estimator.POSTURE_CATEGORIES:
      with self.subTest(posture_label=label):
        self.assertLessEqual(len(label), 42)
    for label, _ in scc_cost_estimator.STREAM_LABELS:
      with self.subTest(stream_label=label):
        self.assertLessEqual(len(label), 42)

  def test_main_org_mode_excludes_deleted_projects_and_writes_csv(self):
    temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
    csv_path = os.path.join(temp_dir, "estimate.csv")
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    mock_gcloud = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "_run_gcloud",
            autospec=True,
            spec_set=True,
            return_value="(unset)",
        )
    )
    seen_quotas: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, quota_project: str
    ) -> dict[str, Any]:
      seen_quotas.append(quota_project)
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        asset_types = params.get("assetTypes", [])
        if asset_types == ["cloudresourcemanager.googleapis.com/Project"]:
          return {
              "results": [
                  {
                      "name": (
                          "//cloudresourcemanager.googleapis.com/projects/111"
                      ),
                      "project": "projects/111",
                      "displayName": "Prod App Human Name",
                      "state": "ACTIVE",
                      "additionalAttributes": {"projectId": "prod-app"},
                  },
                  {
                      "name": (
                          "//cloudresourcemanager.googleapis.com/projects/999"
                      ),
                      "project": "projects/999",
                      "displayName": "deleted-app",
                      "state": "DELETE_REQUESTED",
                      "additionalAttributes": {"projectId": "deleted-app"},
                  },
              ]
          }
        if asset_types == ["logging.googleapis.com/LogSink"]:
          return {"results": []}
        if "compute.googleapis.com/Instance" in asset_types:
          return {
              "results": [
                  {
                      "name": (
                          "//compute.googleapis.com/projects/prod-app/"
                          "instances/vm-1"
                      ),
                      "assetType": "compute.googleapis.com/Instance",
                      "project": "projects/111",
                      "state": "RUNNING",
                  },
                  {
                      "name": (
                          "//compute.googleapis.com/projects/deleted-app/"
                          "instances/vm-2"
                      ),
                      "assetType": "compute.googleapis.com/Instance",
                      "project": "projects/999",
                      "state": "RUNNING",
                  },
              ]
          }
        return {"results": []}
      if "log_entry_count" in params.get("filter", [""])[0]:
        return {
            "timeSeries": [{
                "metric": {
                    "labels": {"log": "cloudaudit.googleapis.com/activity"}
                },
                "points": [{"value": {"int64Value": "2000000"}}],
            }]
        }
      return {"timeSeries": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    scc_cost_estimator.main(["--organization=123456", f"--csv-out={csv_path}"])

    self.assertEqual(
        mock_gcloud.call_args_list,
        [
            mock.call("config", "get-value", "billing/quota_project"),
            mock.call("config", "get-value", "project"),
        ],
    )
    self.assertEqual(seen_quotas[:5], ["", "", "", "", ""])
    self.assertEqual(set(seen_quotas[5:]), {"prod-app"})
    self.assertIn("$       4.75 / month", stdout_buf.getvalue())
    with open(csv_path, encoding="utf-8") as csv_file:
      csv_lines = csv_file.read().strip().splitlines()
    self.assertEqual(len(csv_lines), 2)
    self.assertEqual(
        csv_lines[0],
        "Project ID,Posture Units,Posture Cost ($),Workload GCE vCPUs,"
        "Workload GKE vCPUs,Workload Cloud Run vCPUs,Workload Cost ($),"
        "Control Plane Events (M),Control Plane Cost ($),"
        "Total Estimated Monthly Cost ($),Status",
    )
    self.assertEqual(
        csv_lines[1],
        "prod-app,1.00,3.75,0.00,0.00,0.00,0.00,2.00,1.00,4.75,OK",
    )

  def test_quota_project_normalization_and_lazy_gcloud_lookup(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    mock_gcloud = self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "_run_gcloud",
            autospec=True,
            spec_set=True,
            return_value="should-not-be-called",
        )
    )
    seen_calls: list[tuple[str, str]] = []

    def fake_api_get(
        url: str, unused_token: str, quota_project: str
    ) -> dict[str, Any]:
      seen_calls.append((urllib.parse.urlparse(url).path, quota_project))
      return {"results": [], "timeSeries": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    self._stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    scc_cost_estimator.main([
        "--organization=organizations/123456",
        "--quota-project=  projects/my-quota-proj  ",
        "--capabilities=posture",
        "--csv-out=",
    ])
    scc_cost_estimator.main([
        "--projects",
        "projects/proj-one,example.com:legacy-proj",
        "proj-three",
        "--capabilities=posture",
        "--csv-out=",
    ])

    mock_gcloud.assert_not_called()
    self.assertEqual(
        seen_calls,
        [
            ("/v1/organizations/123456:searchAllResources", "my-quota-proj"),
            ("/v1/organizations/123456:searchAllResources", "my-quota-proj"),
            ("/v1/organizations/123456:searchAllResources", "my-quota-proj"),
            ("/v1/organizations/123456:searchAllResources", "my-quota-proj"),
            ("/v1/projects/proj-one:searchAllResources", "proj-one"),
            ("/v1/projects/proj-one:searchAllResources", "proj-one"),
            ("/v1/projects/proj-one:searchAllResources", "proj-one"),
            (
                "/v1/projects/example.com:legacy-proj:searchAllResources",
                "example.com:legacy-proj",
            ),
            (
                "/v1/projects/example.com:legacy-proj:searchAllResources",
                "example.com:legacy-proj",
            ),
            (
                "/v1/projects/example.com:legacy-proj:searchAllResources",
                "example.com:legacy-proj",
            ),
            ("/v1/projects/proj-three:searchAllResources", "proj-three"),
            ("/v1/projects/proj-three:searchAllResources", "proj-three"),
            ("/v1/projects/proj-three:searchAllResources", "proj-three"),
        ],
    )

  def test_posture_cai_queries_split_lightweight_and_detailed_read_masks(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    recorded_queries: list[tuple[tuple[str, ...], str]] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      if "searchAllResources" not in parsed.path:
        return {"timeSeries": []}
      params = urllib.parse.parse_qs(parsed.query)
      asset_types = tuple(params.get("assetTypes", ()))
      read_mask = params.get("readMask", [""])[0]
      recorded_queries.append((asset_types, read_mask))
      if "compute.googleapis.com/Instance" in asset_types:
        return {
            "results": [
                {
                    "assetType": "compute.googleapis.com/Instance",
                    "state": "RUNNING",
                    "labels": {"env": "prod"},
                },
                {
                    "assetType": "compute.googleapis.com/Instance",
                    "state": "RUNNING",
                    "labels": {"goog-gke-node": ""},
                },
            ]
        }
      results = []
      if "container.googleapis.com/Cluster" in asset_types:
        results.append({
            "assetType": "container.googleapis.com/Cluster",
            "state": "RUNNING",
        })
      if "aiplatform.googleapis.com/Endpoint" in asset_types:
        results.append({
            "assetType": "aiplatform.googleapis.com/Endpoint",
            "versionedResources": [{
                "resource": {
                    "deployedModels": [{
                        "id": "m1",
                        "dedicatedResources": {"minReplicaCount": 0},
                    }]
                }
            }],
        })
      return {"results": results}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    labeled_mask = "name,assetType,project,state,labels"
    detailed_mask = (
        "name,assetType,project,displayName,labels,state,versionedResources"
    )
    with self.subTest("posture_only_keeps_clusters_lightweight"):
      recorded_queries.clear()
      stdout_buf = io.StringIO()
      with contextlib.redirect_stdout(stdout_buf):
        scc_cost_estimator.main([
            "--projects=prod-app",
            "--capabilities=posture",
            "--csv-out=",
        ])
      self.assertEqual(
          recorded_queries,
          [
              (
                  scc_cost_estimator.POSTURE_LIGHTWEIGHT_ASSET_TYPES,
                  "name,assetType,project,state",
              ),
              (
                  ("compute.googleapis.com/Instance",),
                  labeled_mask,
              ),
              (
                  (
                      "run.googleapis.com/Service",
                      "aiplatform.googleapis.com/Endpoint",
                  ),
                  detailed_mask,
              ),
          ],
      )
      self.assertIn(
          "container.googleapis.com/Cluster",
          scc_cost_estimator.POSTURE_LIGHTWEIGHT_ASSET_TYPES,
      )
      self.assertNotIn(
          "compute.googleapis.com/Instance",
          scc_cost_estimator.POSTURE_LIGHTWEIGHT_ASSET_TYPES,
      )
      self.assertEqual(
          scc_cost_estimator.POSTURE_LABELED_ASSET_TYPES,
          ("compute.googleapis.com/Instance",),
      )
      self.assertEqual(
          len(scc_cost_estimator.POSTURE_LIGHTWEIGHT_ASSET_TYPES), 5
      )
      # 1 standalone VM (GKE node excluded) + 1 GKE Cluster +
      # 1 scaled-to-zero Agent Platform Endpoint = 3 ARU * $3.75 = $11.25
      self.assertIn("$      11.25 / month", stdout_buf.getvalue())
      self.assertIn(
          "Lookback Period: Current Active Asset Snapshot",
          stdout_buf.getvalue(),
      )

    with self.subTest("posture_and_workload_moves_clusters_to_detailed"):
      recorded_queries.clear()
      with contextlib.redirect_stdout(io.StringIO()):
        scc_cost_estimator.main([
            "--projects=prod-app",
            "--capabilities=posture,workload",
            "--csv-out=",
        ])
      self.assertEqual(
          recorded_queries,
          [
              (
                  (
                      "storage.googleapis.com/Bucket",
                      "cloudfunctions.googleapis.com/Function",
                      "appengine.googleapis.com/Application",
                      "aiplatform.googleapis.com/ReasoningEngine",
                  ),
                  "name,assetType,project,state",
              ),
              (
                  ("compute.googleapis.com/Instance",),
                  labeled_mask,
              ),
              (
                  (
                      "run.googleapis.com/Service",
                      "aiplatform.googleapis.com/Endpoint",
                      "container.googleapis.com/Cluster",
                  ),
                  detailed_mask,
              ),
          ],
      )

    with self.subTest("workload_only_queries_only_detailed_clusters"):
      recorded_queries.clear()
      stdout_buf = io.StringIO()
      with contextlib.redirect_stdout(stdout_buf):
        scc_cost_estimator.main([
            "--projects=prod-app",
            "--capabilities=workload",
            "--csv-out=",
        ])
      self.assertEqual(
          recorded_queries,
          [(("container.googleapis.com/Cluster",), detailed_mask)],
      )
      self.assertIn(
          "Lookback Period: Past 30 Days (Extrapolated to 30-Day Month)",
          stdout_buf.getvalue(),
      )

    with self.subTest("control_plane_only_uses_lookback_label"):
      stdout_buf = io.StringIO()
      with contextlib.redirect_stdout(stdout_buf):
        scc_cost_estimator.main([
            "--projects=prod-app",
            "--capabilities=control-plane",
            "--csv-out=",
        ])
      self.assertIn(
          "Lookback Period: Past 30 Days (Extrapolated to 30-Day Month)",
          stdout_buf.getvalue(),
      )

  def test_multi_project_cai_403_is_order_independent_and_flags_report_and_csv(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    queried_paths: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      queried_paths.append(parsed.path)
      if "/projects/denied-proj:" in parsed.path:
        raise scc_cost_estimator.PermissionDeniedError(
            "HTTP 403 PERMISSION_DENIED"
        )
      params = urllib.parse.parse_qs(parsed.query)
      if "compute.googleapis.com/Instance" in params.get("assetTypes", []):
        return {
            "results": [{
                "assetType": "compute.googleapis.com/Instance",
                "state": "RUNNING",
            }]
        }
      return {"results": []}

    for project_order in (
        ["denied-proj", "allowed-proj"],
        ["allowed-proj", "denied-proj"],
    ):
      with self.subTest(project_order=project_order):
        queried_paths.clear()
        temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
        csv_path = os.path.join(temp_dir, "posture.csv")
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "api_get",
                  autospec=True,
                  spec_set=True,
                  side_effect=fake_api_get,
              )
          )
          stack.enter_context(contextlib.redirect_stdout(stdout_buf))
          stack.enter_context(contextlib.redirect_stderr(stderr_buf))
          scc_cost_estimator.main([
              "--projects",
              *project_order,
              "--capabilities=posture",
              "--quota-project=quota-proj",
              f"--csv-out={csv_path}",
          ])

        # Denied scope fails on query 1 and skips query 2.
        self.assertEqual(
            sum(1 for path in queried_paths if "denied-proj" in path), 1
        )
        stdout_text = stdout_buf.getvalue()
        self.assertIn("$       3.75 / month", stdout_text)
        self.assertIn("(1 skipped)", stdout_text)
        self.assertIn(
            "WARNING: 1 project(s) skipped for Posture Management due to"
            " HTTP 403 Permission Denied (denied-proj); totals are partial"
            " estimates.",
            stdout_text,
        )
        self.assertIn(
            "Skipping CAI assets for this scope", stderr_buf.getvalue()
        )
        with open(csv_path, encoding="utf-8") as csv_file:
          rows = csv_file.read().strip().splitlines()
        self.assertEqual(len(rows), 3)
        by_proj = {line.split(",", 1)[0]: line for line in rows[1:]}
        self.assertEqual(
            by_proj["denied-proj"],
            "denied-proj,N/A,N/A,N/A,N/A,N/A,N/A,N/A,N/A,N/A,"
            "PERMISSION_DENIED (Posture)",
        )
        self.assertEqual(
            by_proj["allowed-proj"],
            "allowed-proj,1.00,3.75,N/A,N/A,N/A,N/A,N/A,N/A,3.75,OK",
        )

  def test_cai_403_fails_fast_on_global_errors_single_scope_or_all_denied(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    self._stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED"):
      with self.subTest(global_reason=reason):
        with mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=scc_cost_estimator.PermissionDeniedError(
                f"HTTP 403 {reason}"
            ),
        ) as mock_api:
          with self.assertRaisesRegex(
              scc_cost_estimator.PermissionDeniedError, reason
          ):
            scc_cost_estimator.main([
                "--projects",
                "proj-a",
                "proj-b",
                "--capabilities=posture",
                "--quota-project=quota-proj",
                "--csv-out=",
            ])
          self.assertEqual(mock_api.call_count, 1)

    with self.subTest("single_project_iam_403_raises_immediately"):
      with mock.patch.object(
          scc_cost_estimator,
          "api_get",
          autospec=True,
          spec_set=True,
          side_effect=scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 PERMISSION_DENIED"
          ),
      ) as mock_api:
        with self.assertRaises(scc_cost_estimator.PermissionDeniedError):
          scc_cost_estimator.main([
              "--projects=proj-a",
              "--capabilities=posture",
              "--csv-out=",
          ])
        self.assertEqual(mock_api.call_count, 1)

    with self.subTest("all_projects_denied_raises_first_error"):
      stderr_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        mock_api = stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=[
                    scc_cost_estimator.PermissionDeniedError("denied-first"),
                    scc_cost_estimator.PermissionDeniedError("denied-second"),
                ],
            )
        )
        stack.enter_context(contextlib.redirect_stderr(stderr_buf))
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, "denied-first"
        ):
          scc_cost_estimator.main([
              "--projects",
              "proj-a",
              "proj-b",
              "--capabilities=posture",
              "--quota-project=quota-proj",
              "--csv-out=",
          ])
        self.assertEqual(mock_api.call_count, 2)

    with self.subTest("page_two_403_discards_partial_scope_counts"):
      temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
      csv_path = os.path.join(temp_dir, "partial.csv")

      def fake_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        if "/projects/proj-a:" in parsed.path:
          if not params.get("pageToken"):
            return {
                "results": [{
                    "assetType": "compute.googleapis.com/Instance",
                    "state": "RUNNING",
                }],
                "nextPageToken": "page-2",
            }
          raise scc_cost_estimator.PermissionDeniedError("page-2-denied")
        if "compute.googleapis.com/Instance" in params.get("assetTypes", []):
          return {
              "results": [{
                  "assetType": "compute.googleapis.com/Instance",
                  "state": "RUNNING",
              }]
          }
        return {"results": []}

      stdout_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_api_get,
            )
        )
        stack.enter_context(contextlib.redirect_stdout(stdout_buf))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        scc_cost_estimator.main([
            "--projects",
            "proj-a",
            "proj-b",
            "--capabilities=posture",
            "--quota-project=quota-proj",
            f"--csv-out={csv_path}",
        ])
      # Only proj-b's 1 VM is counted ($3.75), not proj-a's page-1 VM.
      self.assertIn("$       3.75 / month", stdout_buf.getvalue())
      with open(csv_path, encoding="utf-8") as csv_file:
        rows = csv_file.read().strip().splitlines()
      self.assertEqual(
          rows[1],
          "proj-a,N/A,N/A,N/A,N/A,N/A,N/A,N/A,N/A,N/A,"
          "PERMISSION_DENIED (Posture)",
      )
      self.assertEqual(
          rows[2], "proj-b,1.00,3.75,N/A,N/A,N/A,N/A,N/A,N/A,3.75,OK"
      )

  def test_multi_project_monitoring_403_is_order_independent_and_flags_csv(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        if "/projects/both-denied:" in parsed.path:
          raise scc_cost_estimator.PermissionDeniedError("cai-denied")
        if "compute.googleapis.com/Instance" in params.get("assetTypes", []):
          return {
              "results": [{
                  "assetType": "compute.googleapis.com/Instance",
                  "state": "RUNNING",
              }]
          }
        return {"results": []}
      if "/projects/mon-denied/" in parsed.path:
        raise scc_cost_estimator.PermissionDeniedError("mon-denied")
      if "/projects/both-denied/" in parsed.path:
        raise scc_cost_estimator.PermissionDeniedError("both-mon-denied")
      metric_filter = params.get("filter", [""])[0]
      if (
          "reserved_cores" in metric_filter
          and "goog-k8s-cluster-name" not in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 10.0 * 288.0}} for _ in range(30)
                ]
            }]
        }
      if "log_entry_count" in metric_filter:
        return {
            "timeSeries": [{
                "metric": {
                    "labels": {"log": "cloudaudit.googleapis.com/activity"}
                },
                "points": [{"value": {"int64Value": "2000000"}}],
            }]
        }
      return {"timeSeries": []}

    for project_order in (
        ["mon-denied", "both-denied", "allowed-proj"],
        ["allowed-proj", "mon-denied", "both-denied"],
    ):
      with self.subTest(project_order=project_order):
        temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
        csv_path = os.path.join(temp_dir, "all_caps_403.csv")
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "api_get",
                  autospec=True,
                  spec_set=True,
                  side_effect=fake_api_get,
              )
          )
          stack.enter_context(contextlib.redirect_stdout(stdout_buf))
          stack.enter_context(contextlib.redirect_stderr(stderr_buf))
          scc_cost_estimator.main([
              "--projects",
              *project_order,
              "--capabilities=posture,workload,control-plane",
              "--quota-project=quota-proj",
              f"--csv-out={csv_path}",
          ])

        stdout_text = stdout_buf.getvalue()
        self.assertIn("(2 skipped)", stdout_text)
        self.assertIn(
            "WARNING: 1 project(s) skipped for Posture Management due to"
            " HTTP 403 Permission Denied (both-denied); totals are partial"
            " estimates.",
            stdout_text,
        )
        self.assertNotIn("GKE Autopilot discovery (CAI)", stdout_text)
        self.assertIn(
            "WARNING: 2 project(s) skipped for Cloud Monitoring"
            " (Workload, Control Plane) due to HTTP 403 Permission Denied"
            " (both-denied, mon-denied); totals are partial estimates.",
            stdout_text,
        )
        with open(csv_path, encoding="utf-8", newline="") as csv_file:
          rows = list(csv.reader(csv_file))
        by_proj = {row[0]: row for row in rows[1:]}
        self.assertEqual(
            by_proj["mon-denied"],
            [
                "mon-denied",
                "1.00",
                "3.75",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "PERMISSION_DENIED (Monitoring)",
            ],
        )
        self.assertEqual(
            by_proj["both-denied"],
            [
                "both-denied",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "PERMISSION_DENIED (Posture, Workload CAI, Monitoring)",
            ],
        )
        self.assertEqual(
            by_proj["allowed-proj"],
            [
                "allowed-proj",
                "1.00",
                "3.75",
                "10.00",
                "0.00",
                "0.00",
                "15.00",
                "2.00",
                "1.00",
                "19.75",
                "OK",
            ],
        )

  def test_monitoring_403_fails_fast_on_global_errors_single_or_all_denied(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    self._stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def make_monitoring_403_fake(reason: str, fail_only_project: str = ""):
      def fake_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        path = urllib.parse.urlparse(url).path
        if "searchAllResources" in path:
          return {"results": []}
        if fail_only_project and f"/projects/{fail_only_project}/" not in path:
          return {"timeSeries": []}
        raise scc_cost_estimator.PermissionDeniedError(f"HTTP 403 {reason}")

      return fake_api_get

    for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED"):
      with self.subTest(global_reason=reason):
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "api_get",
                  autospec=True,
                  spec_set=True,
                  side_effect=make_monitoring_403_fake(
                      reason, fail_only_project="proj-a"
                  ),
              )
          )
          stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
          with self.assertRaisesRegex(
              scc_cost_estimator.PermissionDeniedError, reason
          ):
            scc_cost_estimator.main([
                "--projects",
                "proj-a",
                "proj-b",
                "--capabilities=workload",
                "--quota-project=quota-proj",
                "--csv-out=",
            ])

    with self.subTest("org_mode_empty_quota_project_skips_service_disabled"):
      temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
      csv_path = os.path.join(temp_dir, "org_service_disabled.csv")

      def fake_org_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        if "searchAllResources" in parsed.path:
          if params.get("assetTypes") == [
              "cloudresourcemanager.googleapis.com/Project"
          ]:
            return {
                "results": [
                    {
                        "name": (
                            "//cloudresourcemanager.googleapis.com/projects/111"
                        ),
                        "project": "projects/111",
                        "state": "ACTIVE",
                        "additionalAttributes": {"projectId": "proj-a"},
                    },
                    {
                        "name": (
                            "//cloudresourcemanager.googleapis.com/projects/222"
                        ),
                        "project": "projects/222",
                        "state": "ACTIVE",
                        "additionalAttributes": {"projectId": "proj-b"},
                    },
                ]
            }
          return {"results": []}
        if "/projects/proj-a/" in parsed.path:
          raise scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 SERVICE_DISABLED"
          )
        metric_filter = params.get("filter", [""])[0]
        if (
            "reserved_cores" in metric_filter
            and "goog-k8s-cluster-name" not in metric_filter
        ):
          return {
              "timeSeries": [{
                  "points": [
                      {"value": {"doubleValue": 10.0 * 288.0}}
                      for _ in range(30)
                  ]
              }]
          }
        return {"timeSeries": []}

      stdout_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "_run_gcloud",
                autospec=True,
                spec_set=True,
                return_value="(unset)",
            )
        )
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_org_api_get,
            )
        )
        stack.enter_context(contextlib.redirect_stdout(stdout_buf))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        scc_cost_estimator.main([
            "--organization=123456",
            "--capabilities=workload",
            f"--csv-out={csv_path}",
        ])
      stdout_text = stdout_buf.getvalue()
      self.assertIn("(1 skipped)", stdout_text)
      self.assertIn("$      15.00 / month", stdout_text)
      self.assertIn(
          "WARNING: 1 project(s) skipped for Cloud Monitoring (Workload) due"
          " to HTTP 403 Permission Denied (proj-a); totals are partial"
          " estimates.",
          stdout_text,
      )
      with open(csv_path, encoding="utf-8", newline="") as csv_file:
        rows = list(csv.reader(csv_file))
      by_proj = {row[0]: row for row in rows[1:]}
      self.assertEqual(
          by_proj["proj-a"],
          [
              "proj-a",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "N/A",
              "PERMISSION_DENIED (Monitoring)",
          ],
      )
      self.assertEqual(
          by_proj["proj-b"],
          [
              "proj-b",
              "N/A",
              "N/A",
              "10.00",
              "0.00",
              "0.00",
              "15.00",
              "N/A",
              "N/A",
              "15.00",
              "OK",
          ],
      )

    with self.subTest("single_project_monitoring_403_raises_immediately"):
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=make_monitoring_403_fake("PERMISSION_DENIED"),
            )
        )
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, "roles/monitoring.viewer"
        ):
          scc_cost_estimator.main([
              "--projects=proj-a",
              "--capabilities=workload",
              "--csv-out=",
          ])

    with self.subTest("all_projects_monitoring_403_raises_first_project_error"):
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=make_monitoring_403_fake("PERMISSION_DENIED"),
            )
        )
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, "projects/proj-a"
        ):
          scc_cost_estimator.main([
              "--projects",
              "proj-a",
              "proj-b",
              "--capabilities=workload",
              "--quota-project=quota-proj",
              "--csv-out=",
          ])

  def test_monitoring_runtime_error_flags_report_and_csv(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
    csv_path = os.path.join(temp_dir, "monitoring_error.csv")

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if "searchAllResources" in parsed.path:
        if "/projects/both-proj:" in parsed.path:
          raise scc_cost_estimator.PermissionDeniedError("cai-denied")
        if "compute.googleapis.com/Instance" in params.get("assetTypes", []):
          return {
              "results": [{
                  "assetType": "compute.googleapis.com/Instance",
                  "state": "RUNNING",
              }]
          }
        return {"results": []}
      metric_filter = params.get("filter", [""])[0]
      if "/projects/ok-proj/" in parsed.path:
        if (
            "reserved_cores" in metric_filter
            and "goog-k8s-cluster-name" not in metric_filter
        ):
          return {
              "timeSeries": [{
                  "points": [
                      {"value": {"doubleValue": 10.0 * 288.0}}
                      for _ in range(30)
                  ]
              }]
          }
        if "log_entry_count" in metric_filter:
          return {
              "timeSeries": [{
                  "metric": {
                      "labels": {"log": "cloudaudit.googleapis.com/activity"}
                  },
                  "points": [{"value": {"int64Value": "2000000"}}],
              }]
          }
        return {"timeSeries": []}
      if (
          "reserved_cores" in metric_filter
          and "goog-k8s-cluster-name" not in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 50.0 * 288.0}} for _ in range(30)
                ]
            }]
        }
      raise RuntimeError("HTTP 503 Service Unavailable")

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.ExitStack() as stack:
      stack.enter_context(
          mock.patch.object(
              scc_cost_estimator,
              "api_get",
              autospec=True,
              spec_set=True,
              side_effect=fake_api_get,
          )
      )
      stack.enter_context(contextlib.redirect_stdout(stdout_buf))
      stack.enter_context(contextlib.redirect_stderr(stderr_buf))
      scc_cost_estimator.main([
          "--projects",
          "err-proj",
          "both-proj",
          "ok-proj",
          "--capabilities=posture,workload,control-plane",
          "--quota-project=quota-proj",
          f"--csv-out={csv_path}",
      ])

    stdout_text = stdout_buf.getvalue()
    self.assertIn("(2 skipped)", stdout_text)
    # Posture: 2 VMs ($7.50) + Workload: 10 vCPUs ($15.00) + CP: 2M ($1.00).
    self.assertIn("$      23.50 / month", stdout_text)
    self.assertIn(
        "WARNING: 2 project(s) skipped for Cloud Monitoring"
        " (Workload, Control Plane) due to API/network errors"
        " (both-proj, err-proj); totals are partial estimates.",
        stdout_text,
    )
    self.assertIn("API/network errors", stderr_buf.getvalue())
    with open(csv_path, encoding="utf-8", newline="") as csv_file:
      rows = list(csv.reader(csv_file))
    by_proj = {row[0]: row for row in rows[1:]}
    self.assertEqual(
        by_proj["err-proj"],
        [
            "err-proj",
            "1.00",
            "3.75",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "ERROR (Monitoring)",
        ],
    )
    self.assertEqual(
        by_proj["both-proj"],
        [
            "both-proj",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "PERMISSION_DENIED (Posture, Workload CAI); ERROR (Monitoring)",
        ],
    )
    self.assertEqual(
        by_proj["ok-proj"],
        [
            "ok-proj",
            "1.00",
            "3.75",
            "10.00",
            "0.00",
            "0.00",
            "15.00",
            "2.00",
            "1.00",
            "19.75",
            "OK",
        ],
    )

  def test_workload_only_cai_403_flags_report_and_csv(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    for deny_monitoring in (False, True):
      with self.subTest(deny_monitoring=deny_monitoring):
        temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
        csv_path = os.path.join(temp_dir, "workload_cai_403.csv")

        def make_fake_api_get(also_deny_mon: bool):
          def fake_api_get(
              url: str, unused_token: str, unused_quota: str
          ) -> dict[str, Any]:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            if "searchAllResources" in parsed.path:
              if "/projects/denied-cai:" in parsed.path:
                raise scc_cost_estimator.PermissionDeniedError("cai-denied")
              return {"results": []}
            if also_deny_mon and "/projects/denied-cai/" in parsed.path:
              raise scc_cost_estimator.PermissionDeniedError("mon-denied")
            metric_filter = params.get("filter", [""])[0]
            if (
                "reserved_cores" in metric_filter
                and "goog-k8s-cluster-name" not in metric_filter
            ):
              return {
                  "timeSeries": [{
                      "points": [
                          {"value": {"doubleValue": 10.0 * 288.0}}
                          for _ in range(30)
                      ]
                  }]
              }
            return {"timeSeries": []}

          return fake_api_get

        stdout_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "api_get",
                  autospec=True,
                  spec_set=True,
                  side_effect=make_fake_api_get(deny_monitoring),
              )
          )
          stack.enter_context(contextlib.redirect_stdout(stdout_buf))
          stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
          scc_cost_estimator.main([
              "--projects",
              "denied-cai",
              "allowed-proj",
              "--capabilities=workload",
              "--quota-project=quota-proj",
              f"--csv-out={csv_path}",
          ])

        stdout_text = stdout_buf.getvalue()
        self.assertIn("(1 skipped)", stdout_text)
        if deny_monitoring:
          self.assertNotIn("GKE Autopilot discovery (CAI)", stdout_text)
        else:
          self.assertIn(
              "WARNING: 1 project(s) skipped for GKE Autopilot discovery (CAI)"
              " due to HTTP 403 Permission Denied (denied-cai); Autopilot"
              " clusters may be priced by node vCPUs.",
              stdout_text,
          )
        with open(csv_path, encoding="utf-8", newline="") as csv_file:
          rows = list(csv.reader(csv_file))
        by_proj = {row[0]: row for row in rows[1:]}
        if deny_monitoring:
          self.assertEqual(
              by_proj["denied-cai"],
              [
                  "denied-cai",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "N/A",
                  "PERMISSION_DENIED (Workload CAI, Monitoring)",
              ],
          )
        else:
          self.assertEqual(
              by_proj["denied-cai"],
              [
                  "denied-cai",
                  "N/A",
                  "N/A",
                  "10.00",
                  "0.00",
                  "0.00",
                  "15.00",
                  "N/A",
                  "N/A",
                  "15.00",
                  "PERMISSION_DENIED (Workload CAI)",
              ],
          )
        self.assertEqual(
            by_proj["allowed-proj"],
            [
                "allowed-proj",
                "N/A",
                "N/A",
                "10.00",
                "0.00",
                "0.00",
                "15.00",
                "N/A",
                "N/A",
                "15.00",
                "OK",
            ],
        )

  def test_monitoring_all_failed_raises_runtime_error(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    self._stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    with self.subTest("single_project_runtime_error_raises"):

      def fake_single_error(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        if "searchAllResources" in urllib.parse.urlparse(url).path:
          return {"results": []}
        raise RuntimeError("HTTP 503 Service Unavailable")

      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_single_error,
            )
        )
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with self.assertRaisesRegex(
            RuntimeError,
            r"Failed to query Cloud Monitoring for all 1 project\(s\)\."
            r" First error: HTTP 503 Service Unavailable",
        ):
          scc_cost_estimator.main([
              "--projects=proj-a",
              "--capabilities=workload",
              "--csv-out=",
          ])

    with self.subTest("multi_project_all_runtime_error_raises"):

      def fake_all_errors(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        path = urllib.parse.urlparse(url).path
        if "searchAllResources" in path:
          return {"results": []}
        if "/projects/proj-a/" in path:
          raise RuntimeError("err-a")
        raise RuntimeError("err-b")

      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_all_errors,
            )
        )
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with self.assertRaisesRegex(
            RuntimeError,
            r"Failed to query Cloud Monitoring for all 2 project\(s\)\."
            r" First error: err-a",
        ):
          scc_cost_estimator.main([
              "--projects",
              "proj-a",
              "proj-b",
              "--capabilities=workload",
              "--quota-project=quota-proj",
              "--csv-out=",
          ])

    with self.subTest("multi_project_mixed_403_and_runtime_error_raises"):

      def fake_mixed_errors(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        path = urllib.parse.urlparse(url).path
        if "searchAllResources" in path:
          return {"results": []}
        if "/projects/proj-a/" in path:
          raise scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 PERMISSION_DENIED"
          )
        raise RuntimeError("HTTP 500 boom")

      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_mixed_errors,
            )
        )
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with self.assertRaisesRegex(
            RuntimeError,
            r"Failed to query Cloud Monitoring for all 2 project\(s\)\."
            r" First error: HTTP 500 boom",
        ) as ctx:
          scc_cost_estimator.main([
              "--projects",
              "proj-a",
              "proj-b",
              "--capabilities=workload",
              "--quota-project=quota-proj",
              "--csv-out=",
          ])
        self.assertNotIsInstance(
            ctx.exception, scc_cost_estimator.PermissionDeniedError
        )

  def test_large_org_monitoring_warning_writes_to_stderr_only(self):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "collect_project_telemetry",
            autospec=True,
            spec_set=True,
            side_effect=lambda project_id, *unused_args: {
                "project_id": project_id,
                "gce_vcpus": 0.0,
                "gke_vcpus": 0.0,
                "crun_vcpus": 0.0,
                "logs": {key: 0 for _, key in scc_cost_estimator.STREAM_LABELS},
                "permission_denied": False,
                "monitoring_error": False,
            },
        )
    )
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.ExitStack() as stack:
      stack.enter_context(contextlib.redirect_stdout(stdout_buf))
      stack.enter_context(contextlib.redirect_stderr(stderr_buf))
      scc_cost_estimator._collect_monitoring_rows(
          [f"proj-{i}" for i in range(501)],
          "organizations/123",
          {},
          30,
          4,
          "tok",
          "quota-proj",
          {"workload"},
      )
    self.assertEqual(stdout_buf.getvalue(), "")
    self.assertIn(
        "WARNING: Discovered 501 active projects in organizations/123",
        stderr_buf.getvalue(),
    )

  def test_print_report_truncates_more_than_five_skipped_projects(self):
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))

    scc_cost_estimator.print_report(
        scope_label="7 projects",
        lookback_label="Past 30 Days (Extrapolated to 30-Day Month)",
        posture_counts={},
        gce_vcpus=0.0,
        gke_vcpus=0.0,
        crun_vcpus=0.0,
        log_counts={},
        capabilities={"posture", "workload", "control-plane"},
        skipped_posture_projects=["p1", "p2", "p3", "p4", "p5", "p6", "p7"],
        skipped_monitoring_projects=["m1", "m2", "m3", "m4", "m5", "m6"],
    )

    report = stdout_buf.getvalue()
    self.assertIn(
        "WARNING: 7 project(s) skipped for Posture Management due to HTTP 403"
        " Permission Denied (p1, p2, p3, p4, p5, ... and 2 more); totals are"
        " partial estimates.",
        report,
    )
    self.assertIn(
        "WARNING: 6 project(s) skipped for Cloud Monitoring"
        " (Workload, Control Plane) due to HTTP 403 Permission Denied"
        " (m1, m2, m3, m4, m5, ... and 1 more); totals are partial estimates.",
        report,
    )

  def test_run_cli_catches_runtime_and_os_errors_cleanly(self):
    for exc, expected in (
        (RuntimeError("boom"), "ERROR: boom"),
        (OSError("read-only filesystem"), "ERROR: read-only filesystem"),
    ):
      with self.subTest(expected=expected):
        stderr_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
          stack.enter_context(
              mock.patch.object(
                  scc_cost_estimator,
                  "main",
                  autospec=True,
                  spec_set=True,
                  side_effect=exc,
              )
          )
          stack.enter_context(contextlib.redirect_stderr(stderr_buf))
          with self.assertRaises(SystemExit) as ctx:
            scc_cost_estimator._run_cli(["--manual"])
          self.assertEqual(ctx.exception.code, 1)
          self.assertEqual(stderr_buf.getvalue().strip(), expected)

  def test_main_validates_cli_arguments(self):
    self._stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
    self.assertEqual(
        scc_cost_estimator._parse_cli_args(
            ["--projects=p1", "--lookback-days=42"]
        ).lookback_days,
        42,
    )
    invalid_arg_sets = [
        ["--projects=p1", "--lookback-days=0"],
        ["--projects=p1", "--lookback-days=43"],
        ["--projects=p1", "--lookback-days=90"],
        [
            "--projects=p1",
            "--capabilities=control-plane",
            "--lookback-days=43",
        ],
        ["--projects=p1", "--workers=0"],
        ["--projects=p1", "--capabilities=invalid-cap"],
        ["--projects=p1", "--capabilities=all,invalid-cap"],
        ["--projects=p1", "--capabilities=posture,"],
        ["--projects=p1", "--capabilities"],
        ["--organization=123", "--projects=p1"],
        ["--organization=123", "--projects="],
        ["--organization=123", "--projects"],
        ["--organization="],
        ["--organization=organizations/"],
        ["--organization=not-digits"],
        ["--organization=\u0661\u0662\u0663"],
        ["--projects"],
        ["--projects="],
        ["--projects", "p1", ""],
        ["--projects=p1,,p2"],
        ["--projects=projects/"],
        ["--projects=p1,projects/"],
        ["--projects=Bad_Upper"],
        ["--projects=-leading-hyphen"],
        ["--projects=p1", "--quota-project="],
        ["--projects=p1", "--quota-project=projects/"],
        ["--projects=p1", "--quota-project=Bad Quota"],
        [],
        ["--manual", "--vms=-1"],
        ["--manual", "--agent-platform-endpoints=-1"],
        ["--manual", "--agent-platform-reasoning-engines=-1"],
        ["--manual", "--gce-vcpus=-5"],
        ["--manual", "--gce-vcpus=nan"],
        ["--manual", "--gce-vcpus=inf"],
        ["--manual", "--log-events-millions=-1"],
        ["--manual", "--log-events-millions=nan"],
    ]
    for argv in invalid_arg_sets:
      with self.subTest(argv=argv):
        with self.assertRaises(SystemExit) as ctx:
          scc_cost_estimator.main(argv)
        self.assertEqual(ctx.exception.code, 2)

  def test_control_plane_log_inventory_matches_active_log_types(self):
    expected_logs = (
        "cloudaudit.googleapis.com/activity",
        "cloudaudit.googleapis.com/system_event",
        "cloudaudit.googleapis.com/data_access",
        "compute.googleapis.com/vpc_flows",
        "networkmanagement.googleapis.com/vpc_flows",
        "compute.googleapis.com/nat_flows",
        "compute.googleapis.com/firewall",
        "dns.googleapis.com/dns_queries",
        "ids.googleapis.com/threat",
        "ids.googleapis.com/traffic",
        "syslog",
        "authlog",
        "securelog",
        "cloudsql.googleapis.com/mysql.err",
        "cloudsql.googleapis.com/postgres.log",
        "cloudsql.googleapis.com/postgres-audit.log",
        "alloydb.googleapis.com/postgres.log",
        "requests",
        "aiplatform.googleapis.com/reasoning_engine_stdout",
        "aiplatform.googleapis.com/reasoning_engine_stderr",
    )
    self.assertSequenceEqual(
        scc_cost_estimator.ALL_CONTROL_PLANE_LOGS, expected_logs
    )
    self.assertNotIn(
        "run.googleapis.com/requests",
        scc_cost_estimator.ALL_CONTROL_PLANE_LOGS,
    )
    stream_keys = {key for _, key in scc_cost_estimator.STREAM_LABELS}
    mapped_streams = set(scc_cost_estimator.LOG_TO_STREAM.values()) | set(
        scc_cost_estimator.RESOURCE_SCOPED_LOG_TO_STREAM.values()
    )
    self.assertSetEqual(mapped_streams, stream_keys)

  def test_collect_project_telemetry_maps_all_unconditional_control_plane_log_streams(
      self,
  ):
    queried_urls: list[str] = []

    def _ts_entry(
        log_name: str, resource_type: str, count: int
    ) -> dict[str, Any]:
      return {
          "metric": {"labels": {"log": log_name}},
          "resource": {"type": resource_type},
          "points": [{"value": {"int64Value": str(count)}}],
      }

    series_fixture = [
        _ts_entry("cloudaudit.googleapis.com/activity", "gce_instance", 100),
        _ts_entry(
            "cloudaudit.googleapis.com/system_event", "gce_instance", 200
        ),
        _ts_entry("cloudaudit.googleapis.com/data_access", "gcs_bucket", 300),
        _ts_entry(
            "cloudaudit.googleapis.com/data_access", "bigquery_resource", 400
        ),
        _ts_entry("compute.googleapis.com/vpc_flows", "gce_subnetwork", 500),
        _ts_entry(
            "networkmanagement.googleapis.com/vpc_flows",
            "vpc_access_connector",
            600,
        ),
        _ts_entry("compute.googleapis.com/nat_flows", "nat_gateway", 700),
        _ts_entry("compute.googleapis.com/firewall", "gce_subnetwork", 800),
        _ts_entry("dns.googleapis.com/dns_queries", "dns_query", 900),
        _ts_entry(
            "ids.googleapis.com/threat", "ids.googleapis.com/Endpoint", 1000
        ),
        _ts_entry(
            "ids.googleapis.com/traffic", "ids.googleapis.com/Endpoint", 1100
        ),
        _ts_entry("syslog", "gce_instance", 1200),
        _ts_entry("authlog", "gce_instance", 1300),
        _ts_entry("securelog", "gce_instance", 1400),
        _ts_entry(
            "cloudsql.googleapis.com/mysql.err", "cloudsql_database", 1600
        ),
        _ts_entry(
            "cloudsql.googleapis.com/postgres.log", "cloudsql_database", 1700
        ),
        _ts_entry(
            "cloudsql.googleapis.com/postgres-audit.log",
            "cloudsql_database",
            1800,
        ),
        _ts_entry(
            "alloydb.googleapis.com/postgres.log",
            "alloydb.googleapis.com/Instance",
            1900,
        ),
    ]

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      queried_urls.append(url)
      return {"timeSeries": series_fixture}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )

    telemetry = scc_cost_estimator.collect_project_telemetry(
        project_id="control-plane-streams-proj",
        autopilot_clusters=set(),
        lookback_days=30,
        token="tok",
        quota_project="quota-proj",
        capabilities={"control-plane"},
    )

    self.assertEqual(len(queried_urls), 1)
    query_params = urllib.parse.parse_qs(
        urllib.parse.urlparse(queried_urls[0]).query
    )
    self.assertEqual(
        query_params.get("aggregation.groupByFields"), ["metric.labels.log"]
    )
    self.assertEqual(
        query_params.get("aggregation.perSeriesAligner"), ["ALIGN_SUM"]
    )
    self.assertEqual(
        query_params.get("aggregation.alignmentPeriod"), ["2592000s"]
    )
    filter_expr = query_params.get("filter", [""])[0]
    self.assertNotIn("resource.type", filter_expr)
    for log_name in scc_cost_estimator.ALL_CONTROL_PLANE_LOGS:
      with self.subTest(log_name=log_name):
        self.assertIn(f'metric.labels.log="{log_name}"', filter_expr)

    self.assertDictEqual(
        telemetry["logs"],
        {
            "admin_activity": 100,
            "system_event": 200,
            "data_access": 700,
            "vpc_flows": 1100,
            "nat_flows": 700,
            "firewall": 800,
            "dns_queries": 900,
            "cloud_ids": 2100,
            "load_balancer": 0,
            "syslogs": 3900,
            "database_logs": 7000,
            "agent_engine": 0,
        },
    )

  def test_collect_project_telemetry_filters_resource_scoped_control_plane_logs(
      self,
  ):
    series_fixture = [
        {
            "metric": {"labels": {"log": "requests"}},
            "resource": {"type": "http_load_balancer"},
            "points": [{"value": {"int64Value": "2000"}}],
        },
        {
            "metric": {"labels": {"log": "requests"}},
            "resource": {"type": "gae_app"},
            "points": [{"value": {"int64Value": "9000"}}],
        },
        {
            "metric": {"labels": {"log": "requests"}},
            "resource": {"type": "cloud_run_revision"},
            "points": [{"value": {"int64Value": "8000"}}],
        },
        {
            "metric": {"labels": {"log": "requests"}},
            "points": [{"value": {"int64Value": "7000"}}],
        },
        {
            "metric": {
                "labels": {
                    "log": "aiplatform.googleapis.com/reasoning_engine_stdout"
                }
            },
            "resource": {"type": "aiplatform.googleapis.com/ReasoningEngine"},
            "points": [{"value": {"int64Value": "1"}}],
        },
        {
            "metric": {
                "labels": {
                    "log": "aiplatform.googleapis.com/reasoning_engine_stderr"
                }
            },
            "resource": {"type": "aiplatform.googleapis.com/ReasoningEngine"},
            "points": [{"value": {"int64Value": "1"}}],
        },
        {
            "metric": {
                "labels": {
                    "log": "aiplatform.googleapis.com/reasoning_engine_stdout"
                }
            },
            "resource": {"type": "global"},
            "points": [{"value": {"int64Value": "5000"}}],
        },
        {
            "metric": {
                "labels": {
                    "log": "aiplatform.googleapis.com/reasoning_engine_stderr"
                }
            },
            "points": [{"value": {"int64Value": "4000"}}],
        },
    ]
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            return_value={"timeSeries": series_fixture},
        )
    )

    telemetry = scc_cost_estimator.collect_project_telemetry(
        project_id="scoped-logs-proj",
        autopilot_clusters=set(),
        lookback_days=20,
        token="tok",
        quota_project="quota-proj",
        capabilities={"control-plane"},
    )

    self.assertEqual(telemetry["logs"]["load_balancer"], 3000)
    self.assertEqual(telemetry["logs"]["agent_engine"], 3)
    for _, key in scc_cost_estimator.STREAM_LABELS:
      if key not in {"load_balancer", "agent_engine"}:
        self.assertEqual(telemetry["logs"][key], 0)

  def test_print_report_renders_all_control_plane_streams(self):
    log_counts = {key: 1_000_000 for _, key in scc_cost_estimator.STREAM_LABELS}
    stdout_buf = io.StringIO()
    self._stack.enter_context(contextlib.redirect_stdout(stdout_buf))

    scc_cost_estimator.print_report(
        scope_label="projects/demo-proj",
        lookback_label="Past 30 Days (Extrapolated to 30-Day Month)",
        posture_counts={},
        gce_vcpus=0.0,
        gke_vcpus=0.0,
        crun_vcpus=0.0,
        log_counts=log_counts,
        capabilities={"control-plane"},
    )

    report = stdout_buf.getvalue()
    for label, _ in scc_cost_estimator.STREAM_LABELS:
      with self.subTest(label=label):
        self.assertIn(label, report)
    self.assertIn("Agent Runtime Logs", report)
    self.assertIn("12.00M", report)
    self.assertIn("$       6.00 / month", report)
    self.assertIn(
        "Foundational log sources (internal VPC flow telemetry used for Bad"
        " IP detection when VPC Flow Logs are disabled) are not reflected in"
        " Cloud Logging metrics.",
        report,
    )

  def test_collect_project_telemetry_clamps_control_plane_lookback_to_42_days(
      self,
  ):
    queried_params: list[dict[str, list[str]]] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
      queried_params.append(params)
      metric_filter = params.get("filter", [""])[0]
      if (
          "reserved_cores" in metric_filter
          and "goog-k8s-cluster-name" not in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 10.0 * 288.0}} for _ in range(90)
                ]
            }]
        }
      if "log_entry_count" in metric_filter:
        return {
            "timeSeries": [{
                "metric": {
                    "labels": {"log": "cloudaudit.googleapis.com/activity"}
                },
                "points": [{"value": {"int64Value": "4200000"}}],
            }]
        }
      return {"timeSeries": []}

    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=fake_api_get,
        )
    )

    telemetry = scc_cost_estimator.collect_project_telemetry(
        project_id="clamp-proj",
        autopilot_clusters=set(),
        lookback_days=90,
        token="tok",
        quota_project="quota-proj",
        capabilities={"workload", "control-plane"},
    )

    def _window_days(params: dict[str, list[str]]) -> datetime.timedelta:
      start_dt = datetime.datetime.strptime(
          params["interval.startTime"][0], "%Y-%m-%dT%H:%M:%SZ"
      )
      end_dt = datetime.datetime.strptime(
          params["interval.endTime"][0], "%Y-%m-%dT%H:%M:%SZ"
      )
      return end_dt - start_dt

    control_plane_queries = [
        p
        for p in queried_params
        if "log_entry_count" in p.get("filter", [""])[0]
    ]
    workload_queries = [
        p
        for p in queried_params
        if "log_entry_count" not in p.get("filter", [""])[0]
    ]
    self.assertEqual(len(control_plane_queries), 1)
    self.assertGreaterEqual(len(workload_queries), 3)
    self.assertEqual(
        control_plane_queries[0].get("aggregation.alignmentPeriod"),
        ["3628800s"],
    )
    self.assertEqual(
        _window_days(control_plane_queries[0]), datetime.timedelta(days=42)
    )
    for params in workload_queries:
      self.assertEqual(_window_days(params), datetime.timedelta(days=90))
      if "reserved_cores" in params.get("filter", [""])[0]:
        self.assertEqual(params.get("aggregation.alignmentPeriod"), ["300s"])
        self.assertEqual(
            params.get("secondaryAggregation.alignmentPeriod"), ["86400s"]
        )
        self.assertEqual(
            params.get("secondaryAggregation.perSeriesAligner"), ["ALIGN_SUM"]
        )
    # 90-day GCE stays 10.0 vCPUs; 4.2M logs over 42d * (30/42) = 3.0M/month.
    self.assertAlmostEqual(telemetry["gce_vcpus"], 10.0)
    self.assertEqual(telemetry["logs"]["admin_activity"], 3_000_000)

  def test_main_control_plane_only_reports_403_label_and_stored_logs_footnote(
      self,
  ):
    self._stack.enter_context(
        mock.patch.object(
            scc_cost_estimator,
            "get_access_token",
            autospec=True,
            spec_set=True,
            return_value="fake-token",
        )
    )
    temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
    csv_path = os.path.join(temp_dir, "cp_only.csv")
    monitoring_filters: list[str] = []

    def fake_api_get(
        url: str, unused_token: str, unused_quota: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      if "searchAllResources" in parsed.path:
        return {"results": []}
      params = urllib.parse.parse_qs(parsed.query)
      monitoring_filters.append(params.get("filter", [""])[0])
      if "/projects/denied-proj/" in parsed.path:
        raise scc_cost_estimator.PermissionDeniedError(
            "HTTP 403 PERMISSION_DENIED"
        )
      return {
          "timeSeries": [{
              "metric": {
                  "labels": {"log": "cloudaudit.googleapis.com/activity"}
              },
              "points": [{"value": {"int64Value": "4000000"}}],
          }]
      }

    stdout_buf = io.StringIO()
    with contextlib.ExitStack() as stack:
      stack.enter_context(
          mock.patch.object(
              scc_cost_estimator,
              "api_get",
              autospec=True,
              spec_set=True,
              side_effect=fake_api_get,
          )
      )
      stack.enter_context(contextlib.redirect_stdout(stdout_buf))
      stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
      scc_cost_estimator.main([
          "--projects",
          "denied-proj",
          "ok-proj",
          "--capabilities=control-plane",
          "--quota-project=quota-proj",
          f"--csv-out={csv_path}",
      ])

    self.assertEqual(len(monitoring_filters), 2)
    self.assertTrue(all("log_entry_count" in flt for flt in monitoring_filters))
    report = stdout_buf.getvalue()
    self.assertIn("(1 skipped)", report)
    self.assertIn(
        "Lookback Period: Past 30 Days (Extrapolated to 30-Day Month)", report
    )
    self.assertIn("4.00M", report)
    self.assertIn("$       2.00 / month", report)
    self.assertIn(
        "Control Plane counts stored Cloud Logging entries; cross-project"
        " bucket sinks without local exclusions count in both projects.",
        report,
    )
    self.assertIn(
        "Foundational log sources (internal VPC flow telemetry used for Bad"
        " IP detection when VPC Flow Logs are disabled) are not reflected in"
        " Cloud Logging metrics.",
        report,
    )
    self.assertIn(
        "WARNING: 1 project(s) skipped for Cloud Monitoring (Control Plane)"
        " due to HTTP 403 Permission Denied (denied-proj); totals are partial"
        " estimates.",
        report,
    )
    with open(csv_path, encoding="utf-8", newline="") as csv_file:
      rows = list(csv.reader(csv_file))
    by_proj = {row[0]: row for row in rows[1:]}
    self.assertEqual(
        by_proj["denied-proj"],
        [
            "denied-proj",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "PERMISSION_DENIED (Monitoring)",
        ],
    )
    self.assertEqual(
        by_proj["ok-proj"],
        [
            "ok-proj",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "4.00",
            "2.00",
            "2.00",
            "OK",
        ],
    )

  def _patch(self, target: Any, attr: str, **kwargs: Any) -> mock.MagicMock:
    return self._stack.enter_context(
        mock.patch.object(target, attr, autospec=True, spec_set=True, **kwargs)
    )

  def _run_main_captured(
      self, argv: list[str], side_effect: Any
  ) -> tuple[str, str, mock.MagicMock]:
    stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
    with contextlib.ExitStack() as stack:
      mock_api = stack.enter_context(
          mock.patch.object(
              scc_cost_estimator,
              "api_get",
              autospec=True,
              spec_set=True,
              side_effect=side_effect,
          )
      )
      stack.enter_context(contextlib.redirect_stdout(stdout_buf))
      stack.enter_context(contextlib.redirect_stderr(stderr_buf))
      scc_cost_estimator.main(argv)
    return stdout_buf.getvalue(), stderr_buf.getvalue(), mock_api

  def test_api_get_caches_failed_401_refresh_and_short_circuits(self):
    url = "https://monitoring.googleapis.com/v3/projects/p/timeSeries"
    mock_token = self._patch(
        scc_cost_estimator,
        "get_access_token",
        side_effect=RuntimeError("no creds"),
    )
    mock_urlopen = self._patch(
        urllib.request,
        "urlopen",
        side_effect=_http_error(url, 401, "token expired"),
    )
    for _ in range(2):
      with self.assertRaisesRegex(
          scc_cost_estimator.AuthenticationError,
          r"HTTP 401.*gcloud auth login.*token expired",
      ):
        scc_cost_estimator.api_get(url, "expired-tok", "quota")
    self.assertEqual(
        mock_token.call_args_list, [mock.call(), mock.call(prefer_adc=True)]
    )
    self.assertEqual(mock_urlopen.call_count, 1)

  def test_api_get_concurrent_401s_only_attempt_refresh_once(self):
    url = "https://monitoring.googleapis.com/v3/projects/p/timeSeries"
    barrier = threading.Barrier(4, timeout=5.0)

    def fake_concurrent_401(*unused_args: Any, **unused_kwargs: Any) -> Any:
      barrier.wait()
      raise _http_error(url, 401, "expired concurrently")

    mock_token = self._patch(
        scc_cost_estimator,
        "get_access_token",
        return_value="concurrent-stale-tok",
    )
    self._patch(urllib.request, "urlopen", side_effect=fake_concurrent_401)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
      futures = [
          pool.submit(
              scc_cost_estimator.api_get, url, "concurrent-stale-tok", "quota"
          )
          for _ in range(4)
      ]
      for future in futures:
        with self.assertRaisesRegex(
            scc_cost_estimator.AuthenticationError,
            r"HTTP 401.*expired concurrently",
        ):
          future.result()
    self.assertEqual(
        mock_token.call_args_list, [mock.call(), mock.call(prefer_adc=True)]
    )

  def test_api_get_repeated_401_after_refresh_caches_failure(self):
    url = "https://monitoring.googleapis.com/v3/projects/p/timeSeries"
    mock_token = self._patch(
        scc_cost_estimator, "get_access_token", return_value="bad-refreshed-tok"
    )
    mock_urlopen = self._patch(
        urllib.request,
        "urlopen",
        side_effect=[
            _http_error(url, 401, "first 401"),
            _http_error(url, 401, "second 401"),
        ],
    )
    for _ in range(2):
      with self.assertRaisesRegex(
          scc_cost_estimator.AuthenticationError, "second 401"
      ):
        scc_cost_estimator.api_get(url, "initial-tok", "quota")
    self.assertEqual(
        scc_cost_estimator._try_refresh_token(
            "initial-tok", "initial-tok", failure_message="first 401"
        ),
        "",
    )
    mock_token.assert_called_once_with()
    self.assertEqual(mock_urlopen.call_count, 2)

  def test_main_fails_fast_on_authentication_error_across_monitoring_and_sinks(
      self,
  ):
    self._patch_auth()

    with self.subTest("monitoring_401_aborts_cli_with_newline"):

      def fake_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        path = urllib.parse.urlparse(url).path
        if "searchAllResources" in path:
          return {"results": []}
        if "/projects/proj-ok/" in path:
          return {"timeSeries": []}
        raise scc_cost_estimator.AuthenticationError("HTTP 401 token expired")

      stderr_buf = io.StringIO()
      with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch.object(
                scc_cost_estimator,
                "api_get",
                autospec=True,
                spec_set=True,
                side_effect=fake_api_get,
            )
        )
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(stderr_buf))
        with self.assertRaises(SystemExit) as ctx:
          scc_cost_estimator._run_cli([
              "--projects",
              "proj-ok",
              "proj-401-a",
              "proj-401-b",
              "--capabilities=workload",
              "--workers=2",
              "--csv-out=",
          ])
      self.assertEqual(ctx.exception.code, 1)
      self.assertIn("\nERROR: HTTP 401 token expired", stderr_buf.getvalue())

    with self.subTest("logsink_401_propagates_instead_of_skipping"):
      self._patch(
          scc_cost_estimator,
          "api_get",
          side_effect=scc_cost_estimator.AuthenticationError(
              "HTTP 401 sink auth expired"
          ),
      )
      with self.assertRaisesRegex(
          scc_cost_estimator.AuthenticationError, "sink auth expired"
      ):
        scc_cost_estimator.find_cai_sink_exclusions(
            ["projects/p1", "projects/p2"], {}, "tok", "quota-proj"
        )

  def _make_posture_workload_fake_api(
      self,
      *,
      denied_cai_proj: str = "",
      denied_all_proj: str = "",
      denied_msg: str = "HTTP 403 PERMISSION_DENIED",
      seen_quotas: dict[str, set[str]] | None = None,
  ):
    def fake_api_get(
        url: str, unused_token: str, quota_project: str
    ) -> dict[str, Any]:
      parsed = urllib.parse.urlparse(url)
      params = urllib.parse.parse_qs(parsed.query)
      if seen_quotas is not None:
        for proj in ("denied-cai", "denied-proj", "allowed-proj"):
          if f"/projects/{proj}" in parsed.path:
            seen_quotas.setdefault(proj, set()).add(quota_project)
      if denied_all_proj and f"/projects/{denied_all_proj}" in parsed.path:
        raise scc_cost_estimator.PermissionDeniedError(
            f"HTTP 403 for {url}: {denied_msg}"
        )
      if "searchAllResources" in parsed.path:
        if denied_cai_proj and f"/projects/{denied_cai_proj}:" in parsed.path:
          raise scc_cost_estimator.PermissionDeniedError(denied_msg)
        if "compute.googleapis.com/Instance" in params.get("assetTypes", []):
          return {
              "results": [{
                  "assetType": "compute.googleapis.com/Instance",
                  "state": "RUNNING",
              }]
          }
        return {"results": []}
      metric_filter = params.get("filter", [""])[0]
      if (
          "reserved_cores" in metric_filter
          and "goog-k8s-cluster-name" not in metric_filter
      ):
        return {
            "timeSeries": [{
                "points": [
                    {"value": {"doubleValue": 10.0 * 288.0}} for _ in range(30)
                ]
            }]
        }
      return {"timeSeries": []}

    return fake_api_get

  def test_posture_and_workload_cai_403_surfaces_autopilot_warning_and_csv(
      self,
  ):
    self._patch_auth()
    temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
    csv_path = os.path.join(temp_dir, "posture_workload_cai_403.csv")
    seen_quotas: dict[str, set[str]] = {}
    stdout_text, _, _ = self._run_main_captured(
        [
            "--projects",
            "denied-cai",
            "allowed-proj",
            "--capabilities=posture,workload",
            "--quota-project=quota-proj",
            f"--csv-out={csv_path}",
        ],
        self._make_posture_workload_fake_api(
            denied_cai_proj="denied-cai", seen_quotas=seen_quotas
        ),
    )

    self.assertEqual(
        seen_quotas,
        {"denied-cai": {"quota-proj"}, "allowed-proj": {"quota-proj"}},
    )
    self.assertIn("(1 skipped)", stdout_text)
    self.assertNotIn("(2 skipped)", stdout_text)
    self.assertIn(
        "WARNING: 1 project(s) skipped for Posture Management due to HTTP 403"
        " Permission Denied (denied-cai); totals are partial estimates.",
        stdout_text,
    )
    self.assertIn(
        "WARNING: 1 project(s) skipped for GKE Autopilot discovery (CAI) due"
        " to HTTP 403 Permission Denied (denied-cai); Autopilot clusters may be"
        " priced by node vCPUs.",
        stdout_text,
    )
    with open(csv_path, encoding="utf-8", newline="") as csv_file:
      by_proj = {
          line.split(",", 1)[0]: line
          for line in csv_file.read().strip().splitlines()[1:]
      }
    self.assertEqual(
        by_proj["denied-cai"],
        "denied-cai,N/A,N/A,10.00,0.00,0.00,15.00,N/A,N/A,N/A,"
        '"PERMISSION_DENIED (Posture, Workload CAI)"',
    )
    self.assertEqual(
        by_proj["allowed-proj"],
        "allowed-proj,1.00,3.75,10.00,0.00,0.00,15.00,N/A,N/A,18.75,OK",
    )

  def test_multi_project_without_quota_project_is_order_independent_on_api_403(
      self,
  ):
    self._patch_auth()
    for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED"):
      results_by_order: list[dict[str, list[str]]] = []
      for project_order in (
          ["denied-proj", "allowed-proj"],
          ["allowed-proj", "denied-proj"],
      ):
        with self.subTest(reason=reason, project_order=project_order):
          temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
          csv_path = os.path.join(temp_dir, "order.csv")
          seen_quotas: dict[str, set[str]] = {}
          stdout_text, _, _ = self._run_main_captured(
              [
                  "--projects",
                  *project_order,
                  "--capabilities=posture,workload",
                  f"--csv-out={csv_path}",
              ],
              self._make_posture_workload_fake_api(
                  denied_all_proj="denied-proj",
                  denied_msg=reason,
                  seen_quotas=seen_quotas,
              ),
          )
          self.assertEqual(
              seen_quotas,
              {
                  "denied-proj": {"denied-proj"},
                  "allowed-proj": {"allowed-proj"},
              },
          )
          with open(csv_path, encoding="utf-8", newline="") as csv_file:
            by_proj = {row[0]: row for row in list(csv.reader(csv_file))[1:]}
          self.assertIn("$      18.75 / month", stdout_text)
          results_by_order.append(by_proj)
      self.assertEqual(results_by_order[0], results_by_order[1])

    queried_urls: list[str] = []
    for cap in ("posture", "workload"):
      with self.subTest(scope_insufficient_without_quota=cap):
        queried_urls.clear()

        def fake_scope_403(
            url: str, unused_token: str, unused_quota: str, cap_name: str = cap
        ) -> dict[str, Any]:
          queried_urls.append(url)
          if "proj-b" in url or (
              cap_name == "workload" and "searchAllResources" in url
          ):
            return (
                {"results": []}
                if "searchAllResources" in url
                else {"timeSeries": []}
            )
          raise scc_cost_estimator.PermissionDeniedError(
              "HTTP 403 ACCESS_TOKEN_SCOPE_INSUFFICIENT"
          )

        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError,
            "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
        ):
          self._run_main_captured(
              [
                  "--projects",
                  "proj-a",
                  "proj-b",
                  f"--capabilities={cap}",
                  "--workers=1",
                  "--csv-out=",
              ],
              fake_scope_403,
          )
        if cap == "posture":
          self.assertFalse(any("proj-b" in u for u in queried_urls))

    with self.subTest("monitoring_403_includes_quota_hint_only_when_unset"):
      self._patch(
          scc_cost_estimator,
          "api_get",
          side_effect=scc_cost_estimator.PermissionDeniedError("403"),
      )
      for quota, pattern in (
          (
              "",
              r"quota project 'proj-a' \(or pass --quota-project=PROJECT_ID\)",
          ),
          ("explicit-quota", r"quota project 'explicit-quota'\."),
      ):
        with self.assertRaisesRegex(
            scc_cost_estimator.PermissionDeniedError, pattern
        ):
          scc_cost_estimator.collect_project_telemetry(
              "proj-a", (), 30, "tok", quota, ("workload",)
          )

  def test_print_report_is_pure_ascii_and_excludes_failed_monitoring_from_cai(
      self,
  ):
    stdout_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf):
      scc_cost_estimator.print_report(
          scope_label="projects/ascii-proj",
          lookback_label="Past 30 Days (Extrapolated to 30-Day Month)",
          posture_counts={"compute.googleapis.com/Instance": 2},
          gce_vcpus=10.0,
          gke_vcpus=5.0,
          crun_vcpus=2.0,
          log_counts={"admin_activity": 1_000_000},
          capabilities=scc_cost_estimator.ALL_CAPABILITIES,
          sink_findings=("projects/ascii-proj/sinks/_Default [sink disabled]",),
          skipped_monitoring_projects=("mon-denied",),
          error_monitoring_projects=("mon-err",),
          skipped_workload_cai_projects=("cai-only", "mon-denied", "mon-err"),
      )
    report = stdout_buf.getvalue()
    self.assertNotIn("\u2022", report)
    self.assertEqual(report.encode("ascii").decode("ascii"), report)
    self.assertNotIn("PAYG", report)
    self.assertNotIn("SKU", report)
    self.assertIn("TOTAL ESTIMATED MONTHLY COST:", report)
    self.assertEqual(
        scc_cost_estimator._build_arg_parser().description,
        "Security Command Center Cost Estimator",
    )
    self.assertIn("    - GCE VMs:", report)
    self.assertIn(
        "WARNING: 1 project(s) skipped for GKE Autopilot discovery (CAI)"
        " due to HTTP 403 Permission Denied (cai-only); Autopilot clusters"
        " may be priced by node vCPUs.",
        report,
    )

  def test_write_csv_breakdown_marks_unselected_capabilities_na(self):
    cases = [
        (
            "posture_only",
            {"posture"},
            "proj-a,2.00,7.50,N/A,N/A,N/A,N/A,N/A,N/A,7.50,OK",
        ),
        (
            "workload_only",
            {"workload"},
            "proj-a,N/A,N/A,10.00,4.00,2.00,24.00,N/A,N/A,24.00,OK",
        ),
        (
            "control_plane_only",
            {"control-plane"},
            "proj-a,N/A,N/A,N/A,N/A,N/A,N/A,6.00,3.00,3.00,OK",
        ),
        (
            "posture_and_control_plane",
            {"posture", "control-plane"},
            "proj-a,2.00,7.50,N/A,N/A,N/A,N/A,6.00,3.00,10.50,OK",
        ),
    ]
    for name, caps, expected_line in cases:
      with self.subTest(name):
        temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
        csv_path = os.path.join(temp_dir, f"{name}.csv")
        with contextlib.redirect_stdout(io.StringIO()):
          scc_cost_estimator._write_csv_breakdown(
              csv_path,
              ["proj-a"],
              {"proj-a": {"compute.googleapis.com/Instance": 2}},
              {
                  "proj-a": {
                      "gce_vcpus": 10.0,
                      "gke_vcpus": 4.0,
                      "crun_vcpus": 2.0,
                      "logs": {"admin_activity": 6_000_000},
                  }
              },
              total_gce=10.0,
              total_gke=4.0,
              total_crun=2.0,
              capabilities=caps,
          )
        with open(csv_path, encoding="utf-8", newline="") as csv_file:
          rows = csv_file.read().strip().splitlines()
        self.assertEqual(rows[1], expected_line)

  def test_collect_project_telemetry_batches_and_escapes_autopilot_filters(
      self,
  ):
    vm_base = (
        'metric.type="compute.googleapis.com/instance/cpu/reserved_cores" AND'
        ' resource.type="gce_instance" AND'
        ' NOT metric.labels.instance_name=starts_with("aef-")'
    )
    label_field = 'metadata.user_labels."goog-k8s-cluster-name"'

    with self.subTest("partitions_boolean_names_batches_50_and_escapes"):
      ap_vm_filters: list[str] = []
      # 3 boolean-like names (exact '='), 50 in one_of, 1 escaped ('='), empty.
      ap_clusters = {f"ap-{i:02d}" for i in range(50)} | {
          "true",
          "f",
          "NO",
          'ap-z"\\1',
          "",
      }

      def fake_multi_batch(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        metric_filter = params.get("filter", [""])[0]
        if "reserved_cores" in metric_filter:
          self.assertNotIn("aggregation.groupByFields", params)
          self.assertEqual(
              params.get("aggregation.crossSeriesReducer"), ["REDUCE_SUM"]
          )
          if "goog-k8s-cluster-name" not in metric_filter:
            vcpus = 40.0
          elif 'monitoring.regex.full_match(".+")' in metric_filter:
            vcpus = 30.0
          else:
            ap_vm_filters.append(metric_filter)
            if "=one_of(" in metric_filter:
              vcpus = 10.0
            elif r'="ap-z\"\\1"' in metric_filter:
              vcpus = 4.0
            else:
              vcpus = 2.0
          return {
              "timeSeries": [
                  {"points": [{"value": {"doubleValue": vcpus * 288.0}}]}
              ]
          }
        if "request_cores" in metric_filter:
          return {
              "timeSeries": [
                  {
                      "resource": {"labels": {"cluster_name": "ap-00"}},
                      "points": [{"value": {"doubleValue": 3.0 * 288.0}}],
                  },
                  {
                      "resource": {"labels": {"cluster_name": ""}},
                      "points": [{"value": {"doubleValue": 99.0 * 288.0}}],
                  },
              ]
          }
        return {"timeSeries": []}

      with mock.patch.object(
          scc_cost_estimator,
          "api_get",
          autospec=True,
          spec_set=True,
          side_effect=fake_multi_batch,
      ):
        telemetry = scc_cost_estimator.collect_project_telemetry(
            project_id="many-ap-proj",
            autopilot_clusters=ap_clusters,
            lookback_days=1,
            token="tok",
            quota_project="quota-proj",
            capabilities={"workload"},
        )
      expected_one_of = ", ".join(f'"ap-{i:02d}"' for i in range(50))
      self.assertEqual(
          ap_vm_filters,
          [
              f'{vm_base} AND {label_field}="NO"',
              f'{vm_base} AND {label_field}="f"',
              f'{vm_base} AND {label_field}="true"',
              f"{vm_base} AND {label_field}=one_of({expected_one_of})",
              f'{vm_base} AND {label_field}="ap-z\\"\\\\1"',
          ],
      )
      # GCE = 40 - 30 = 10; GKE std = 30 - (2 + 2 + 2 + 10 + 4) = 10; ap = 3.
      self.assertAlmostEqual(telemetry["gce_vcpus"], 10.0)
      self.assertAlmostEqual(telemetry["gke_vcpus"], 13.0)

    with self.subTest("exact_50_cluster_boundary_and_negative_delta_clamps"):
      ap_vm_filters_50: list[str] = []

      def fake_boundary_clamp(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        metric_filter = params.get("filter", [""])[0]
        if "reserved_cores" in metric_filter:
          if "goog-k8s-cluster-name" not in metric_filter:
            vcpus = 10.0
          elif 'monitoring.regex.full_match(".+")' in metric_filter:
            vcpus = 12.0  # > total_vm_hrs to exercise gce_hrs clamp
          else:
            ap_vm_filters_50.append(metric_filter)
            vcpus = 15.0  # > gke_vm_hrs to exercise gke_std_hrs clamp
          return {
              "timeSeries": [
                  {"points": [{"value": {"doubleValue": vcpus * 288.0}}]}
              ]
          }
        return {"timeSeries": []}

      with mock.patch.object(
          scc_cost_estimator,
          "api_get",
          autospec=True,
          spec_set=True,
          side_effect=fake_boundary_clamp,
      ):
        telemetry = scc_cost_estimator.collect_project_telemetry(
            project_id="clamp-50-proj",
            autopilot_clusters={f"ap-{i:02d}" for i in range(50)},
            lookback_days=1,
            token="tok",
            quota_project="quota-proj",
            capabilities={"workload"},
        )
      expected_one_of = ", ".join(f'"ap-{i:02d}"' for i in range(50))
      self.assertEqual(
          ap_vm_filters_50,
          [f"{vm_base} AND {label_field}=one_of({expected_one_of})"],
      )
      self.assertEqual(telemetry["gce_vcpus"], 0.0)
      self.assertEqual(telemetry["gke_vcpus"], 0.0)

  def test_collect_project_telemetry_skips_unused_gke_vm_queries(self):
    vm_base = (
        'metric.type="compute.googleapis.com/instance/cpu/reserved_cores" AND'
        ' resource.type="gce_instance" AND'
        ' NOT metric.labels.instance_name=starts_with("aef-")'
    )
    vm_all_gke = (
        f"{vm_base} AND"
        ' metadata.user_labels."goog-k8s-cluster-name"'
        '=monitoring.regex.full_match(".+")'
    )

    def make_fake_api_get(
        total_vcpus: float,
        gke_vcpus: float,
        seen_vm: list[str],
        seen_req: list[str],
    ):
      def fake_api_get(
          url: str, unused_token: str, unused_quota: str
      ) -> dict[str, Any]:
        params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        metric_filter = params.get("filter", [""])[0]
        if "reserved_cores" in metric_filter:
          seen_vm.append(metric_filter)
          if "goog-k8s-cluster-name" not in metric_filter:
            vcpus = total_vcpus
          else:
            vcpus = gke_vcpus
          if vcpus:
            return {
                "timeSeries": [
                    {"points": [{"value": {"doubleValue": vcpus * 288.0}}]}
                ]
            }
        if "request_cores" in metric_filter:
          seen_req.append(metric_filter)
          return {
              "timeSeries": [{
                  "resource": {"labels": {"cluster_name": "idle-ap"}},
                  "points": [{"value": {"doubleValue": 2.5 * 288.0}}],
              }]
          }
        return {"timeSeries": []}

      return fake_api_get

    cases = [
        ("zero_vms", 0.0, 0.0, {"idle-ap"}, [vm_base], True, 0.0, 2.5),
        (
            "standalone_vm_with_idle_autopilot",
            4.0,
            0.0,
            {"idle-ap"},
            [vm_base, vm_all_gke],
            True,
            4.0,
            2.5,
        ),
        (
            "pure_gke_standard_no_autopilot",
            10.0,
            6.0,
            set(),
            [vm_base, vm_all_gke],
            False,
            4.0,
            6.0,
        ),
        (
            "empty_string_only_autopilot",
            10.0,
            6.0,
            {""},
            [vm_base, vm_all_gke],
            False,
            4.0,
            6.0,
        ),
    ]
    for (
        name,
        case_total_vcpus,
        case_gke_vcpus,
        ap_clusters,
        expected_vm_filters,
        expect_request_cores,
        expected_gce,
        expected_gke,
    ) in cases:
      with self.subTest(name):
        vm_queries: list[str] = []
        req_queries: list[str] = []
        with mock.patch.object(
            scc_cost_estimator,
            "api_get",
            autospec=True,
            spec_set=True,
            side_effect=make_fake_api_get(
                case_total_vcpus, case_gke_vcpus, vm_queries, req_queries
            ),
        ):
          telemetry = scc_cost_estimator.collect_project_telemetry(
              project_id="idle-proj",
              autopilot_clusters=ap_clusters,
              lookback_days=1,
              token="tok",
              quota_project="quota-proj",
              capabilities={"workload"},
          )
        self.assertEqual(vm_queries, expected_vm_filters)
        self.assertEqual(bool(req_queries), expect_request_cores)
        self.assertAlmostEqual(telemetry["gce_vcpus"], expected_gce)
        self.assertAlmostEqual(telemetry["gke_vcpus"], expected_gke)

  def test_resolve_quota_project_prefers_billing_quota_project(self):
    with self.subTest("uses_billing_quota_project_without_querying_core"):
      with mock.patch.object(
          scc_cost_estimator,
          "_run_gcloud",
          autospec=True,
          spec_set=True,
          return_value="projects/billing-quota-proj",
      ) as mock_gcloud:
        self.assertEqual(
            scc_cost_estimator._resolve_quota_project("", ()),
            "billing-quota-proj",
        )
      mock_gcloud.assert_called_once_with(
          "config", "get-value", "billing/quota_project"
      )

    for sentinel in (
        "(unset)",
        "CURRENT_PROJECT",
        "CURRENT_PROJECT_WITH_FALLBACK",
        "LEGACY",
        "",
        "INVALID_PROJECT!",
    ):
      with self.subTest(falls_back_to_core_project=sentinel):
        with mock.patch.object(
            scc_cost_estimator,
            "_run_gcloud",
            autospec=True,
            spec_set=True,
            side_effect=[sentinel, "core-proj"],
        ) as mock_gcloud:
          self.assertEqual(
              scc_cost_estimator._resolve_quota_project("", ()),
              "core-proj",
          )
        self.assertEqual(
            mock_gcloud.call_args_list,
            [
                mock.call("config", "get-value", "billing/quota_project"),
                mock.call("config", "get-value", "project"),
            ],
        )

    with self.subTest("returns_empty_when_both_invalid"):
      with mock.patch.object(
          scc_cost_estimator,
          "_run_gcloud",
          autospec=True,
          spec_set=True,
          side_effect=["INVALID_PROJECT!", "BAD_PROJECT!"],
      ) as mock_gcloud:
        self.assertEqual(scc_cost_estimator._resolve_quota_project("", ()), "")
      self.assertEqual(
          mock_gcloud.call_args_list,
          [
              mock.call("config", "get-value", "billing/quota_project"),
              mock.call("config", "get-value", "project"),
          ],
      )

  def test_http_400_user_project_denied_raises_actionable_quota_error(self):
    url = "https://cloudasset.googleapis.com/v1/organizations/123:searchAllResources"
    user_proj_denied_body = (
        '{"error": {"code": 400, "status": "INVALID_ARGUMENT", "details":'
        ' [{"reason": "USER_PROJECT_DENIED"}]}}'
    )

    with self.subTest("api_get_400_user_project_denied_includes_quota_hint"):
      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=_http_error(url, 400, user_proj_denied_body),
      ) as mock_urlopen:
        with self.assertRaisesRegex(
            scc_cost_estimator.QuotaProjectError,
            r"^HTTP 400 .*Quota project 'deleted-proj' was rejected.*"
            r"--quota-project=PROJECT_ID.*USER_PROJECT_DENIED",
        ):
          scc_cost_estimator.api_get(url, "tok", "deleted-proj")
      self.assertEqual(mock_urlopen.call_count, 1)

    for label, code, body, quota in (
        ("other_400", 400, '{"error": {"code": 400}}', "quota-proj"),
        ("non_400_with_reason", 404, user_proj_denied_body, "quota-proj"),
        ("400_without_quota_project", 400, user_proj_denied_body, ""),
    ):
      with self.subTest(stays_runtime_error=label):
        with mock.patch.object(
            urllib.request,
            "urlopen",
            autospec=True,
            spec_set=True,
            side_effect=_http_error(url, code, body),
        ):
          with self.assertRaisesRegex(
              RuntimeError, rf"^HTTP {code} for "
          ) as ctx:
            scc_cost_estimator.api_get(url, "tok", quota)
        self.assertNotIsInstance(
            ctx.exception, scc_cost_estimator.QuotaProjectError
        )
        self.assertNotIsInstance(
            ctx.exception, scc_cost_estimator.PermissionDeniedError
        )

    self._patch_auth()
    with self.subTest("cai_multi_project_400_fast_fails"):
      queried_urls: list[str] = []

      def fake_cai_400(req: urllib.request.Request, timeout: int = 60):
        del timeout
        queried_urls.append(req.full_url)
        if "proj-b" in req.full_url:
          return _json_response({"results": []})
        raise _http_error(req.full_url, 400, user_proj_denied_body)

      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=fake_cai_400,
      ):
        with self.assertRaisesRegex(
            scc_cost_estimator.QuotaProjectError,
            r"^HTTP 400 .*Quota project 'deleted-proj' was rejected",
        ):
          with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
              scc_cost_estimator.main([
                  "--projects",
                  "proj-a",
                  "proj-b",
                  "--capabilities=posture",
                  "--quota-project=deleted-proj",
                  "--csv-out=",
              ])
      self.assertFalse(any("proj-b" in u for u in queried_urls))

    with self.subTest("monitoring_multi_project_400_fast_fails"):
      queried_urls: list[str] = []

      def fake_mon_400(req: urllib.request.Request, timeout: int = 60):
        del timeout
        queried_urls.append(req.full_url)
        if "searchAllResources" in req.full_url:
          return _json_response({"results": []})
        if "proj-b" in req.full_url:
          return _json_response({"timeSeries": []})
        raise _http_error(req.full_url, 400, user_proj_denied_body)

      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=fake_mon_400,
      ):
        with self.assertRaisesRegex(
            scc_cost_estimator.QuotaProjectError,
            r"^HTTP 400 .*Quota project 'deleted-proj' was rejected",
        ):
          with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
              scc_cost_estimator.main([
                  "--projects",
                  "proj-a",
                  "proj-b",
                  "--capabilities=workload",
                  "--quota-project=deleted-proj",
                  "--csv-out=",
              ])
      self.assertTrue(
          any("monitoring.googleapis.com" in u for u in queried_urls)
      )

    with self.subTest("control_plane_shared_deleted_quota_logs_non_403_sink"):
      queried_cai_urls: list[str] = []
      stderr_buf = io.StringIO()

      def fake_cp_shared_400(req: urllib.request.Request, timeout: int = 60):
        del timeout
        if "searchAllResources" in req.full_url:
          queried_cai_urls.append(req.full_url)
        raise _http_error(req.full_url, 400, user_proj_denied_body)

      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=fake_cp_shared_400,
      ):
        with self.assertRaisesRegex(
            scc_cost_estimator.QuotaProjectError,
            r"^HTTP 400 .*Quota project 'deleted-proj' was rejected",
        ):
          with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(stderr_buf):
              scc_cost_estimator.main([
                  "--projects",
                  "proj-a",
                  "proj-b",
                  "--capabilities=control-plane",
                  "--quota-project=deleted-proj",
                  "--csv-out=",
              ])
      self.assertIn(
          "WARNING: Failed to check LogSinks in CAI", stderr_buf.getvalue()
      )
      self.assertNotIn("Permission denied (HTTP 403)", stderr_buf.getvalue())
      self.assertFalse(any("proj-b" in u for u in queried_cai_urls))

    with self.subTest("projects_mode_without_quota_records_monitoring_error"):
      temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
      csv_path = os.path.join(temp_dir, "deleted_proj_cp.csv")
      stderr_buf = io.StringIO()

      def fake_mixed_cp(req: urllib.request.Request, timeout: int = 60):
        del timeout
        if "deleted-proj" in req.full_url:
          raise _http_error(req.full_url, 400, user_proj_denied_body)
        if "searchAllResources" in req.full_url:
          return _json_response({"results": []})
        return _json_response({
            "timeSeries": [{
                "metric": {
                    "labels": {"log": "cloudaudit.googleapis.com/activity"}
                },
                "points": [{"value": {"int64Value": "1000000"}}],
            }]
        })

      with mock.patch.object(
          urllib.request,
          "urlopen",
          autospec=True,
          spec_set=True,
          side_effect=fake_mixed_cp,
      ):
        with contextlib.redirect_stdout(io.StringIO()):
          with contextlib.redirect_stderr(stderr_buf):
            scc_cost_estimator.main([
                "--projects",
                "healthy-proj",
                "deleted-proj",
                "--capabilities=control-plane",
                f"--csv-out={csv_path}",
            ])
      with open(csv_path, encoding="utf-8", newline="") as csv_file:
        rows = {row[0]: row for row in list(csv.reader(csv_file))[1:]}
      self.assertEqual(rows["healthy-proj"][-1], "OK")
      self.assertEqual(rows["deleted-proj"][-1], "ERROR (Monitoring)")
      self.assertIn("HTTP 400", stderr_buf.getvalue())
      self.assertNotIn("Permission denied (HTTP 403)", stderr_buf.getvalue())


if __name__ == "__main__":
  unittest.main()
