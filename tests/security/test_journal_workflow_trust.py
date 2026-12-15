"""Closed grants for the same-run, source-bound original journal oracle.

These tests inspect workflow structure only. Artifact byte admission and
original Rust execution remain separate runtime checks.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("journal_workflow_trust", ROOT / "scripts/validate_workflow_trust.py")
assert spec and spec.loader
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

FILE = "hia-native-kernels.yml"
PRODUCER = "journal-original-rust"
CONSUMER = "native-and-original-rust"
DIGEST_ENV = "HEPTABAO_JOURNAL_MANIFEST_SHA256"
DIGEST = "${{ needs.journal-original-rust.outputs.manifest_sha256 }}"
ARTIFACT_ID = "${{ needs.journal-original-rust.outputs.artifact_id }}"
UPLOAD_ID = "${{ steps.publish.outputs.artifact-id }}"
NAME = "heptabao-journal-rust-${{ github.run_id }}-${{ github.run_attempt }}"
DESTINATION = "${{ runner.temp }}/heptabao-hia-reports/journal-oracle"
PUBLICATION = "${{ runner.temp }}/heptabao-journal-rust/"
OLD_DOWNLOAD = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
NEW_DOWNLOAD = "actions/download-artifact@634f93cb2916e3fdff6788551b99b062d0335ce0"


def workflow():
    checkout = {"uses": policy.CHECKOUT_ACTION, "with": {
        "ref": "${{ github.event.pull_request.head.sha || github.sha }}",
        "fetch-depth": 1, "persist-credentials": False}}
    python = {"uses": policy.SETUP_PYTHON_ACTION, "with": {"python-version": "3.13"}}
    upload = {"id": "publish", "uses": policy.UPLOAD_ARTIFACT_ACTION, "with": {
        "name": NAME, "path": PUBLICATION, "if-no-files-found": "error", "retention-days": 14}}
    reports = copy.deepcopy(upload)
    reports.pop("id")
    reports["with"].update(name="hia-native-${{ github.sha }}-${{ github.run_attempt }}",
                           path="${{ runner.temp }}/heptabao-hia-reports/")
    producer = {"runs-on": "ubuntu-24.04", "timeout-minutes": 15,
        "outputs": {"manifest_sha256": "${{ steps.prepare.outputs.manifest_sha256 }}",
                    "artifact_id": UPLOAD_ID},
        "steps": [copy.deepcopy(checkout), copy.deepcopy(python),
                  {"id": "prepare", "run": "python3 -B -m hia.tools.prepare_journal_oracle"}, upload]}
    consumer = {"runs-on": "ubuntu-24.04", "timeout-minutes": 15, "needs": PRODUCER,
        "env": {DIGEST_ENV: DIGEST},
        "steps": [copy.deepcopy(checkout), copy.deepcopy(python),
                  {"run": "python3 -B -m hia.tools.bootstrap_cli"},
                  {"uses": NEW_DOWNLOAD, "with": {"artifact-ids": ARTIFACT_ID, "path": DESTINATION}},
                  {"run": "python3 -B -m hia.tools.qualify"},
                  {"run": "python3 -B -m hia.tools.build"}, reports]}
    return {"name": "journal oracle prerequisite", "on": {"pull_request": {}},
            "permissions": {"contents": "read"}, "jobs": {PRODUCER: producer, CONSUMER: consumer}}


class JournalWorkflowTrustTests(unittest.TestCase):
    def validate(self, document, filename=FILE):
        policy.validate_text(policy.yaml.safe_dump(document, sort_keys=False), filename)

    def reject(self, document, filename=FILE):
        with self.assertRaises(policy.PolicyError):
            self.validate(document, filename)

    def test_exact_same_run_producer_artifact_and_digest_are_admitted(self):
        self.validate(workflow())
        value = workflow()
        value["jobs"][CONSUMER]["needs"] = [PRODUCER]
        self.validate(value)

    def test_old_pin_and_historical_pattern_grant_are_retained(self):
        self.assertEqual(OLD_DOWNLOAD, policy.DOWNLOAD_ARTIFACT_ACTION)
        self.assertEqual(NEW_DOWNLOAD, policy.JOURNAL_DOWNLOAD_ARTIFACT_ACTION)
        self.assertIn(OLD_DOWNLOAD, policy.PINNED_ACTIONS)
        self.assertIn(NEW_DOWNLOAD, policy.PINNED_ACTIONS)
        key = ("plan-v1.3.1-head-and-merge-closure.yml",
               "workflow.jobs.arbitrate-head-and-merge-evidence.steps[3]")
        expected = {"pattern": "v1.3.1-*-technical-receipt-${{ github.run_id }}-${{ github.run_attempt }}",
                    "path": "${{ runner.temp }}/v1.3.1-arbitration/receipts", "merge-multiple": False}
        self.assertEqual(expected, policy.APPROVED_DOWNLOAD_OPTIONS[key])
        policy._v2._download(expected, *key, {}, lambda *_: False, {})

    def test_new_pin_cannot_skip_the_download_option_validator(self):
        for options in ({}, {"artifact-ids": ARTIFACT_ID}, {"path": DESTINATION},
                        {"artifact-ids": ARTIFACT_ID, "path": DESTINATION, "unreviewed": "value"}):
            with self.subTest(options=options):
                value = workflow()
                value["jobs"][CONSUMER]["steps"][3]["with"] = options
                self.reject(value)

    def test_download_grants_cannot_exchange_pins_or_schemas(self):
        value = workflow()
        value["jobs"][CONSUMER]["steps"][3]["uses"] = OLD_DOWNLOAD
        self.reject(value)
        value = workflow()
        value["jobs"][CONSUMER]["steps"][3]["with"] = {
            "pattern": NAME, "path": DESTINATION, "merge-multiple": False}
        self.reject(value)
        with self.assertRaises(policy.PolicyError):
            policy._v2._download_journal(
                {"pattern": "v1.3.1-*", "path": DESTINATION, "merge-multiple": False},
                "plan-v1.3.1-head-and-merge-closure.yml",
                "workflow.jobs.arbitrate-head-and-merge-evidence.steps[3]",
                {}, lambda *_: False, {}, {"jobs": {}})

    def test_download_extra_scope_and_merge_options_are_rejected(self):
        for key, extra in (("github-token", "unused"), ("run-id", 123),
                           ("repository", "other/repository"), ("name", NAME),
                           ("pattern", "*"), ("merge-multiple", True), ("merge-multiple", False)):
            with self.subTest(key=key, extra=extra):
                value = workflow()
                value["jobs"][CONSUMER]["steps"][3]["with"][key] = extra
                self.reject(value)

    def test_download_producer_id_and_destination_are_exact(self):
        for key, replacement in (("artifact-ids", ""), ("artifact-ids", "123"),
                                 ("artifact-ids", "123,456"),
                                 ("artifact-ids", "${{ needs.other.outputs.artifact_id }}"),
                                 ("artifact-ids", "${{ needs.journal-original-rust.outputs.other }}"),
                                 ("artifact-ids", "${{ github.run_attempt }}"),
                                 ("artifact-ids", "${{ inputs.artifact_id }}"),
                                 ("artifact-ids", "prefix-" + ARTIFACT_ID),
                                 ("artifact-ids", ARTIFACT_ID + ",123"),
                                 ("path", DESTINATION + "/"), ("path", "${{ runner.temp }}/"),
                                 ("path", "./"), ("path", "../outside")):
            with self.subTest(key=key, replacement=replacement):
                value = workflow()
                value["jobs"][CONSUMER]["steps"][3]["with"][key] = replacement
                self.reject(value)

    def test_download_filename_job_and_step_are_fixed(self):
        self.reject(workflow(), "other.yml")
        value = workflow()
        value["jobs"][CONSUMER]["steps"].insert(3, {"run": "true"})
        self.reject(value)
        value = workflow()
        value["jobs"]["other-consumer"] = value["jobs"].pop(CONSUMER)
        self.reject(value)

    def test_needs_outputs_have_one_exact_producer_and_output(self):
        for replacement in ("${{ needs.other.outputs.manifest_sha256 }}",
                            "${{ needs.journal-original-rust.outputs.other }}",
                            "${{ toJSON(needs.journal-original-rust.outputs) }}",
                            "prefix-" + DIGEST, DIGEST + "-suffix"):
            with self.subTest(replacement=replacement):
                value = workflow()
                value["jobs"][CONSUMER]["env"][DIGEST_ENV] = replacement
                self.reject(value)

    def test_digest_grant_cannot_move_to_another_environment_location(self):
        value = workflow()
        value["jobs"][CONSUMER]["env"] = {"OTHER_DIGEST": DIGEST}
        self.reject(value)
        value = workflow()
        value["env"] = value["jobs"][CONSUMER].pop("env")
        self.reject(value)
        value = workflow()
        value["jobs"][CONSUMER]["steps"][3]["env"] = value["jobs"][CONSUMER].pop("env")
        self.reject(value)

    def test_prerequisite_and_manifest_binding_are_required(self):
        for replacement in (None, "other", [], [PRODUCER, "other"]):
            with self.subTest(needs=replacement):
                value = workflow()
                value["jobs"][CONSUMER]["needs"] = replacement
                self.reject(value)
        value = workflow()
        value["jobs"][CONSUMER].pop("env")
        self.reject(value)
        value = workflow()
        value["jobs"][CONSUMER]["env"][DIGEST_ENV] = "0" * 64
        self.reject(value)

    def test_dependency_success_cannot_be_bypassed_by_job_condition(self):
        for condition in ("always()", "failure()", True, False):
            with self.subTest(condition=condition):
                value = workflow()
                value["jobs"][CONSUMER]["if"] = condition
                self.reject(value)

    def test_producer_output_must_forward_the_exact_prepare_digest(self):
        for outputs in ({}, {"manifest_sha256": "0" * 64},
                        {"manifest_sha256": "${{ steps.other.outputs.manifest_sha256 }}"},
                        {"manifest_sha256": "${{ steps.prepare.outputs.other }}"},
                        {"manifest_sha256": "${{ steps.prepare.outputs.manifest_sha256 }}", "other": "value"}):
            with self.subTest(outputs=outputs):
                value = workflow()
                outputs["artifact_id"] = UPLOAD_ID
                value["jobs"][PRODUCER]["outputs"] = outputs
                self.reject(value)
        value = workflow()
        value["jobs"][PRODUCER]["steps"][2]["id"] = "other"
        self.reject(value)

    def test_consumer_rerun_cannot_recompute_the_producer_attempt_name(self):
        document = policy.parse_workflow((ROOT / ".github/workflows" / FILE).read_text())
        producer = document["jobs"][PRODUCER]
        consumer = document["jobs"][CONSUMER]
        self.assertEqual(UPLOAD_ID, producer["outputs"]["artifact_id"])
        self.assertEqual(NAME, producer["steps"][3]["with"]["name"])
        self.assertEqual({"artifact-ids": ARTIFACT_ID, "path": DESTINATION},
                         consumer["steps"][3]["with"])
        self.assertEqual(DIGEST, consumer["env"][DIGEST_ENV])
        # Regression for a failed consumer rerun after a successful producer:
        # its new run_attempt must not select an artifact that was never uploaded.
        value = workflow()
        value["jobs"][CONSUMER]["steps"][3]["with"] = {"name": NAME, "path": DESTINATION}
        self.reject(value)

    def test_artifact_output_must_forward_the_exact_upload_id(self):
        for replacement in (None, "", "123", "${{ steps.prepare.outputs.artifact-id }}",
                            "${{ steps.other.outputs.artifact-id }}",
                            "${{ steps.publish.outputs.artifact-url }}", UPLOAD_ID + ",123"):
            with self.subTest(replacement=replacement):
                value = workflow()
                outputs = value["jobs"][PRODUCER]["outputs"]
                if replacement is None:
                    outputs.pop("artifact_id")
                else:
                    outputs["artifact_id"] = replacement
                self.reject(value)

    def test_upload_output_identity_and_pinned_action_are_required(self):
        for key, replacement in (("id", "other"), ("id", "prepare"),
                                 ("uses", policy.SETUP_PYTHON_ACTION)):
            with self.subTest(key=key, replacement=replacement):
                value = workflow()
                value["jobs"][PRODUCER]["steps"][3][key] = replacement
                self.reject(value)
        for name in ("prepare", "publish"):
            with self.subTest(duplicate_id=name):
                value = workflow()
                value["jobs"][PRODUCER]["steps"].append({"id": name, "run": "true"})
                self.reject(value)

    def test_empty_artifact_output_cannot_follow_skipped_or_tolerated_failure(self):
        for index in (None, 2, 3):
            with self.subTest(continue_on_error=index):
                value = workflow()
                producer = value["jobs"][PRODUCER]
                target = producer if index is None else producer["steps"][index]
                target["continue-on-error"] = True
                self.reject(value)
        for index, condition in ((2, False), (2, "always()"), (3, False), (3, "failure()")):
            with self.subTest(index=index, condition=condition):
                value = workflow()
                value["jobs"][PRODUCER]["steps"][index]["if"] = condition
                self.reject(value)
        for missing in ("warn", "ignore"):
            with self.subTest(missing=missing):
                value = workflow()
                value["jobs"][PRODUCER]["steps"][3]["with"]["if-no-files-found"] = missing
                self.reject(value)
        value = workflow()
        value["jobs"][PRODUCER]["steps"][3]["if"] = "always()"
        self.validate(value)

    def test_artifact_output_does_not_create_a_general_expression_grant(self):
        value = workflow()
        value["jobs"][CONSUMER]["env"]["OTHER_ARTIFACT"] = ARTIFACT_ID
        self.reject(value)
        value = workflow()
        value["jobs"][PRODUCER]["steps"][3]["with"]["name"] = ARTIFACT_ID
        self.reject(value)

    def test_download_step_cannot_shadow_the_manifest_digest(self):
        value = workflow()
        value["jobs"][CONSUMER]["steps"][3]["env"] = {DIGEST_ENV: "0" * 64}
        self.reject(value)

    def test_producer_and_native_upload_locations_and_paths_are_exact(self):
        self.assertEqual(PUBLICATION, policy.APPROVED_UPLOAD_PATHS[(FILE,
            "workflow.jobs.journal-original-rust.steps[3]")])
        self.assertEqual("${{ runner.temp }}/heptabao-hia-reports/", policy.APPROVED_UPLOAD_PATHS[(FILE,
            "workflow.jobs.native-and-original-rust.steps[6]")])
        self.assertNotIn((FILE, "workflow.jobs.native-and-original-rust.steps[5]"), policy.APPROVED_UPLOAD_PATHS)
        value = workflow()
        value["jobs"][PRODUCER]["steps"][3]["with"]["path"] = PUBLICATION.rstrip("/")
        self.reject(value)

    def test_registry_has_exact_counts_and_no_unused_download_grants(self):
        self.assertEqual(30, len(policy.APPROVED_UPLOAD_PATHS))
        self.assertEqual(2, len(policy.APPROVED_DOWNLOAD_OPTIONS))
        installed = {}
        for path in sorted((ROOT / ".github/workflows").iterdir()):
            if path.suffix.lower() not in {".yml", ".yaml"}:
                continue
            document = policy.parse_workflow(path.read_text())
            for job_name, job in document["jobs"].items():
                for index, step in enumerate(job["steps"]):
                    if step.get("uses") in (OLD_DOWNLOAD, NEW_DOWNLOAD):
                        key = (path.name, f"workflow.jobs.{job_name}.steps[{index}]")
                        installed[key] = step.get("with", {})
        self.assertEqual(policy.APPROVED_DOWNLOAD_OPTIONS, installed)

    def test_registry_extra_missing_and_artifact_id_schema_grants_fail_closed(self):
        baseline = json.loads((ROOT / "scripts/workflow_trust_action_registry_v2.json").read_text())
        variants = []
        value = copy.deepcopy(baseline)
        value["uploads"].append({"file": "other.yml", "location": "workflow.jobs.other.steps[1]", "path": "extra/"})
        variants.append(value)
        value = copy.deepcopy(baseline)
        value["downloads"].pop()
        variants.append(value)
        value = copy.deepcopy(baseline)
        value["downloads"].append({"file": "other.yml", "location": "workflow.jobs.other.steps[1]",
            "pattern": "extra", "path": "extra/", "merge-multiple": False})
        variants.append(value)
        for field, replacement in (("location", "workflow.jobs.other.steps[3]"),
                                   ("merge-multiple", False), ("github-token", "unused"),
                                   ("name", NAME), ("artifact-ids", "123")):
            value = copy.deepcopy(baseline)
            entry = next(row for row in value["downloads"] if row["file"] == FILE)
            entry[field] = replacement
            variants.append(value)
        for index, registry in enumerate(variants):
            with self.subTest(index=index), patch.object(Path, "read_text", return_value=json.dumps(registry)):
                with self.assertRaises(policy.PolicyError):
                    policy._v2._load_registry()


if __name__ == "__main__":
    unittest.main()
