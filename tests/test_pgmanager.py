import base64
import copy
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from manager_fixture import fixture
from scripts.pgmanager.contracts import (
    KINDS,
    ROOT,
    Invalid,
    canonical,
    digest,
    load,
    plan,
    read,
    request,
    validate,
)
from scripts.pgmanager.git_state import (
    AUTHORITY_FILES,
    decision_path,
    prove_merge,
    validate_decision,
    verify_authority_layout,
    verify_decision_graph,
)
from scripts.pgmanager.receipts import payload, sign, verify, verify_connect_receipt
from scripts.pgmanager.reconcile import reconcile

from scripts.pgmanager import github


class AuthorityLayout(unittest.TestCase):
    def test_split_authority_requires_exact_code_pin_and_workflows(self):
        pin = b"a" * 40
        for defect in (None, "pin", "workflow", "symlink", "environment"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                for name in (*AUTHORITY_FILES, ".github/CODEOWNERS", "policies/manager-code.sha"):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(pin + b"\n" if name.endswith(".sha") else b"fixture\n")
                workflow = root / ".github/workflows/approval.yml"
                if defect == "pin":
                    (root / "policies/manager-code.sha").write_bytes(b"b" * 40 + b"\n")
                elif defect == "workflow":
                    workflow.write_bytes(b"changed\n")
                elif defect == "symlink":
                    workflow.unlink()
                    workflow.symlink_to(root / ".github/CODEOWNERS")
                policy = {} if defect == "environment" else {"environment": "dev"}
                with (
                    patch("scripts.pgmanager.git_state.authority_root", return_value=root),
                    patch(
                        "scripts.pgmanager.git_state.subprocess.check_output",
                        side_effect=[pin + b"\n", *([b"fixture\n"] * len(AUTHORITY_FILES))],
                    ),
                ):
                    if defect:
                        with self.assertRaises(Invalid):
                            verify_authority_layout(policy)
                    else:
                        verify_authority_layout(policy)


class Contracts(unittest.TestCase):
    def setUp(self):
        self.items = fixture(digest)

    def test_examples_all_contract_types_and_plan(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(
                    request(read(ROOT / "examples/valid" / f"{kind}.json"))["kind"], kind
                )
                with self.assertRaises(Invalid):
                    request(read(ROOT / "examples/invalid" / f"{kind}.json"))
        by_sha = {digest(item): item for item in self.items.values()}
        ordered = plan(by_sha)
        for sha, item in by_sha.items():
            self.assertTrue(
                all(ordered.index(dep) < ordered.index(sha) for dep in item["depends_on"])
            )

    def test_strict_json(self):
        for raw in (b'{"version":1,"version":2}', b'{"value":NaN}', b"[" * 70000):
            with self.assertRaises(Invalid):
                load(raw)
        self.assertEqual(digest({"b": 1, "a": 2}), digest({"a": 2, "b": 1}))

    def test_scope_and_dependency_errors(self):
        for key, update in [
            ("writer_connect", {"grantee": "other__writer"}),
            ("writer_connect", {"privilege": "ALL"}),
            ("writer", {"name": "demo__bad;ddl"}),
            ("future_tables", {"privilege": "USAGE"}),
            ("event_note", {"column": {"name": "x", "type": "text", "nullable": False}}),
        ]:
            with self.subTest(key=key, update=update), self.assertRaises(Invalid):
                item = self.items[key]
                request(item | {"spec": item["spec"] | update})
        for key, update in [
            ("writer_connect", {"depends_on": [digest(self.items["other_user"])]}),
            ("event_note", {"depends_on": []}),
            (
                "events_unique",
                {"spec": self.items["events_unique"]["spec"] | {"columns": ["note"]}},
            ),
        ]:
            with self.subTest(key=key), self.assertRaises(Invalid):
                items = self.items | {key: self.items[key] | update}
                plan({digest(item): item for item in items.values()})

    def test_conflicting_physical_identity(self):
        role = self.items["writer"] | {"id": "second"}
        items = [*self.items.values(), role]
        with self.assertRaises(Invalid):
            plan({digest(item): item for item in items})


class AirflowDiscovery(unittest.TestCase):
    def setUp(self):
        self.api = Mock(consumer_reader=None)
        self.item = fixture(digest)["writer_connect"]
        self.path = "requests/demo/writer_connect.json"
        self.pinned = "a" * 40
        self.tip = "b" * 40
        self.main = "c" * 40
        self.origin = "example/consumer"
        self.airflow = "example/airflow"
        self.policy = {
            "version": 1,
            "repository": "example/postgres",
            "instance": "cluster_dev",
            "administrators": ["admin"],
            "environment": "dev",
            "projects": {
                "demo": {
                    "repository": self.origin,
                    "branch": "air-dev",
                    "airflow_deployment": {"repository": self.airflow, "project": "demo-pipelines"},
                }
            },
        }
        self.manifest = {
            "contract_version": 1,
            "project_id": "demo-pipelines",
            "repository": self.origin,
            "branch": "air-dev",
            "environment": "development",
            "bundle_path": "airflow",
            "commit_sha": self.pinned,
            "enabled": True,
        }
        self.source = {"repository": self.origin, "commit": self.pinned, "path": self.path}
        self.replies = {
            f"repos/{self.origin}": {"visibility": "public"},
            f"repos/{self.airflow}": {"visibility": "public"},
            f"repos/{self.origin}/branches/air-dev": {"commit": {"sha": self.tip}},
            f"repos/{self.airflow}/branches/main": {
                "protected": True,
                "commit": {"sha": self.main},
            },
            f"repos/{self.airflow}/commits/{self.main}": {
                "sha": self.main,
                "commit": {
                    "verification": {"verified": True, "reason": "valid"},
                },
            },
            f"repos/{self.origin}/compare/{self.pinned}...{self.tip}": {
                "merge_base_commit": {"sha": self.pinned},
            },
            f"repos/{self.origin}/git/trees/{self.pinned}?recursive=1": {
                "truncated": False,
                "tree": [{"mode": "100644", "path": self.path}],
            },
            f"repos/{self.origin}/contents/{self.path}?ref={self.pinned}": self.blob(self.item),
        }
        self.api.get.side_effect = self.lookup

    @staticmethod
    def blob(value):
        data = canonical(value)
        return {
            "type": "file",
            "encoding": "base64",
            "size": len(data),
            "content": base64.b64encode(data).decode(),
        }

    def lookup(self, path):
        if (
            path
            == f"repos/{self.airflow}/contents/projects/dev/demo-pipelines.json?ref={self.main}"
        ):
            return self.blob(self.manifest)
        return self.replies[path]

    def test_discovers_only_the_approved_airflow_revision(self):
        self.assertEqual(
            github.discover(self.api, self.policy), {digest(self.item): (self.item, self.source)}
        )
        self.api.get.assert_any_call(f"repos/{self.origin}/git/trees/{self.pinned}?recursive=1")
        self.assertNotIn(
            f"repos/{self.origin}/git/trees/{self.tip}?recursive=1",
            [call.args[0] for call in self.api.get.call_args_list],
        )

    def test_invalid_project_does_not_publish_partial_requests_or_block_other_projects(self):
        project = "aqua"
        repo = "example/water"
        valid = fixture(digest)["writer"] | {
            "project": project,
            "spec": {"name": "aqua_writer", "login": True},
        }
        invalid = valid | {"id": "extra", "spec": {"name": "aqua_extra", "login": True}}
        requests = {f"requests/{project}/{item['id']}.json": item for item in (valid, invalid)}
        self.policy["projects"][project] = {
            "repository": repo,
            "branch": "main",
            "catalog_scope": {
                "project": "aqua-dev",
                "databases": ["aqua_db"],
                "roles": ["aqua_writer"],
            },
        }
        self.replies |= {
            f"repos/{self.policy['repository']}": {"visibility": "private"},
            f"repos/{repo}": {"visibility": "public"},
            f"repos/{repo}/branches/main": {"commit": {"sha": self.tip}},
            f"repos/{repo}/git/trees/{self.tip}?recursive=1": {
                "truncated": False,
                "tree": [{"mode": "100644", "path": path} for path in requests],
            },
        }
        for path, item in requests.items():
            self.replies[f"repos/{repo}/contents/{path}?ref={self.tip}"] = self.blob(item)

        errors = {}
        self.assertEqual(
            github.discover(self.api, self.policy, project_errors=errors),
            {digest(self.item): (self.item, self.source)},
        )
        self.assertEqual(errors, {project: "Nome físico fora do âmbito de catálogo do projeto"})
        with self.assertRaisesRegex(Invalid, "Nome físico fora do âmbito"):
            github.discover(self.api, self.policy)

    def test_shared_airflow_revision_keeps_legacy_dev_and_selects_only_prd_requests(self):
        prod_path = "requests/prd/demo/writer_connect.json"
        dev_scoped_path = "requests/dev/demo/writer_connect.json"
        prod_item = self.item | {"spec": self.item["spec"] | {"database": "demo__production"}}
        prod_policy = copy.deepcopy(self.policy)
        prod_policy.update(environment="prd", instance="cluster_prd")
        prod_policy["projects"]["demo"].update(branch="main", request_layout="environment")
        prod_manifest = self.manifest | {"environment": "production", "branch": "main"}
        repo = f"repos/{self.origin}"
        tree = self.replies[f"{repo}/git/trees/{self.pinned}?recursive=1"]["tree"]
        tree.extend({"mode": "100644", "path": path} for path in (prod_path, dev_scoped_path))
        self.replies |= {
            f"{repo}/branches/main": {"commit": {"sha": self.tip}},
            f"{repo}/contents/{prod_path}?ref={self.pinned}": self.blob(prod_item),
            f"repos/{self.airflow}/contents/projects/prd/demo-pipelines.json?ref={self.main}": self.blob(
                prod_manifest
            ),
        }
        validate(prod_policy, "policy")
        self.assertEqual(
            github.discover(self.api, self.policy), {digest(self.item): (self.item, self.source)}
        )
        prod_found = github.discover(self.api, prod_policy)
        self.assertEqual(
            prod_found, {digest(prod_item): (prod_item, self.source | {"path": prod_path})}
        )
        self.assertNotIn(
            f"{repo}/contents/{dev_scoped_path}?ref={self.pinned}",
            [call.args[0] for call in self.api.get.call_args_list],
        )
        for path in (self.path, dev_scoped_path):
            source = self.source | {"path": path}
            decision = {
                "version": 1,
                "action": "approve",
                "issue": 10,
                "request_sha256": digest(self.item),
                "source": source,
                "request": self.item,
            }
            with self.subTest(path=path), self.assertRaisesRegex(Invalid, "fora da autoridade"):
                validate_decision(decision, prod_policy)
        del prod_policy["environment"]
        with self.assertRaisesRegex(Invalid, "ambiente explícito"):
            github.remote_request(self.api, self.source | {"path": prod_path}, policy=prod_policy)

    def test_shared_revision_preserves_old_dev_ticket_when_the_payload_is_identical(self):
        old = "e" * 40
        historical = self.source | {"commit": old}
        sha = digest(self.item)
        historical_decision = {
            "version": 1,
            "action": "approve",
            "issue": 10,
            "request_sha256": sha,
            "source": historical,
            "request": self.item,
        }
        self.replies |= {
            f"repos/{self.origin}/compare/{old}...{self.tip}": {"merge_base_commit": {"sha": old}},
            f"repos/{self.origin}/contents/{self.path}?ref={old}": self.blob(self.item),
        }
        github.validate_origin(self.api, historical_decision, self.policy)
        author = {"login": github.BOT}
        issue = {
            "number": 10,
            "id": 110,
            "user": author,
            "state": "closed",
            "labels": [{"name": "pg-state:VERIFIED"}],
            "body": github.issue_body(sha, self.item, historical),
        }
        parent = {"number": 2, "user": author, "body": "<!-- postgres-project:v1 demo -->"}
        self.api.pages.side_effect = {
            f"repos/{self.policy['repository']}/issues?state=all": [parent, issue],
            f"repos/{self.policy['repository']}/issues/2/sub_issues": [issue],
        }.__getitem__
        self.assertEqual(
            github.publish(self.api, self.policy, github.discover(self.api, self.policy)),
            {sha: issue},
        )
        self.api.send.assert_not_called()
        github.assert_ticket(issue, historical_decision)
        self.replies[f"repos/{self.origin}/contents/{self.path}?ref={self.pinned}"] = self.blob(
            self.item | {"spec": self.item["spec"] | {"privilege": "TEMPORARY"}}
        )
        with self.assertRaisesRegex(Invalid, "fora do manifesto Airflow"):
            github.validate_origin(self.api, historical_decision, self.policy)

    def test_disabled_wrong_environment_and_unprotected_manifest(self):
        self.manifest["enabled"] = False
        self.assertEqual(github.discover(self.api, self.policy), {})
        self.manifest.update(enabled=True, environment="production")
        with self.assertRaisesRegex(Invalid, "ambiente registado"):
            github.discover(self.api, self.policy)
        self.replies[f"repos/{self.airflow}/branches/main"]["protected"] = False
        with self.assertRaisesRegex(Invalid, "protegida e assinada"):
            github.discover(self.api, self.policy)

    def test_new_approval_follows_active_manifest_and_revocation_remains_available(self):
        decision = {
            "version": 1,
            "action": "approve",
            "issue": 14,
            "request_sha256": digest(self.item),
            "source": self.source,
            "request": self.item,
        }
        github.validate_origin(self.api, decision, self.policy)
        self.manifest["enabled"] = False
        with self.assertRaisesRegex(Invalid, "fora do manifesto Airflow"):
            github.validate_origin(self.api, decision, self.policy)
        github.validate_origin(self.api, decision | {"action": "revoke"}, self.policy)


class Authorization(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "repository": "example/manager",
            "projects": {
                "demo": {"repository": "example/demo", "branch": "main"},
            },
            "administrators": ["admin"],
        }
        self.value = fixture(digest)["writer_connect"]
        self.sha = digest(self.value)
        self.source = {
            "repository": "example/demo",
            "commit": "a" * 40,
            "path": "requests/demo/writer_connect.json",
        }
        self.grant = {
            "version": 1,
            "action": "approve",
            "request_sha256": self.sha,
            "issue": 14,
            "source": self.source,
            "request": self.value,
        }
        self.issue = {
            "number": 14,
            "user": {"login": github.BOT},
            "body": github.issue_body(self.sha, self.value, self.source),
            "labels": [],
            "state": "open",
        }

    def test_approval_scope(self):
        self.assertEqual(validate_decision(self.grant, self.policy), self.grant)
        for update in (
            {"request_sha256": "b" * 64},
            {"source": self.source | {"repository": "wrong/demo"}},
        ):
            with self.assertRaises(Invalid):
                validate_decision(self.grant | update, self.policy)
        with self.assertRaises(Invalid):
            verify_decision_graph({decision_path(self.grant): self.grant})
        with self.assertRaises(Invalid):
            verify_decision_graph({"revoke": self.grant | {"action": "revoke"}})

    def test_private_consumer_readback_and_publication_boundary(self):
        commit = self.source["commit"]
        path = self.source["path"]
        root = "repos/example/demo"
        encoded = canonical(self.value)
        source_responses = {
            root: {"visibility": "private"},
            f"{root}/branches/main": {"commit": {"sha": commit}},
            f"{root}/git/trees/{commit}?recursive=1": {
                "truncated": False,
                "tree": [{"mode": "100644", "path": path}],
            },
            f"{root}/contents/{path}?ref={commit}": {
                "type": "file",
                "size": len(encoded),
                "encoding": "base64",
                "content": base64.b64encode(encoded).decode(),
            },
        }
        api = Mock()
        api.get.side_effect = {"repos/example/manager": {"visibility": "private"}}.__getitem__
        api.consumer_reader.get.side_effect = source_responses.__getitem__
        self.assertEqual(github.discover(api, self.policy), {self.sha: (self.value, self.source)})
        github.validate_origin(api, self.grant, self.policy)
        github.validate_origin(api, self.grant, self.policy, check_branch=False)
        api.send.assert_not_called()
        api.consumer_reader.send.assert_not_called()

        api.get.side_effect = {"repos/example/manager": {"visibility": "public"}}.__getitem__
        api.consumer_reader.reset_mock()
        with self.assertRaises(Invalid):
            github.discover(api, self.policy)
        with self.assertRaises(Invalid):
            github.validate_origin(api, self.grant, self.policy)
        self.assertEqual(
            [call.args for call in api.consumer_reader.get.call_args_list], [(root,), (root,)]
        )

    def test_ticket_and_protected_main(self):
        github.assert_ticket(self.issue, self.grant)
        with self.assertRaises(Invalid):
            github.assert_ticket(self.issue | {"user": {"login": "admin"}}, self.grant)

        class API:
            def __init__(self, *, signed_rule=True, verified=True):
                self.signed_rule = signed_rule
                self.verified = verified

            def get(self, path):
                if path.endswith("/branches/main") and "/rules/" not in path:
                    return {"protected": True, "commit": {"sha": "a" * 40}}
                if "/commits/" in path:
                    return {
                        "sha": path.rsplit("/", 1)[-1],
                        "commit": {"verification": {"verified": self.verified, "reason": "valid"}},
                    }
                return [
                    {
                        "type": "pull_request",
                        "parameters": {
                            "required_approving_review_count": 1,
                            "dismiss_stale_reviews_on_push": True,
                            "require_code_owner_review": True,
                        },
                    },
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "strict_required_status_checks_policy": True,
                            "required_status_checks": [
                                {"context": name, "integration_id": 15368}
                                for name in ("approval", "quality", "secrets")
                            ],
                        },
                    },
                    {"type": "deletion"},
                    {"type": "non_fast_forward"},
                    *([{"type": "required_signatures"}] if self.signed_rule else []),
                ]

        github.main_protection(API(), "example/manager", "a" * 40)
        with self.assertRaises(github.GitHubError):
            github.main_protection(API(), "example/manager", "b" * 40)
        for api in (API(signed_rule=False), API(verified=False)):
            with self.assertRaises(github.GitHubError):
                github.main_protection(api, "example/manager", "a" * 40)

    def test_provenance_matches_merge_commit_and_actual_admin(self):
        value = self.grant
        path = decision_path(value)
        commit = "b" * 40
        base = "c" * 40
        outputs = [canonical(value), commit.encode(), base.encode(), f"A\t{path}\n".encode()]

        class API:
            def __init__(
                self, permission, actual_sha, unsigned=None, event="workflow_run", branch="main"
            ):
                self.role = permission
                self.actual_sha = actual_sha
                self.unsigned = unsigned
                self.event = event
                self.branch = branch

            def pages(self, path):
                if path.endswith("/statuses"):
                    return [
                        {
                            "id": 1,
                            "context": "approval",
                            "created_at": "2030-01-01",
                            "state": "success",
                            "creator": {"login": github.BOT},
                            "target_url": "https://github.com/example/manager/actions/runs/234",
                        }
                    ]
                if path.endswith("/reviews"):
                    return [
                        {
                            "user": {"login": "reviewer"},
                            "state": "APPROVED",
                            "commit_id": "d" * 40,
                            "submitted_at": "2030-01-01",
                        }
                    ]
                return [{"number": 15}]

            def get(self, path):
                if "/commits/" in path:
                    sha = path.rsplit("/", 1)[-1]
                    return {
                        "sha": sha,
                        "commit": {
                            "verification": {"verified": sha != self.unsigned, "reason": "valid"}
                        },
                    }
                if "/actions/runs/" in path:
                    return {
                        "event": self.event,
                        "head_branch": self.branch,
                        "head_repository": {"full_name": "example/manager"},
                        "head_sha": base,
                        "path": ".github/workflows/approval.yml",
                        "conclusion": "success",
                        "created_at": "2030-01-01",
                    }
                return {
                    "merged": True,
                    "merged_at": "2030-01-02",
                    "number": 15,
                    "head": {"sha": "d" * 40},
                    "user": {"login": "author"},
                    "merge_commit_sha": self.actual_sha,
                    "merged_by": {"login": "admin"},
                    "base": {"ref": "main", "repo": {"full_name": "example/manager"}},
                }

            def permission(self, repo, actor):
                return self.role

        for event in ("workflow_run", "workflow_dispatch", "pull_request_target"):
            with (
                self.subTest(event=event),
                patch("scripts.pgmanager.git_state.git", side_effect=outputs),
            ):
                proof = prove_merge(
                    API("admin", commit, event=event), path, value, self.policy, commit
                )
                self.assertEqual(proof["merge_commit"], commit)
                self.assertEqual(proof["pr"], 15)
        for permission, actual in [("write", commit), ("admin", base)]:
            with (
                patch("scripts.pgmanager.git_state.git", side_effect=outputs),
                self.assertRaises(Invalid),
            ):
                prove_merge(API(permission, actual), path, value, self.policy, commit)
        for unsigned in (commit, base, "d" * 40):
            with (
                patch("scripts.pgmanager.git_state.git", side_effect=outputs),
                self.assertRaises(Invalid),
            ):
                prove_merge(
                    API("admin", commit, unsigned=unsigned), path, value, self.policy, commit
                )
        for arguments in ({"branch": "work"}, {"event": "push"}):
            with (
                patch("scripts.pgmanager.git_state.git", side_effect=outputs),
                self.assertRaises(Invalid),
            ):
                prove_merge(API("admin", commit, **arguments), path, value, self.policy, commit)

    def test_automation_publishes_only_a_verified_decision_commit(self):
        snapshot = "b" * 40
        branch = f"automation/pg-approve-{self.sha}"
        path = decision_path(self.grant)
        writes = []
        calls = []

        class API:
            def pages(self, endpoint):
                return []

            def send(self, method, endpoint, body):
                writes.append((method, endpoint, body))

            def graphql(self, query, **variables):
                calls.append(variables["input"])
                return {
                    "createCommitOnBranch": {
                        "commit": {
                            "oid": "c" * 40,
                            "signature": self.signature,
                        }
                    }
                }

        api = API()
        api.signature = None
        with self.assertRaises(github.GitHubError):
            github.create_decision_pr(api, api, self.policy, self.grant, snapshot)
        self.assertEqual([endpoint.rsplit("/", 1)[-1] for _, endpoint, _ in writes], ["refs"])

        writes.clear()
        api.signature = {"isValid": True, "state": "VALID"}
        github.create_decision_pr(api, api, self.policy, self.grant, snapshot)
        self.assertEqual(writes[-1][1], "repos/example/manager/pulls")
        self.assertEqual(writes[-1][2]["head"], branch)
        self.assertEqual(calls[-1]["expectedHeadOid"], snapshot)
        addition = calls[-1]["fileChanges"]["additions"][0]
        self.assertEqual(addition["path"], path)
        self.assertEqual(load(base64.b64decode(addition["contents"])), self.grant)

    def test_comment_must_be_unedited_and_scope_exact(self):
        comment = {
            "body": f"/approve {self.sha}",
            "user": {"login": "admin", "type": "User"},
            "created_at": "2030-01-01",
            "updated_at": "2030-01-01",
        }

        class API:
            def __init__(self, comments):
                self.comments = comments

            def pages(self, path):
                return self.comments

            def permission(self, repo, actor):
                return "admin"

        untrusted = [
            comment | {"updated_at": "2030-01-02"},
            comment | {"body": f"/approve {'b' * 64}"},
            comment | {"user": {"login": "contributor", "type": "User"}},
        ]
        self.assertIsNone(
            github.trusted_command(
                API(untrusted), "example/manager", self.policy, self.issue, self.sha
            )
        )
        self.assertEqual(
            github.trusted_command(
                API([comment, *untrusted]), "example/manager", self.policy, self.issue, self.sha
            ),
            "approve",
        )

    def test_adoption_is_for_durable_approved_identity(self):
        item = fixture(digest)["data"]
        sha = digest(item)
        approval = self.grant | {
            "request": item,
            "request_sha256": sha,
            "source": self.source | {"path": "requests/demo/data.json"},
        }
        adoption = approval | {"action": "adopt", "adoption_sha256": "f" * 64}
        validate_decision(adoption, self.policy)
        verify_decision_graph({"approve": approval, "adopt": adoption})
        with self.assertRaises(Invalid):
            verify_decision_graph({"approve": approval, "adopt": adoption | {"issue": 90}})
        with self.assertRaises(Invalid):
            validate_decision(
                self.grant | {"action": "adopt", "adoption_sha256": "f" * 64}, self.policy
            )

    def test_only_signed_effective_receipt_closes_issue(self):
        writes = []
        issue = self.issue

        class API:
            def get(self, path):
                return issue

            def pages(self, path):
                return []

            def send(self, method, path, body):
                writes.append((method, path, body))
                return issue | body

        github.report(
            API(), self.policy, self.grant, {"status": "DRIFT", "pre": "PASS", "post": "MISMATCH"}
        )
        self.assertFalse(any(body.get("state") == "closed" for _, _, body in writes))
        github.report(
            API(), self.policy, self.grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}
        )
        self.assertFalse(any(body.get("state") == "closed" for _, _, body in writes))

    def test_receipt_signature_binding_and_freshness(self):
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        policy = {"instance": "fixture"}
        snapshot = "b" * 40
        value = payload(
            self.sha,
            self.grant | {"merge_commit": snapshot, "pr": 20},
            {"pre": "PASS", "post": "PASS"},
            policy,
            snapshot,
            "1",
            now,
        )
        with tempfile.TemporaryDirectory() as area:
            key, pub = Path(area) / "key", Path(area) / "pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
            envelope = sign(key, value)
            binding = {
                "version": 1,
                "project": "demo",
                "instance": "fixture",
                "request_sha256": self.sha,
                "receipt_sha256": digest(envelope),
                "resource": {
                    "database": "demo__data",
                    "role": "demo__writer",
                    "credential_ref": "opaque",
                },
            }
            self.assertEqual(verify(envelope, pub, binding, snapshot, now=now), value)
            altered = copy.deepcopy(envelope)
            altered["payload"]["issue"] += 1
            with self.assertRaises(Invalid):
                verify(
                    altered, pub, binding | {"receipt_sha256": digest(altered)}, snapshot, now=now
                )
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding, snapshot, now=now.replace(hour=3))
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding | {"instance": "other"}, snapshot, now=now)
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding, snapshot, environment="dev", now=now)

            scoped = payload(
                self.sha,
                self.grant | {"merge_commit": snapshot, "pr": 20},
                {"pre": "PASS", "post": "PASS"},
                policy | {"environment": "dev"},
                snapshot,
                "1",
                now,
                system_identifier="1234",
            )
            scoped_envelope = sign(key, scoped)
            expected = binding | {
                "receipt_sha256": digest(scoped_envelope),
                "scope": {"environment": "dev", "system_identifier_sha256": digest("1234")},
            }
            self.assertEqual(
                verify(scoped_envelope, pub, expected, snapshot, environment="dev", now=now),
                scoped,
            )
            with self.assertRaises(Invalid):
                verify(scoped_envelope, pub, expected, snapshot, environment="prd", now=now)
            for different_scope in (
                {"environment": "prd", "system_identifier_sha256": digest("1234")},
                {"environment": "dev", "system_identifier_sha256": digest("9876")},
            ):
                with self.assertRaises(Invalid):
                    verify(
                        scoped_envelope,
                        pub,
                        expected | {"scope": different_scope},
                        snapshot,
                        now=now,
                    )
            with self.assertRaises(Invalid):
                verify(
                    scoped_envelope,
                    pub,
                    binding | {"receipt_sha256": digest(scoped_envelope)},
                    snapshot,
                    now=now,
                )

            later = now + timedelta(days=30)
            self.assertEqual(
                verify_connect_receipt(
                    scoped_envelope, pub, expected, snapshot, environment="dev", now=later
                ),
                scoped,
            )
            tampered = copy.deepcopy(scoped_envelope)
            tampered["payload"]["issue"] += 1
            for receipt, supplied, revision, environment, instant in (
                (tampered, expected | {"receipt_sha256": digest(tampered)}, snapshot, "dev", later),
                (scoped_envelope, expected, "c" * 40, "dev", later),
                (scoped_envelope, expected, snapshot, "prd", later),
                (scoped_envelope, expected, snapshot, None, later),
                (scoped_envelope, expected, snapshot, "dev", now - timedelta(seconds=1)),
                (
                    scoped_envelope,
                    expected
                    | {"scope": expected["scope"] | {"system_identifier_sha256": digest("9876")}},
                    snapshot,
                    "dev",
                    later,
                ),
                (envelope, binding, snapshot, "dev", later),
            ):
                with self.assertRaises(Invalid):
                    verify_connect_receipt(
                        receipt, pub, supplied, revision, environment=environment, now=instant
                    )

    def test_connect_receipt_expires_with_a_transitive_dependency(self):
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        deadline = now + timedelta(minutes=10)
        expiry = deadline.isoformat().replace("+00:00", "Z")
        items = fixture(digest)
        member = items["reader_member"] | {"expires_at": expiry}
        prerequisite = items["reader_connect"] | {
            "depends_on": [*items["reader_connect"]["depends_on"], digest(member)]
        }
        connection = self.value | {"depends_on": [*self.value["depends_on"], digest(prerequisite)]}
        sha = digest(connection)
        snapshot = "b" * 40
        approvals = {
            digest(item): {"request": item, "merge_commit": snapshot, "pr": 20, "issue": 14}
            for item in (
                items["data"],
                items["writer"],
                items["reader"],
                items["readers"],
                member,
                prerequisite,
                connection,
            )
        }
        postgres = Mock()
        postgres.apply.return_value = (False, None)
        states = reconcile(postgres, approvals, {}, lambda: None, now=now)
        self.assertEqual(states[sha]["status"], "VERIFIED")
        self.assertNotIn("expires_at", states[digest(items["writer"])])
        policy = {"instance": "fixture"}
        proof = payload(sha, approvals[sha], states[sha], policy, snapshot, "1", now)
        self.assertEqual(proof["expires_at"], expiry)
        with self.assertRaises(Invalid):
            payload(sha, approvals[sha], states[sha], policy, snapshot, "1", deadline)

        with tempfile.TemporaryDirectory() as area:
            key, pub = Path(area) / "key", Path(area) / "pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
            envelope = sign(key, proof)
            binding = {
                "version": 1,
                "project": "demo",
                "instance": "fixture",
                "request_sha256": sha,
                "receipt_sha256": digest(envelope),
                "resource": {
                    "database": "demo__data",
                    "role": "demo__writer",
                    "credential_ref": "opaque",
                },
            }
            self.assertEqual(
                verify(envelope, pub, binding, snapshot, now=deadline - timedelta(seconds=1)), proof
            )
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding, snapshot, now=deadline)

            scope = {"environment": "prd", "system_identifier_sha256": digest("1234")}
            scoped = proof | {"scope": scope}
            receipt = sign(key, scoped)
            registered = binding | {"receipt_sha256": digest(receipt), "scope": scope}
            self.assertEqual(
                verify_connect_receipt(
                    receipt,
                    pub,
                    registered,
                    snapshot,
                    environment="prd",
                    now=deadline - timedelta(seconds=1),
                ),
                scoped,
            )
            with self.assertRaises(Invalid):
                verify_connect_receipt(
                    receipt, pub, registered, snapshot, environment="prd", now=deadline
                )


if __name__ == "__main__":
    unittest.main()
