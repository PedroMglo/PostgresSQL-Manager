"""Run the existing PKI writer only after validating a sealed private request."""

import os
import re

from scripts.pgmanager.contracts import ROOT, digest
from scripts.pgmanager.git_state import authority_root, git, revision
from scripts.pgmanager.github import assert_ticket, main_protection, report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.sealed_approvals import MANAGER, OID, code_git

from .preflight import qualify_sealed_security
from .requests import stage_security_material


def stage_sealed_security(api, policy, envelope, snapshot, source_revision, issue):
    repository = policy["repository"]
    if (
        issue < 1
        or os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("PGMANAGER_SEALED_SECURITY_ENABLED") != "true"
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or not re.fullmatch(r"[0-9]+", os.environ.get("GITHUB_RUN_ID", ""))
        or authority_root() == ROOT
    ):
        raise Blocked("A execução PKI selada exige um job da autoridade privada e opt-in")
    private_revision = revision()
    if (
        os.environ.get("GITHUB_SHA") != private_revision
        or not OID.fullmatch(snapshot)
        or code_git("rev-parse", "HEAD").decode().strip() != snapshot
        or code_git("status", "--porcelain", "--untracked-files=all", "--ignored")
        or git("status", "--porcelain", "--untracked-files=all", "--ignored")
    ):
        raise Blocked("A execução PKI selada exige checkouts fixados e código limpo")

    qualified = qualify_sealed_security(api, policy, envelope, snapshot, source_revision)
    grant = {
        "request": qualified.item,
        "request_sha256": digest(qualified.item),
        "source": qualified.source,
        "issue": issue,
        "pr": qualified.proof["approval_pr"],
        "merge_commit": qualified.proof["approval_commit"],
        "system_identifier": envelope["system_identifier"],
    }
    issue_path = f"repos/{repository}/issues/{issue}"
    assert_ticket(api.get(issue_path), grant)

    def guard():
        main_protection(api, MANAGER, snapshot)
        tip = api.get(f"repos/{repository}/branches/main")["commit"]["sha"]
        if tip != private_revision or api.get(f"repos/{repository}").get("visibility") != "private":
            raise Blocked("A autoridade privada mudou durante a execução PKI")
        assert_ticket(api.get(issue_path), grant)

    receipt = stage_security_material(
        grant, qualified.role, qualified.directory, qualified.ca, snapshot, guard
    )
    guard()
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
