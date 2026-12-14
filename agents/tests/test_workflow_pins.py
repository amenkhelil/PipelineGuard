import re
from pathlib import Path


WORKFLOW_DIR = Path(__file__).parents[2] / ".github" / "workflows"
ACTION_REFERENCE = re.compile(r"^\s*uses:\s+([^@]+)@([^\s#]+)", re.MULTILINE)
SHA = re.compile(r"^[0-9a-f]{40}$")


def test_external_actions_are_pinned_to_commit_shas():
    for workflow in WORKFLOW_DIR.glob("*.yml"):
        for action, revision in ACTION_REFERENCE.findall(
            workflow.read_text(encoding="utf-8")
        ):
            if action.startswith("./"):
                continue
            assert SHA.fullmatch(revision), (
                f"{workflow} uses mutable action reference {action}@{revision}"
            )


def test_workflow_container_images_are_not_mutable_latest_tags():
    for workflow in WORKFLOW_DIR.glob("*.yml"):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            if "image:" in line:
                assert ":latest" not in line and ":master" not in line


def test_failure_triage_collects_text_logs_instead_of_job_log_archives():
    for name in ("pipeline.yml", "reusable-pipeline.yml"):
        workflow = (WORKFLOW_DIR / name).read_text(encoding="utf-8")
        assert 'gh run view "$RUN_ID" --log-failed' in workflow
        assert "actions/jobs/${job_id}/logs" not in workflow
        assert 'if [ ! -s failed-jobs.log ]; then' in workflow


def test_optional_artifact_downloads_check_availability():
    for name in ("pipeline.yml", "reusable-pipeline.yml", "reusable-security.yml"):
        workflow = (WORKFLOW_DIR / name).read_text(encoding="utf-8")
        assert "gh api --paginate" in workflow
        assert "gh run download" in workflow
        assert "Artifact '$artifact_name' is not present; skipping." in workflow
        assert "actions/download-artifact@" not in workflow


def test_reusable_workflow_call_jobs_do_not_set_timeout_minutes():
    for workflow_path in WORKFLOW_DIR.glob("*.yml"):
        text = workflow_path.read_text(encoding="utf-8")
        jobs_match = re.search(r"(?m)^jobs:\s*$", text)
        if not jobs_match:
            continue

        jobs_text = text[jobs_match.end():]
        job_starts = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", jobs_text))
        for index, job_match in enumerate(job_starts):
            block_end = (
                job_starts[index + 1].start()
                if index + 1 < len(job_starts)
                else len(jobs_text)
            )
            job_block = jobs_text[job_match.end():block_end]
            uses = re.search(r"(?m)^    uses:\s+([^\s#]+)", job_block)
            if uses and ".github/workflows/" in uses.group(1):
                timeout = re.search(r"(?m)^    timeout-minutes\s*:", job_block)
                assert timeout is None, (
                    f"{workflow_path}:{job_match.group(1)} calls a reusable workflow "
                    "and cannot define timeout-minutes"
                )
