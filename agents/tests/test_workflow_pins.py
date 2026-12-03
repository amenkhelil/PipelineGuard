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
