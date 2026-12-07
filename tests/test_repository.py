"""Repository invariants: run-mode scripts, import bans, image, release and env."""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from ai_gateway.core.config import Settings

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "ai_gateway"
SCRIPTS = PACKAGE / "scripts"
RUN_MODE_SCRIPTS = ("docker_start.sh", "scheduler_start.sh", "pre_start.sh")


def _commands(path: Path) -> list[str]:
    """Return the script's non-comment, non-blank lines."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


@pytest.mark.parametrize("name", RUN_MODE_SCRIPTS)
def test_run_mode_scripts_never_run_alembic(name: str) -> None:
    for line in _commands(SCRIPTS / name):
        assert not re.search(r"\balembic\b", line), line
        assert not re.search(r"\b(upgrade|revision|autogenerate)\b", line), line


@pytest.mark.parametrize("name", ("docker_start.sh", "scheduler_start.sh"))
def test_run_modes_run_the_pre_start_checks(name: str) -> None:
    assert "./ai_gateway/scripts/pre_start.sh" in "\n".join(_commands(SCRIPTS / name))


def test_pre_start_runs_the_revision_check() -> None:
    assert "python -m ai_gateway.prestart" in "\n".join(
        _commands(SCRIPTS / "pre_start.sh")
    )


def test_only_ai_migrate_upgrades_and_it_never_autogenerates() -> None:
    commands = "\n".join(_commands(SCRIPTS / "ai_migrate.sh"))
    assert "alembic -c /opt/ai_gateway/alembic.ini upgrade head" in commands
    assert "revision" not in commands
    assert "autogenerate" not in commands


def test_the_dockerfile_never_migrates_and_drops_root() -> None:
    dockerfile = (PACKAGE / "Dockerfile").read_text(encoding="utf-8")
    assert "upgrade head" not in dockerfile
    assert "useradd --uid 1000 --gid appuser" in dockerfile
    assert "\nUSER 1000:1000\n" in dockerfile
    assert "python -m pip uninstall -y pip" in dockerfile
    digests = re.findall(
        r"^FROM python:3\.14-slim@sha256:([0-9a-f]{64})", dockerfile, re.M
    )
    assert len(digests) == 2 and digests[0] == digests[1]


def test_the_dockerfile_carries_the_debian_patch_layer() -> None:
    dockerfile = (PACKAGE / "Dockerfile").read_text(encoding="utf-8")
    assert (
        "RUN apt-get update \\\n"
        "    && apt-get upgrade -y \\\n"
        "    && rm -rf /var/lib/apt/lists/*\n"
    ) in dockerfile


PUBLISH_WORKFLOW = ROOT / ".github" / "workflows" / "docker-publish.yaml"
_PUSHED_REF = "${{ env.IMAGE_NAME }}@${{ steps.build-push.outputs.digest }}"
_WORKFLOW_PATH = "mano8/ai-gateway-m8/.github/workflows/docker-publish.yaml"

#: The two verification commands, whole: any other identity, a `*-regexp`
#: flag or a swallowed failure (`|| true`) is a different command.
_VERIFY_SIGNATURE = (
    "cosign verify --certificate-identity "
    f'"https://github.com/{_WORKFLOW_PATH}@${{GITHUB_REF}}" '
    "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
    '"$IMAGE_REF"\n'
    'echo "signature verified: $IMAGE_REF"'
)
_VERIFY_PROVENANCE = (
    'gh attestation verify "oci://index.docker.io/${IMAGE_REF}" '
    f"-R mano8/ai-gateway-m8 --signer-workflow {_WORKFLOW_PATH}\n"
    'echo "provenance verified: $IMAGE_REF"'
)


def _publish_steps() -> list[dict[str, Any]]:
    workflow = yaml.safe_load(PUBLISH_WORKFLOW.read_text(encoding="utf-8"))
    assert list(workflow["jobs"]) == ["build-and-push"]
    steps: list[dict[str, Any]] = workflow["jobs"]["build-and-push"]["steps"]
    return steps


def _script(step: dict[str, Any]) -> str:
    """The step's commands, one per line, with continuations joined."""
    joined = re.sub(r"\\\n\s*", "", step.get("run", ""))
    return "\n".join(" ".join(ln.split()) for ln in joined.splitlines() if ln.strip())


def _release_violations(steps: list[dict[str, Any]]) -> list[str]:
    """What breaks "push by digest, sign and attest, verify, then tag" (S-12)."""

    def one(label: str, matches: Callable[[dict[str, Any]], bool]) -> int:
        found = [i for i, step in enumerate(steps) if matches(step)]
        if len(found) != 1:
            violations.append(f"{label}: {len(found)} steps")
            return -1
        return found[0]

    violations: list[str] = []
    push = one("push", lambda s: s.get("id") == "build-push")
    attest = one(
        "attest",
        lambda s: s.get("uses", "").startswith("actions/attest-build-provenance@"),
    )
    sign = one("sign", lambda s: "cosign sign " in _script(s))
    signature = one("verify signature", lambda s: _script(s) == _VERIFY_SIGNATURE)
    provenance = one("verify provenance", lambda s: _script(s) == _VERIFY_PROVENANCE)
    tag = one("tag", lambda s: "imagetools create " in _script(s))
    if violations:
        return violations

    if not push < min(attest, sign):
        violations.append("signed or attested before the push")
    if not max(attest, sign) < min(signature, provenance):
        violations.append("verified before signing and attesting")
    if not max(signature, provenance) < tag:
        violations.append("tagged before both verifications")

    for index in (signature, provenance):
        if steps[index]["env"].get("IMAGE_REF") != _PUSHED_REF:
            violations.append("verification of something else than the pushed digest")
    for step in steps[push : tag + 1]:
        if "if" in step or "continue-on-error" in step:
            violations.append(f"a failure can be skipped over: {step['name']}")

    outputs = steps[push]["with"].get("outputs", "")
    if "push-by-digest=true" not in outputs or "tags" in steps[push]["with"]:
        violations.append("the image is not pushed by digest only")
    for index, step in enumerate(steps):
        if index != push and step.get("with", {}).get("push"):
            violations.append(f"a second push: {step['name']}")
        if re.search(r"\bdocker (image )?(push|tag)\b|--push\b", _script(step)):
            violations.append(f"a push or tag outside the tag step: {step['name']}")

    if (
        '"${IMAGE_NAME}@${DIGEST}"' not in _script(steps[tag])
        or steps[tag]["env"].get("DIGEST") != "${{ steps.build-push.outputs.digest }}"
    ):
        violations.append("the tags do not go on the pushed digest")
    return violations


def test_the_release_verifies_signature_and_provenance_before_tagging() -> None:
    assert _release_violations(_publish_steps()) == []


def _find(steps: list[dict[str, Any]], name: str) -> int:
    return next(i for i, step in enumerate(steps) if step.get("name") == name)


_SIGNATURE_STEP = "Verify image signature"
_PROVENANCE_STEP = "Verify build provenance attestation"
_TAG_STEP = "Add release tags to the verified digest"
_PUSH_STEP = "Build and push by digest (multi-arch, no tags)"


def _without(name: str) -> Callable[[list[dict[str, Any]]], None]:
    def mutate(steps: list[dict[str, Any]]) -> None:
        del steps[_find(steps, name)]

    return mutate


def _tag_before(name: str) -> Callable[[list[dict[str, Any]]], None]:
    def mutate(steps: list[dict[str, Any]]) -> None:
        tag = steps.pop(_find(steps, _TAG_STEP))
        steps.insert(_find(steps, name), tag)

    return mutate


def _patch(name: str, key: str, value: Any) -> Callable[[list[dict[str, Any]]], None]:
    def mutate(steps: list[dict[str, Any]]) -> None:
        steps[_find(steps, name)][key] = value

    return mutate


def _rewrite(name: str, old: str, new: str) -> Callable[[list[dict[str, Any]]], None]:
    def mutate(steps: list[dict[str, Any]]) -> None:
        step = steps[_find(steps, name)]
        assert old in step["run"]
        step["run"] = step["run"].replace(old, new)

    return mutate


def _tags_on_push(steps: list[dict[str, Any]]) -> None:
    steps[_find(steps, _PUSH_STEP)]["with"]["tags"] = "${{ steps.meta.outputs.tags }}"


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_without(_SIGNATURE_STEP), id="no-signature-check"),
        pytest.param(_without(_PROVENANCE_STEP), id="no-provenance-check"),
        pytest.param(_tag_before(_SIGNATURE_STEP), id="tag-before-verifying"),
        pytest.param(_tag_before(_PROVENANCE_STEP), id="tag-between-checks"),
        pytest.param(_tags_on_push, id="tags-on-push"),
        pytest.param(
            _rewrite(_SIGNATURE_STEP, "@${GITHUB_REF}", "@refs/heads/main"),
            id="other-identity",
        ),
        pytest.param(
            _rewrite(_SIGNATURE_STEP, "--certificate-identity ", "--key k.pub "),
            id="no-pinned-identity",
        ),
        pytest.param(
            _rewrite(_PROVENANCE_STEP, "--signer-workflow", "--owner"),
            id="no-signer-workflow",
        ),
        pytest.param(
            _rewrite(
                _PROVENANCE_STEP, "docker-publish.yaml", "docker-publish.yaml || :"
            ),
            id="swallowed-failure",
        ),
        pytest.param(
            _patch(_SIGNATURE_STEP, "continue-on-error", True), id="continue-on-error"
        ),
        pytest.param(_patch(_TAG_STEP, "if", "always()"), id="tag-always"),
        pytest.param(
            _patch(_SIGNATURE_STEP, "env", {"IMAGE_REF": "${{ env.IMAGE_NAME }}:1"}),
            id="verifies-a-tag",
        ),
    ],
)
def test_the_release_policy_catches(
    mutate: Callable[[list[dict[str, Any]]], None],
) -> None:
    steps = _publish_steps()
    mutate(steps)
    assert _release_violations(steps)


def test_every_publish_action_is_pinned_by_commit() -> None:
    used = [step["uses"] for step in _publish_steps() if "uses" in step]
    assert used
    for action in used:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action), action


def _ruff(path: str, source: str) -> subprocess.CompletedProcess[str]:
    ruff = shutil.which("ruff") or str(Path(sys.executable).parent / "ruff")
    return subprocess.run(  # nosec B603
        [ruff, "check", "--select", "TID251", "--stdin-filename", path, "-"],
        input=source,
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )


@pytest.mark.parametrize(
    ("path", "module", "banned"),
    [
        ("ai_gateway/providers/x.py", "auth_sdk_m8", True),
        ("ai_gateway/credentials/x.py", "auth_sdk_m8", True),
        ("ai_gateway/providers/x.py", "ai_gateway.db_models.credential_version", True),
        (
            "ai_gateway/credentials/x.py",
            "ai_gateway.db_models.credential_version",
            False,
        ),
    ],
)
def test_the_import_bans(path: str, module: str, banned: bool) -> None:
    result = _ruff(path, f"import {module}\n")
    assert ("TID251" in result.stdout) is banned, result.stdout


def test_no_service_module_imports_auth_sdk_m8() -> None:
    for source in PACKAGE.rglob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert not re.search(r"^\s*(from|import)\s+auth_sdk_m8\b", text, re.M), source


def _example_keys() -> dict[str, str | None]:
    """Map each AI_* key of .env.example to its value (None when commented)."""
    keys: dict[str, str | None] = {}
    for line in (PACKAGE / ".env.example").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^(#?)(AI_[A-Z0-9_]+)=(.*)$", line)
        if match:
            keys[match.group(2)] = None if match.group(1) else match.group(3)
    return keys


def test_the_env_template_lists_every_gateway_key() -> None:
    declared = {name for name in Settings.model_fields if name.startswith("AI_")}
    assert set(_example_keys()) == declared


def test_every_gateway_placeholder_is_changethis() -> None:
    keys = _example_keys()
    assert keys.pop("AI_RESTRICTED_OCR_RESTORE_RESIDUAL_ACCEPTED") is None
    assert keys.pop("AI_RUN_MODE") is None  # set by the scheduler's command only
    assert set(keys.values()) == {"changethis"}


def test_the_env_template_keeps_api_key_introspection_off() -> None:
    template = (PACKAGE / ".env.example").read_text(encoding="utf-8")
    assert not re.search(r"^API_KEY_INTROSPECTION_ENABLED=true", template, re.M)
