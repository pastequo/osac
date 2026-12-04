"""Verify the machine-readable contract for missing BMI template roles."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
ANSIBLE_PLAYBOOK = Path(sys.executable).parent / "ansible-playbook"


@pytest.mark.parametrize(
    ("playbook", "tasks_from"),
    [
        ("playbook_osac_create_bare_metal_instance.yml", "create"),
        ("playbook_osac_delete_bare_metal_instance.yml", "delete"),
    ],
)
def test_missing_template_role_publishes_structured_terminal_error(
    tmp_path: Path, playbook: str, tasks_from: str
) -> None:
    template_id = "osac.templates.osac_6942_missing_role"
    extra_vars = tmp_path / "extra-vars.json"
    extra_vars.write_text(
        json.dumps(
            {
                "osac_job_vars": {
                    "resource": {
                        "metadata": {"name": "bmi", "namespace": "tenant"},
                        "spec": {
                            "externalHostID": "host-1",
                            "templateID": template_id,
                        },
                    }
                }
            }
        )
    )

    completed = subprocess.run(
        [
            str(ANSIBLE_PLAYBOOK),
            "-i",
            "localhost,",
            "-c",
            "local",
            playbook,
            "-e",
            f"@{extra_vars}",
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json",
            "ANSIBLE_SHOW_CUSTOM_STATS": "true",
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_PYTHON_INTERPRETER": sys.executable,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert completed.returncode != 0, completed.stdout + completed.stderr
    document = json.loads(completed.stdout[completed.stdout.index("{") :])
    error = document["global_custom_stats"]["osac_error"]
    assert error["code"] == "template_not_found"
    assert error["template_id"] == template_id
    assert error["retryable"] is False
