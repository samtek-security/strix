import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("project_config", ["uv.toml", "pyproject.toml"])
def test_aws_install_ignores_project_but_keeps_trusted_config(
    tmp_path: Path, project_config: str
) -> None:
    skill = (Path(__file__).parents[1] / "strix/skills/cloud/aws.md").read_text()
    install = next(
        line.strip().removesuffix(" &&")
        for line in skill.splitlines()
        if line.strip().startswith("env -u UV_PROJECT uv ")
    )
    args = shlex.split(install)
    assert args[:4] == ["env", "-u", "UV_PROJECT", "uv"]

    project = tmp_path / "project"
    tool = project / "enumerate-iam"
    tool.mkdir(parents=True)
    config = "no-index = true\n"
    if project_config == "pyproject.toml":
        config = "[tool.uv]\n" + config
    (project / project_config).write_text(config)
    requirements = tool / "requirements.txt"
    requirements.write_text("")
    user = tmp_path / "user"
    system = tmp_path / "system"
    for root in (user, system):
        (root / "uv").mkdir(parents=True)
        (root / "uv/uv.toml").write_text("no-build = true\n")

    args[args.index("--python") + 1] = sys.executable
    args[args.index("--target") + 1] = str(tmp_path / "packages")
    args[args.index("-r") + 1] = str(requirements)
    args.extend(["--offline", "--no-cache", "--verbose"])
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("UV_") and key != "RUST_LOG"
    }
    env.update(XDG_CONFIG_HOME=str(user), XDG_CONFIG_DIRS=str(system), UV_PROJECT=str(project))

    def run(command: list[str]) -> str:
        return subprocess.run(  # noqa: S603
            command, cwd=tool, env=env, text=True, capture_output=True, check=True
        ).stderr

    # The control demonstrates the scanned project is otherwise discovered.
    control = args.copy()
    pos = control.index("--directory")
    del control[pos : pos + 2]
    assert str(project / project_config) in run(control)
    output = run(args)
    assert str(project / project_config) not in output
    assert f"Found user configuration in: {user}/uv/uv.toml" in output
    assert f"Found system configuration in: {system}/uv/uv.toml" in output
