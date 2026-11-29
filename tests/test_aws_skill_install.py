import os
import shlex
import subprocess
import sys
from pathlib import Path


def test_aws_tool_install_ignores_parent_project_config(tmp_path: Path) -> None:
    skill = (Path(__file__).parents[1] / "strix/skills/cloud/aws.md").read_text()
    install = next(
        line.strip().removesuffix(" &&")
        for line in skill.splitlines()
        if line.strip().startswith("uv pip install ")
    )
    args = shlex.split(install)
    assert args[:3] == ["uv", "pip", "install"]

    (tmp_path / "pyproject.toml").write_text("[tool.uv]\nno-index = true\n")
    tool = tmp_path / "enumerate-iam"
    tool.mkdir()
    (tool / "requirements.txt").write_text("")
    target = tmp_path / "packages"
    args[args.index("--python") + 1] = sys.executable
    args[args.index("--target") + 1] = str(target)
    args.extend(["--offline", "--no-cache", "--verbose"])
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("UV_") and key != "RUST_LOG"
    }

    def run(command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            command, cwd=tool, env=env, text=True, capture_output=True, check=True
        )

    # The control confirms that uv would discover the parent without the option.
    control = [arg for arg in args if arg != "--no-config"]
    assert "Found workspace configuration" in run(control).stderr
    assert "Found workspace configuration" not in run(args).stderr
    assert "--no-config" in args
