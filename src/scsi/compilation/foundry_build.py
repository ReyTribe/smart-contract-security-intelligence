import subprocess
from dataclasses import dataclass
from pathlib import Path


class BuildError(RuntimeError):
    pass


@dataclass(frozen=True)
class BuildOutput:
    build_info_files: list[Path]
    out_dir: Path | None
    cache_dir: Path | None


def build_project(
    project_path: str | Path,
    work_dir: str | Path,
    timeout: int = 900,
) -> BuildOutput:
    """
    Compile a Foundry project into `work_dir`.

    Artifacts, cache and build-info are written outside the project, so a
    scan never modifies the target's out/ or cache/ and never picks up
    stale build-info from earlier compilations.
    """

    project = Path(project_path).resolve()
    work = Path(work_dir)
    out_dir = work / "out"
    cache_dir = work / "cache"
    build_info_dir = work / "build-info"

    command = [
        "forge",
        "build",
        "--root",
        str(project),
        "--build-info",
        "--out",
        str(out_dir),
        "--cache-path",
        str(cache_dir),
        "--build-info-path",
        str(build_info_dir),
    ]

    try:
        from scsi import sandbox  # the project's code runs while it builds

        completed = sandbox.run(
            command,
            cwd=project,
            writable=[out_dir, cache_dir, build_info_dir],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise BuildError("The forge executable was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise BuildError(f"forge build timed out after {timeout} seconds.") from exc

    if completed.returncode != 0:
        output = (completed.stdout + completed.stderr).strip()
        raise BuildError(f"forge build failed:\n{output[-4000:]}")

    files = sorted(build_info_dir.glob("*.json"))

    if not files:
        raise BuildError("forge build produced no build-info files.")

    return BuildOutput(files, out_dir, cache_dir)


def existing_build_info(project_path: str | Path) -> BuildOutput:
    """Use build-info already present in the project's out/ directory."""

    files = sorted(
        (Path(project_path) / "out" / "build-info").glob("*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    if not files:
        raise BuildError(
            "No build-info files found. Run `forge build --build-info` in "
            "the project, or scan without --use-existing-build."
        )

    return BuildOutput(files, None, None)
