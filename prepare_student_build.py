from pathlib import Path
import argparse
import shutil

from audit_release_security import is_link, scan_release

PROJECT_ROOT = Path(__file__).resolve().parent

OUTPUT_DIR = (
    PROJECT_ROOT.parent
    / "black_falcon_student_build"
)


EXCLUDED_DIRECTORIES = {
    ".git",
    ".github",
    ".idea",
    ".vscode",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "tests",
    "private",
    "venv",
    ".venv",
    "env",
    "ENV",
    "build",
    "dist",
    "reports",
    "instructor_private",
    "instructor_build",
    "student_exports",
    "certificate_exports",
    "black_falcon_student_build",
    "student_build",
    "deployment_build",
}
EXCLUDED_DIRECTORIES = {name.lower() for name in EXCLUDED_DIRECTORIES}


EXCLUDED_FILES = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "prepare_student_build.py",
    "solutions.json",
    "black-falcon.env",
    "certificate_preview.pdf",
}
EXCLUDED_FILES = {name.lower() for name in EXCLUDED_FILES}


EXCLUDED_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".bak",
    ".tmp",
    ".temp",
    ".old",
    ".swp",
    ".swo",
    ".zip",
    ".7z",
    ".rar",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
}


def should_exclude(
    path: Path,
) -> bool:
    """Reject development artifacts and sensitive files."""

    if any(
        part.lower() in EXCLUDED_DIRECTORIES
        for part in path.parts
    ):
        return True

    if path.name.lower() in EXCLUDED_FILES:
        return True

    if path.name.lower() == ".env" or path.name.lower().startswith(".env."):
        return True

    if path.name.lower().endswith((".db-wal", ".db-shm")):
        return True

    if path.suffix.lower() in EXCLUDED_SUFFIXES:
        return True

    return False


def copy_project():
    # Only replace a dedicated release directory; never recursively delete the
    # project, an ancestor, or a path reached through a symlink/junction.
    output = OUTPUT_DIR.absolute()
    if any(is_link(path) for path in (output, *output.parents)):
        raise RuntimeError(f"Linked release output path is not permitted: {output}")
    output = output.resolve()
    project = PROJECT_ROOT.resolve()
    if output == project or output in project.parents or output.name not in {
        "black_falcon_student_build", "student_build", "deployment_build",
    }:
        raise RuntimeError(f"Unsafe release output directory: {output}")

    if OUTPUT_DIR.exists():
        shutil.rmtree(
            OUTPUT_DIR
        )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    for source in PROJECT_ROOT.rglob("*"):
        if is_link(source):
            raise RuntimeError(f"Symbolic link or junction not permitted in release: {source}")

        relative = source.relative_to(
            PROJECT_ROOT
        )

        if should_exclude(relative):
            continue

        destination = (
            OUTPUT_DIR
            / relative
        )

        if source.is_dir():
            destination.mkdir(
                parents=True,
                exist_ok=True,
            )
            continue

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        shutil.copy2(
            source,
            destination,
        )


def remove_runtime_state():

    runtime_files = [
        OUTPUT_DIR
        / "database"
        / "black_falcon.db",

        OUTPUT_DIR
        / "instance"
        / "soc_features.db",
    ]

    for file_path in runtime_files:
        if file_path.exists():
            file_path.unlink()

    log_directory = (
        OUTPUT_DIR
        / "logs"
    )

    if log_directory.exists():

        for log_file in log_directory.glob(
            "*.log"
        ):
            log_file.unlink()


def ensure_runtime_directories():

    directories = [
        OUTPUT_DIR / "database",
        OUTPUT_DIR / "instance",
        OUTPUT_DIR / "logs",
    ]

    for directory in directories:

        directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        gitkeep = (
            directory
            / ".gitkeep"
        )

        gitkeep.touch(
            exist_ok=True
        )


def audit_build():

    forbidden = [f"{path}: {label}" for path, label in scan_release(OUTPUT_DIR)]

    print()
    print("=" * 60)
    print(
        " BLACK FALCON STUDENT BUILD AUDIT"
    )
    print("=" * 60)

    if forbidden:

        print()
        print(
            "[FAILED] Forbidden files found:"
        )

        for path in forbidden:
            print(
                f"  - {path}"
            )

        raise SystemExit(1)

    print()
    print(
        "[PASS] No development-only files found."
    )

    print(
        "[PASS] Runtime databases removed."
    )

    print(
        "[PASS] Instructor solution store excluded."
    )

    print(
        "[PASS] Git metadata excluded."
    )

    print(
        "[PASS] Test suite excluded."
    )

    print()
    print(
        f"Student build created at:"
    )

    print(
        OUTPUT_DIR
    )


def main():
    global OUTPUT_DIR
    parser = argparse.ArgumentParser(description="Prepare and audit a clean student deployment build.")
    parser.add_argument("--output", type=Path, default=OUTPUT_DIR,
                        help="Dedicated black_falcon_student_build, student_build or deployment_build folder.")
    args = parser.parse_args()
    OUTPUT_DIR = args.output.absolute()

    print(
        "Preparing clean Black Falcon "
        "student deployment build..."
    )

    copy_project()

    remove_runtime_state()

    ensure_runtime_directories()

    audit_build()


if __name__ == "__main__":
    main()
