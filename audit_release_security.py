"""Scan a Black Falcon student build for prohibited artifacts.

This bounded artifact check is not a comprehensive secret or assessment-key scan.
"""

import argparse
import os
import re
from pathlib import Path


FORBIDDEN_DIRS = {
    ".git", ".github", ".idea", ".vscode", "private", "tests", "reports",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "instructor_private", "instructor_build", "student_exports", "certificate_exports",
    "venv", ".venv", "env", "build", "dist", "student_build",
    "black_falcon_student_build", "deployment_build",
}
FORBIDDEN_SUFFIXES = {
    ".zip", ".7z", ".rar", ".db", ".sqlite", ".sqlite3",
    ".pem", ".key", ".p12", ".pfx", ".pyc", ".pyo",
}
FORBIDDEN_FILES = {
    ".env", "solutions.json", "black-falcon.env", "certificate_preview.pdf",
}
SUSPICIOUS_PATTERNS = {
    "Private key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    # Keep the scanner itself free of the literal credential it detects.
    "Known default credential": re.compile(rb"Analyst@" rb"123", re.IGNORECASE),
    "SQLite database content": re.compile(rb"SQLite format 3\x00"),
}


def is_link(path):
    """Include Windows junctions, which can also lead outside the build tree."""
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def scan_release(root):
    """Return (relative path, finding) pairs without disclosing secret contents."""
    root = Path(root)
    if is_link(root):
        return [(".", "Symbolic link or junction")]
    if not root.is_dir():
        return [(".", "Build directory not found")]
    findings = []

    def walk_error(error):
        raise error

    try:
        for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=walk_error):
            parent = Path(directory)
            for name in list(dirnames):
                path = parent / name
                relative = str(path.relative_to(root))
                if is_link(path):
                    findings.append((relative, "Symbolic link or junction"))
                    dirnames.remove(name)
                elif name.lower() in FORBIDDEN_DIRS:
                    findings.append((relative, "Prohibited directory"))
                    dirnames.remove(name)
            for name in filenames:
                path = parent / name
                relative = str(path.relative_to(root))
                if is_link(path):
                    findings.append((relative, "Symbolic link or junction"))
                    continue
                lowered = name.lower()
                if (lowered in FORBIDDEN_FILES or lowered.startswith(".env.")
                        or lowered.endswith((".db-wal", ".db-shm"))
                        or path.suffix.lower() in FORBIDDEN_SUFFIXES):
                    findings.append((relative, "Prohibited file"))
                try:
                    matches = set()
                    with path.open("rb") as source:
                        tail = b""
                        while chunk := source.read(64 * 1024):
                            data = tail + chunk
                            for label, pattern in SUSPICIOUS_PATTERNS.items():
                                if label not in matches and pattern.search(data):
                                    matches.add(label)
                            tail = data[-256:]
                    findings.extend((relative, label) for label in sorted(matches))
                except OSError:
                    findings.append((relative, "File could not be read"))
    except OSError:
        findings.append((".", "Build directory could not be fully read"))
    return sorted(findings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="Student build directory to scan.")
    args = parser.parse_args()
    findings = scan_release(args.build)
    if findings:
        print("[FAILED] Release security audit:")
        for path, label in findings:
            print(f"  - {path}: {label}")
        return 1
    print(f"[PASS] Release security audit: {args.build}")
    print("No prohibited artifacts or configured secret patterns found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
