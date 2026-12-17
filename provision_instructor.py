"""Provision an instructor account in an existing Black Falcon database."""

import argparse
import getpass
import re
import sqlite3
import warnings
from contextlib import closing
from pathlib import Path

from werkzeug.security import generate_password_hash

from config import Config
from routes.student_registration import validate_student_password


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path(Config.DATABASE_PATH))
    parser.add_argument("--username", default="instructor")
    args = parser.parse_args()
    username = args.username.strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{3,31}", username):
        raise SystemExit("Invalid account username.")
    path = args.database.resolve()
    if not path.is_file():
        raise SystemExit("Database not found. Start Black Falcon once to initialize it.")

    try:
        # mode=rw also prevents accidental database creation after the file check.
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
            if db.execute("SELECT 1 FROM users WHERE lower(username)=?", (username,)).fetchone():
                raise SystemExit("Account already exists. No changes made.")
            # Refuse getpass's echoed-input fallback in noninteractive terminals.
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Instructor password: ")
                confirmation = getpass.getpass("Confirm password: ")
            error = validate_student_password(password, confirmation)
            if error:
                raise SystemExit(error)
            password_hash = generate_password_hash(password)
            with db:
                # Serialize the existence check with the insert, including case variants.
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM users WHERE lower(username)=?", (username,)).fetchone():
                    raise SystemExit("Account already exists. No changes made.")
                db.execute(
                    "INSERT INTO users (username, password, role) VALUES (?, ?, 'instructor')",
                    (username, password_hash),
                )
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        raise SystemExit("Password entry cancelled or hidden input unavailable. No changes made.") from None
    except sqlite3.Error as error:
        raise SystemExit(f"Instructor provisioning failed: {error}") from error
    print(f"Instructor account '{username}' created. No administrative routes are granted by this utility.")


if __name__ == "__main__":
    main()
