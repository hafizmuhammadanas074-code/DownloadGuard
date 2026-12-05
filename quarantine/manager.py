import os
import shutil
import uuid

from pathlib import Path

from database.history import (
    get_scan_by_id,
    save_quarantine,
    get_quarantine_by_id,
    mark_quarantine_restored
)

from scanner.engine import scan_file


import sys

if getattr(sys, "frozen", False):
    PROJECT_DIR = Path(sys.executable).resolve().parent
else:
    PROJECT_DIR = Path(__file__).resolve().parent.parent

QUARANTINE_DIR = PROJECT_DIR / "quarantine" / "stored"


def is_protected_path(path):
    """Prevent operations on important Windows system locations."""

    protected_locations = [
        Path(os.environ.get("WINDIR", r"C:\Windows")),
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
        Path(os.environ.get(
            "ProgramFiles(x86)",
            r"C:\Program Files (x86)"
        )),
        Path(os.environ.get("ProgramData", r"C:\ProgramData")),
    ]

    for protected in protected_locations:
        try:
            path.relative_to(protected.resolve())
            return True
        except ValueError:
            continue

    return False


def quarantine_file(scan_id):
    """
    Manually quarantine a previously detected file.

    The file is scanned again before it is moved.
    No file is intentionally deleted.
    """

    record = get_scan_by_id(scan_id)

    if record is None:
        return {
            "success": False,
            "message": "Scan history record not found."
        }

    if record["overall_status"] != "DETECTED":
        return {
            "success": False,
            "message": "Only DETECTED files can be quarantined."
        }

    try:
        original_path = Path(record["file_path"])

        if original_path.is_symlink():
            return {
                "success": False,
                "message": "Symbolic links cannot be quarantined."
            }

        original_path = original_path.resolve(strict=True)

        if not original_path.is_file():
            return {
                "success": False,
                "message": "The selected path is not a regular file."
            }

        if is_protected_path(original_path):
            return {
                "success": False,
                "message": "This is a protected system location."
            }

        if QUARANTINE_DIR.resolve() in original_path.parents:
            return {
                "success": False,
                "message": "File is already inside quarantine."
            }

        # Scan again immediately before moving the file.
        latest_result = scan_file(original_path)

        if latest_result["overall_status"] != "DETECTED":
            return {
                "success": False,
                "message": (
                    "The latest scan did not confirm a detection. "
                    "No file was moved."
                )
            }

        QUARANTINE_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        destination_name = (
            f"{uuid.uuid4().hex}_{original_path.name}"
        )

        destination_path = QUARANTINE_DIR / destination_name

        shutil.move(
            str(original_path),
            str(destination_path)
        )

        try:
            save_quarantine(
                scan_history_id=scan_id,
                original_path=original_path,
                quarantine_path=destination_path,
                details=latest_result["details"]
            )

        except Exception:
            # Attempt to return the file if database saving fails.
            shutil.move(
                str(destination_path),
                str(original_path)
            )
            raise

        return {
            "success": True,
            "message": "File successfully quarantined.",
            "original_path": str(original_path),
            "quarantine_path": str(destination_path)
        }

    except FileNotFoundError:
        return {
            "success": False,
            "message": "The original file could not be found."
        }

    except PermissionError:
        return {
            "success": False,
            "message": "Permission denied. No successful quarantine."
        }

    except Exception as error:
        return {
            "success": False,
            "message": f"Quarantine operation failed: {error}"
        }


def restore_quarantined_file(quarantine_id):
    """
    Manually restore a file from quarantine.

    Never intentionally overwrites an existing destination.
    Updates the database only after a successful move.
    """

    record = get_quarantine_by_id(quarantine_id)

    if record is None:
        return {
            "success": False,
            "message": "Quarantine history record not found."
        }

    if record["status"] != "QUARANTINED":
        return {
            "success": False,
            "message": "Only QUARANTINED files can be restored."
        }

    try:
        # Validate the quarantine folder.
        quarantine_root = QUARANTINE_DIR.resolve(strict=True)

        # Get the stored quarantine file path.
        quarantine_path = Path(record["quarantine_path"])

        if quarantine_path.is_symlink():
            return {
                "success": False,
                "message": "Symbolic links cannot be restored."
            }

        quarantine_path = quarantine_path.resolve(strict=True)

        # Make sure the file really belongs to our quarantine folder.
        try:
            quarantine_path.relative_to(quarantine_root)
        except ValueError:
            return {
                "success": False,
                "message": "The file is outside the quarantine folder."
            }

        if not quarantine_path.is_file():
            return {
                "success": False,
                "message": "The quarantined item is not a regular file."
            }

        # Read the original destination from the database.
        original_path = Path(record["original_path"])

        # Do not silently create missing destination folders.
        if not original_path.parent.exists():
            return {
                "success": False,
                "message": "The original parent folder no longer exists."
            }

        if not original_path.parent.is_dir():
            return {
                "success": False,
                "message": "The original parent path is not a folder."
            }

        # Resolve the parent folder and build the destination.
        original_parent = original_path.parent.resolve(strict=True)
        destination_path = original_parent / original_path.name

        # Never overwrite an existing file or symbolic link.
        if destination_path.exists() or destination_path.is_symlink():
            return {
                "success": False,
                "message": (
                    "A file already exists at the original location. "
                    "Nothing was overwritten."
                )
            }

        # Protect important Windows locations.
        if is_protected_path(destination_path):
            return {
                "success": False,
                "message": "The original location is protected."
            }

        # Move the file back to its original folder.
        shutil.move(
            str(quarantine_path),
            str(destination_path)
        )

        # Update the database only after the move succeeds.
        try:
            updated = mark_quarantine_restored(quarantine_id)

            if not updated:
                raise RuntimeError(
                    "Database record could not be marked RESTORED."
                )

        except Exception as database_error:
            # Try to move the file back into quarantine.
            try:
                shutil.move(
                    str(destination_path),
                    str(quarantine_path)
                )

            except Exception as rollback_error:
                return {
                    "success": False,
                    "message": (
                        "Database update failed, and the file could "
                        "not be returned to quarantine. "
                        f"Database error: {database_error}. "
                        f"Rollback error: {rollback_error}. "
                        f"The file is currently at: {destination_path}"
                    )
                }

            return {
                "success": False,
                "message": (
                    "Database update failed. "
                    "The file was returned to quarantine."
                )
            }

        return {
            "success": True,
            "message": "File successfully restored.",
            "original_path": str(destination_path),
            "quarantine_path": str(quarantine_path)
        }

    except FileNotFoundError:
        return {
            "success": False,
            "message": "The quarantined file or destination folder was not found."
        }

    except PermissionError:
        return {
            "success": False,
            "message": "Permission denied. Restoration could not be completed."
        }

    except Exception as error:
        return {
            "success": False,
            "message": f"Restoration failed: {error}"
        }
