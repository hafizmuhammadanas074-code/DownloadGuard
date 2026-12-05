import shutil
import subprocess
import sys
from pathlib import Path


SCAN_TIMEOUT = 120


def get_app_directory():
    """
    Get the application directory.

    Development: project root.
    Packaged application: directory containing DownloadGuard.exe.
    """

    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    return Path(__file__).resolve().parent.parent


APP_DIRECTORY = get_app_directory()

BUNDLED_CLAMAV = APP_DIRECTORY / "ClamAV" / "clamscan.exe"
BUNDLED_DATABASE = APP_DIRECTORY / "ClamAV" / "database"

DEVELOPMENT_CLAMAV = Path(
    r"C:\Program Files\ClamAV\clamscan.exe"
)

DEVELOPMENT_DATABASE = Path(
    r"C:\Program Files\ClamAV\database"
)


def find_clamscan():
    """Find the ClamAV executable."""

    if BUNDLED_CLAMAV.is_file():
        return str(BUNDLED_CLAMAV)

    executable = shutil.which("clamscan")

    if executable:
        return executable

    if DEVELOPMENT_CLAMAV.is_file():
        return str(DEVELOPMENT_CLAMAV)

    return None


def find_database():
    """Find the ClamAV signature database."""

    if BUNDLED_DATABASE.is_dir():
        return BUNDLED_DATABASE

    if DEVELOPMENT_DATABASE.is_dir():
        return DEVELOPMENT_DATABASE

    return None


def scan_file(file_path):
    """
    Scan one file using ClamAV.

    Possible statuses:
        CLEAN
        DETECTED
        INCOMPLETE

    Scanner errors are never treated as CLEAN.
    """

    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "INCOMPLETE",
            "details": "File does not exist or is not a regular file."
        }

    executable = find_clamscan()

    if not executable:
        return {
            "status": "INCOMPLETE",
            "details": "ClamAV executable was not found."
        }

    database = find_database()

    if not database:
        return {
            "status": "INCOMPLETE",
            "details": "ClamAV database directory was not found."
        }

    command = [
        executable,
        "--no-summary",
        "--database",
        str(database),
        str(path)
    ]

    try:
        startupinfo = None
        creationflags = 0

        if sys.platform == "win32":
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
            creationflags = subprocess.CREATE_NO_WINDOW

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT,
            check=False,
            shell=False,
            startupinfo=startupinfo,
            creationflags=creationflags
        )

    except subprocess.TimeoutExpired:
        return {
            "status": "INCOMPLETE",
            "details": "ClamAV scan timed out."
        }

    except OSError as error:
        return {
            "status": "INCOMPLETE",
            "details": f"Could not execute ClamAV: {error}"
        }

    output = "\n".join([
        result.stdout or "",
        result.stderr or ""
    ])

    if result.returncode == 1:
        if " FOUND" in output:
            return {
                "status": "DETECTED",
                "details": output.strip()
            }

        return {
            "status": "INCOMPLETE",
            "details": (
                "ClamAV returned an infection exit code "
                "without a recognizable detection."
            )
        }

    if result.returncode == 0:
        return {
            "status": "CLEAN",
            "details": output.strip() or "No detection reported."
        }

    return {
        "status": "INCOMPLETE",
        "details": (
            f"ClamAV exited with code {result.returncode}. "
            f"{output.strip()}"
        )
    }
