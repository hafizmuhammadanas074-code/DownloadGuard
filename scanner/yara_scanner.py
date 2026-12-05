import sys
from pathlib import Path
import yara


def get_app_directory():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    return Path(__file__).resolve().parent.parent


APP_DIRECTORY = get_app_directory()
RULES_FILE = APP_DIRECTORY / "rules" / "downloadguard_rules.yar"


def scan_file(file_path):
    """
    Scan a file using DownloadGuard's custom YARA rules.

    Returns:
        DETECTED   - A YARA rule matched.
        CLEAN      - No rule matched.
        INCOMPLETE - Scanning could not be completed.
    """

    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "INCOMPLETE",
            "details": "File does not exist or is not a regular file."
        }

    if not RULES_FILE.is_file():
        return {
            "status": "INCOMPLETE",
            "details": f"YARA rules file not found: {RULES_FILE}"
        }

    try:
        rules = yara.compile(filepath=str(RULES_FILE))
        matches = rules.match(str(path))

        if matches:
            rule_names = [match.rule for match in matches]

            return {
                "status": "DETECTED",
                "details": "Matched YARA rules: " + ", ".join(rule_names)
            }

        return {
            "status": "CLEAN",
            "details": "No custom YARA rules matched."
        }

    except yara.Error as error:
        return {
            "status": "INCOMPLETE",
            "details": f"YARA scanning error: {error}"
        }

    except OSError as error:
        return {
            "status": "INCOMPLETE",
            "details": f"File access error: {error}"
        }
