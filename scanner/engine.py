
from pathlib import Path

from scanner.clamav import scan_file as scan_with_clamav
from scanner.yara_scanner import scan_file as scan_with_yara


VALID_STATUSES = {"CLEAN", "DETECTED", "INCOMPLETE"}


def run_scanner(scanner_function, file_path, scanner_name):
    """Run one scanner and safely handle unexpected errors."""

    try:
        result = scanner_function(file_path)

        if not isinstance(result, dict):
            raise ValueError("Scanner returned an invalid result.")

        status = result.get("status")
        details = result.get("details", "")

        if status not in VALID_STATUSES:
            raise ValueError(f"Unexpected scanner status: {status}")

        return {
            "status": status,
            "details": str(details)
        }

    except Exception as error:
        return {
            "status": "INCOMPLETE",
            "details": f"{scanner_name} error: {error}"
        }


def scan_file(file_path):
    """Run ClamAV and YARA and combine their results."""

    path = Path(file_path)

    clamav_result = run_scanner(
        scan_with_clamav, path, "ClamAV"
    )

    yara_result = run_scanner(
        scan_with_yara, path, "YARA"
    )

    statuses = {
        clamav_result["status"],
        yara_result["status"]
    }

    if "DETECTED" in statuses:
        overall_status = "DETECTED"

    elif "INCOMPLETE" in statuses:
        overall_status = "INCOMPLETE"

    else:
        overall_status = "CLEAN"

    details = (
        f"ClamAV: {clamav_result['status']} - "
        f"{clamav_result['details']}\n"
        f"YARA: {yara_result['status']} - "
        f"{yara_result['details']}"
    )

    return {
        "file_path": str(path),
        "clamav": clamav_result,
        "yara": yara_result,
        "overall_status": overall_status,
        "details": details
    }
