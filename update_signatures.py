
import subprocess
import sys
from pathlib import Path


def main():
    if getattr(sys, "frozen", False):
        app_dir = Path(sys.executable).resolve().parent
    else:
        app_dir = Path(__file__).resolve().parent

    clamav_dir = app_dir / "ClamAV"
    freshclam = clamav_dir / "freshclam.exe"
    database_dir = clamav_dir / "database"
    certs_dir = clamav_dir / "certs"

    if not freshclam.is_file():
        print("ERROR: FreshClam executable was not found.")
        return 1

    if not database_dir.is_dir():
        print("ERROR: ClamAV database directory was not found.")
        return 1

    if not certs_dir.is_dir():
        print("ERROR: ClamAV certificate directory was not found.")
        return 1

    config_file = clamav_dir / "freshclam.conf"

    config_file.write_text(
        f'DatabaseDirectory "{database_dir}"\n'
        "DatabaseMirror database.clamav.net\n"
        "ConnectTimeout 30\n"
        "ReceiveTimeout 300\n",
        encoding="ascii",
    )

    command = [
        str(freshclam),
        f"--config-file={config_file}",
        f"--datadir={database_dir}",
        f"--cvdcertsdir={certs_dir}",
        "--show-progress",
    ]

    print("Updating DownloadGuard virus signatures...")
    print("Please wait while FreshClam checks for updates.\n")

    try:
        result = subprocess.run(
            command,
            cwd=str(clamav_dir),
            check=False,
        )
        return result.returncode
    except OSError as error:
        print(f"ERROR: Could not start FreshClam: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
