
from pathlib import Path
import sys

# Allow importing modules from the project directory.
PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from scanner.clamav import scan_file


def main():

    test_file = Path.home() / "DownloadGuard-Test" / "test.txt"

    print("=" * 50)
    print("DOWNLOADGUARD - CLAMAV INTEGRATION TEST")
    print("=" * 50)

    if not test_file.is_file():
        print("Test file not found:", test_file)
        return

    result = scan_file(test_file)

    print("\nFile:", test_file)
    print("Status:", result["status"])
    print("Details:", result["details"])

    print("\n" + "=" * 50)

    if result["status"] == "CLEAN":
        print("ClamAV integration test passed.")

    elif result["status"] == "DETECTED":
        print("A detection was reported. Investigate it.")

    else:
        print("Test incomplete. Check the scanner configuration.")


if __name__ == "__main__":
    main()
