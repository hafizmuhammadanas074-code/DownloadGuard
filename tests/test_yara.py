
import sys
from pathlib import Path

# Add project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.yara_scanner import scan_file

TEST_FILE = Path.home() / "DownloadGuard-Test" / "yara_test.txt"

print("=" * 50)
print("DOWNLOADGUARD - YARA INTEGRATION TEST")
print("=" * 50)

print(f"\nFile: {TEST_FILE}")

result = scan_file(TEST_FILE)

print(f"Status: {result['status']}")
print(f"Details: {result['details']}")

print("\n" + "=" * 50)

if result["status"] == "DETECTED":
    print("YARA integration test PASSED.")
else:
    print("YARA integration test FAILED.")
