
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.engine import scan_file


TEST_FOLDER = Path.home() / "DownloadGuard-Test"

TEST_FILES = [
    TEST_FOLDER / "test.txt",
    TEST_FOLDER / "yara_test.txt"
]

print("=" * 55)
print("DOWNLOADGUARD - COMBINED SCANNING ENGINE TEST")
print("=" * 55)

for file_path in TEST_FILES:

    print(f"\nFile: {file_path}")

    result = scan_file(file_path)

    print(f"ClamAV: {result['clamav']['status']}")
    print(f"YARA: {result['yara']['status']}")
    print(f"OVERALL: {result['overall_status']}")

    print("-" * 55)

print("\nCombined scanning engine test completed.")
