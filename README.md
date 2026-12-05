\# DownloadGuard



\*\*A Windows file-monitoring and threat-detection application built with Python.\*\*



DownloadGuard monitors a selected folder and scans files using ClamAV and YARA to help identify potentially suspicious files.



> \*\*Project status:\*\* Under development. DownloadGuard is currently a prototype and should not be relied upon as your only security solution.



\## Features



\- \*\*Folder monitoring:\*\* Monitor a selected folder for file activity.

\- \*\*ClamAV scanning:\*\* Scan files using the ClamAV antivirus engine.

\- \*\*YARA scanning:\*\* Detect patterns matching configured YARA rules.

\- \*\*Combined scan results:\*\* Combine scanner results into an overall assessment.

\- \*\*Scan history:\*\* Store scan records in an SQLite database.

\- \*\*Quarantine:\*\* Manually quarantine files from scan history.

\- \*\*Restore:\*\* Restore quarantined files with a warning that they may still be unsafe.

\- \*\*Signature updates:\*\* Update ClamAV signatures using the included update utility.



\## Technology Stack



\- Python

\- Tkinter

\- ClamAV

\- YARA

\- Watchdog

\- SQLite

\- PyInstaller



\## Requirements



\- Windows

\- Python 3.13 or a compatible Python version

\- ClamAV installed and its signature database updated

\- Git (optional, for cloning the repository)



\## Installation



\### 1. Clone the repository



```powershell

git clone https://github.com/hafizmuhammadanas074-code/DownloadGuard.git

cd DownloadGuard

```



\### 2. Create a virtual environment



```powershell

python -m venv .venv

```



\### 3. Activate the environment



```powershell

.venv\\Scripts\\Activate.ps1

```



\### 4. Install Python dependencies



```powershell

python -m pip install -r requirements.txt

```



\### 5. Install and configure ClamAV



Install ClamAV for Windows separately.



Make sure its command-line scanner is accessible to DownloadGuard and that its virus signature database has been updated.



\## Running DownloadGuard



Run the application from the project directory:



```powershell

python main.py

```



Select a folder to monitor and use the application's scanning features.



\## Running Tests



The project includes individual scanner tests and a combined scanning-engine test.



Run the combined test:



```powershell

python tests\\test\_engine.py

```



Run the ClamAV test:



```powershell

python tests\\test\_clamav.py

```



Run the YARA test:



```powershell

python tests\\test\_yara.py

```



\## Understanding Scan Results



DownloadGuard uses three main result statuses:



| Status | Meaning |

|---|---|

| `CLEAN` | No detection was reported by the available scanners. |

| `DETECTED` | At least one scanner reported a detection. |

| `INCOMPLETE` | Scanning could not be completed reliably. |



A `CLEAN` result does not guarantee that a file is safe.



A YARA rule match indicates that a file matches a configured pattern. It does not automatically prove that the file is malicious.



An `INCOMPLETE` result should not be treated as clean.



\## Security Notice



DownloadGuard is an experimental security project under active development.



\- It is not a replacement for Windows Defender or another reputable antivirus solution.

\- Detection results may include false positives and false negatives.

\- YARA rules depend on the quality and coverage of the configured rules.

\- Keep ClamAV signatures and YARA rules updated.

\- Do not execute suspicious files simply because DownloadGuard reports them as clean.

\- Use quarantine and restore features carefully.



\## Project Structure



```text

DownloadGuard/

│

├── database/

│   └── history.py

│

├── monitoring/

│   ├── \_\_init\_\_.py

│   └── watcher.py

│

├── quarantine/

│   ├── \_\_init\_\_.py

│   └── manager.py

│

├── rules/

│   └── downloadguard\_rules.yar

│

├── scanner/

│   ├── \_\_init\_\_.py

│   ├── clamav.py

│   ├── engine.py

│   └── yara\_scanner.py

│

├── tests/

│   ├── test\_clamav.py

│   ├── test\_engine.py

│   └── test\_yara.py

│

├── main.py

├── update\_signatures.py

├── requirements.txt

├── build-requirements.txt

└── LICENSE

```



\## License



See the \[LICENSE](LICENSE) file for the terms governing the use, modification, and redistribution of this project.



\## Author



\*\*Muhammad Anas\*\*



GitHub: \[hafizmuhammadanas074-code](https://github.com/hafizmuhammadanas074-code)



