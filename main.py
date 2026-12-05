
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import queue
import threading
import time

from database.history import (
    initialize_database,
    get_recent_scans,
    save_scan,
    get_recent_quarantines
)

from monitoring.watcher import FolderWatcher
from scanner.engine import scan_file

from quarantine.manager import (
    quarantine_file,
    restore_quarantined_file
)


STABILITY_SECONDS = 2
STABILITY_TIMEOUT = 45


class DownloadGuardApp:

    def __init__(self, root):
        self.root = root
        self.root.title("DownloadGuard")
        self.root.geometry("1100x720")
        self.root.minsize(750, 500)

        self.selected_folders = set()
        self.watchers = {}

        self.file_queue = queue.Queue()
        self.ui_queue = queue.Queue()

        self.pending_files = set()
        self.pending_lock = threading.Lock()

        self.quarantine_in_progress = False
        self.restore_in_progress = False
        self.running = True

        initialize_database()
        self.build_interface()

        self.worker_thread = threading.Thread(
            target=self.file_worker,
            daemon=True
        )
        self.worker_thread.start()

        self.root.after(200, self.process_ui_events)

        self.refresh_history()
        self.refresh_quarantine_history()

        self.root.protocol("WM_DELETE_WINDOW", self.close)

    # -------------------------------
    # USER INTERFACE
    # -------------------------------

    def build_interface(self):

        main_frame = ttk.Frame(self.root, padding=15)
        main_frame.pack(fill="both", expand=True)

        ttk.Label(
            main_frame,
            text="DownloadGuard",
            font=("Segoe UI", 22, "bold")
        ).pack(anchor="w")

        ttk.Label(
            main_frame,
            text="Windows file monitoring and threat detection prototype"
        ).pack(anchor="w", pady=(0, 15))

        # Folder monitoring
        folder_frame = ttk.LabelFrame(
            main_frame,
            text="Folder monitoring",
            padding=10
        )
        folder_frame.pack(fill="x", pady=5)

        controls = ttk.Frame(folder_frame)
        controls.pack(fill="x")

        ttk.Button(
            controls,
            text="Add folder",
            command=self.select_folder
        ).pack(side="left", padx=3)

        ttk.Button(
            controls,
            text="Start monitoring",
            command=self.start_selected
        ).pack(side="left", padx=3)

        ttk.Button(
            controls,
            text="Stop monitoring",
            command=self.stop_selected
        ).pack(side="left", padx=3)

        self.folder_list = tk.Listbox(
            folder_frame,
            height=4,
            selectmode="extended"
        )
        self.folder_list.pack(fill="x", pady=10)

        # History notebook
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill="both", expand=True, pady=10)

        self.scan_tab = ttk.Frame(self.notebook, padding=10)
        self.quarantine_tab = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(
            self.scan_tab,
            text="Scan History"
        )

        self.notebook.add(
            self.quarantine_tab,
            text="Quarantine History"
        )

        self.build_scan_history_tab()
        self.build_quarantine_history_tab()

        # Status bar
        self.status_text = tk.StringVar(
            value="Ready. Add a folder and start monitoring."
        )

        ttk.Label(
            main_frame,
            textvariable=self.status_text,
            relief="sunken",
            anchor="w"
        ).pack(fill="x", pady=(5, 0))

    # -------------------------------
    # SCAN HISTORY TAB
    # -------------------------------

    def build_scan_history_tab(self):

        columns = (
            "date",
            "file",
            "clamav",
            "yara",
            "status"
        )

        self.history_table = ttk.Treeview(
            self.scan_tab,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        headings = {
            "date": "Scan date",
            "file": "File path",
            "clamav": "ClamAV",
            "yara": "YARA",
            "status": "Overall status"
        }

        widths = {
            "date": 170,
            "file": 400,
            "clamav": 90,
            "yara": 90,
            "status": 120
        }

        for column in columns:
            self.history_table.heading(
                column,
                text=headings[column]
            )

            self.history_table.column(
                column,
                width=widths[column],
                anchor="w"
            )

        self.history_table.pack(
            fill="both",
            expand=True
        )

        controls = ttk.Frame(self.scan_tab)
        controls.pack(fill="x", pady=(10, 0))

        ttk.Button(
            controls,
            text="Quarantine Selected",
            command=self.quarantine_selected
        ).pack(side="left", padx=3)

        ttk.Button(
            controls,
            text="Refresh history",
            command=self.refresh_history
        ).pack(side="right", padx=3)

    # -------------------------------
    # QUARANTINE HISTORY TAB
    # -------------------------------

    def build_quarantine_history_tab(self):

        columns = (
            "date",
            "original",
            "quarantine",
            "status"
        )

        self.quarantine_table = ttk.Treeview(
            self.quarantine_tab,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        headings = {
            "date": "Quarantine date",
            "original": "Original file path",
            "quarantine": "Quarantine file path",
            "status": "Status"
        }

        widths = {
            "date": 170,
            "original": 350,
            "quarantine": 350,
            "status": 110
        }

        for column in columns:
            self.quarantine_table.heading(
                column,
                text=headings[column]
            )

            self.quarantine_table.column(
                column,
                width=widths[column],
                anchor="w"
            )

        self.quarantine_table.pack(
            fill="both",
            expand=True
        )

        controls = ttk.Frame(self.quarantine_tab)
        controls.pack(fill="x", pady=(10, 0))

        ttk.Button(
            controls,
            text="Restore Selected",
            command=self.restore_selected
        ).pack(side="left", padx=3)

        ttk.Button(
            controls,
            text="Refresh quarantine history",
            command=self.refresh_quarantine_history
        ).pack(side="right", padx=3)

    # -------------------------------
    # FOLDER SELECTION
    # -------------------------------

    def select_folder(self):

        folder = filedialog.askdirectory(
            title="Select a folder to monitor"
        )

        if not folder:
            return

        folder = str(Path(folder).resolve())

        if folder in self.selected_folders:
            return

        self.selected_folders.add(folder)
        self.folder_list.insert("end", folder)

        self.status_text.set(
            f"Folder added: {folder}"
        )

    def get_selected_folders(self):

        indices = self.folder_list.curselection()

        return [
            self.folder_list.get(index)
            for index in indices
        ]

    # -------------------------------
    # START AND STOP MONITORING
    # -------------------------------

    def start_selected(self):

        folders = self.get_selected_folders()

        if not folders:
            messagebox.showinfo(
                "DownloadGuard",
                "Select one or more folders first."
            )
            return

        for folder in folders:

            if folder in self.watchers:
                continue

            try:
                watcher = FolderWatcher(
                    folder,
                    self.enqueue_file
                )

                watcher.start()
                self.watchers[folder] = watcher

            except Exception as error:
                messagebox.showerror(
                    "Monitoring error",
                    f"Could not monitor {folder}\n\n{error}"
                )

        self.status_text.set(
            f"Currently monitoring {len(self.watchers)} folder(s)."
        )

    def stop_selected(self):

        folders = self.get_selected_folders()

        if not folders:
            messagebox.showinfo(
                "DownloadGuard",
                "Select the folders you want to stop."
            )
            return

        for folder in folders:

            watcher = self.watchers.pop(folder, None)

            if watcher:
                watcher.stop()

        self.status_text.set(
            f"Currently monitoring {len(self.watchers)} folder(s)."
        )

    # -------------------------------
    # FILE EVENT QUEUE
    # -------------------------------

    def enqueue_file(self, path):

        try:
            path = Path(path).resolve()
        except (OSError, RuntimeError):
            return

        with self.pending_lock:

            if path in self.pending_files:
                return

            self.pending_files.add(path)

        self.file_queue.put(path)

    # -------------------------------
    # FILE STABILITY CHECK
    # -------------------------------

    def wait_until_stable(self, path):

        start_time = time.monotonic()
        previous_state = None
        stable_since = None

        while time.monotonic() - start_time < STABILITY_TIMEOUT:

            if not self.running:
                return False, "Application is closing."

            try:

                if not path.is_file():
                    return False, "File no longer exists."

                stat = path.stat()

                current_state = (
                    stat.st_size,
                    stat.st_mtime_ns
                )

                if current_state == previous_state:

                    if stable_since is None:
                        stable_since = time.monotonic()

                    elif time.monotonic() - stable_since >= STABILITY_SECONDS:
                        return True, "File is stable."

                else:

                    previous_state = current_state
                    stable_since = None

            except OSError as error:
                return False, str(error)

            time.sleep(0.5)

        return False, "File stability timeout."

    # -------------------------------
    # BACKGROUND FILE SCANNING
    # -------------------------------

    def file_worker(self):

        while self.running:

            try:
                path = self.file_queue.get(timeout=0.5)

            except queue.Empty:
                continue

            try:

                stable, result = self.wait_until_stable(path)

                if not stable:

                    self.ui_queue.put((
                        "unstable",
                        f"{path}: {result}"
                    ))

                    continue

                scan_result = scan_file(path)

                clamav_status = scan_result["clamav"]["status"]
                yara_status = scan_result["yara"]["status"]
                overall_status = scan_result["overall_status"]

                save_scan(
                    file_path=str(path),
                    clamav_result=clamav_status,
                    yara_result=yara_status,
                    overall_status=overall_status,
                    details=scan_result["details"]
                )

                self.ui_queue.put((
                    "scan_complete",
                    scan_result
                ))

            except Exception as error:

                self.ui_queue.put((
                    "scan_error",
                    f"{path}: {error}"
                ))

            finally:

                with self.pending_lock:
                    self.pending_files.discard(path)

                self.file_queue.task_done()

    # -------------------------------
    # MANUAL QUARANTINE
    # -------------------------------

    def quarantine_selected(self):

        if self.quarantine_in_progress or self.restore_in_progress:
            messagebox.showinfo(
                "DownloadGuard",
                "Another file operation is already in progress."
            )
            return

        selected_items = self.history_table.selection()

        if not selected_items:
            messagebox.showinfo(
                "DownloadGuard",
                "Select a scan-history entry first."
            )
            return

        selected_item = selected_items[0]

        try:
            scan_id = int(selected_item)
        except ValueError:
            messagebox.showerror(
                "DownloadGuard",
                "Could not identify the selected scan record."
            )
            return

        values = self.history_table.item(
            selected_item,
            "values"
        )

        file_path = values[1]
        overall_status = values[4]

        if overall_status != "DETECTED":
            messagebox.showwarning(
                "Quarantine rejected",
                "Only DETECTED files can be quarantined.\n\n"
                f"Selected file status: {overall_status}"
            )
            return

        confirmed = messagebox.askyesno(
            "Confirm quarantine",
            "You are about to move this detected file into "
            "DownloadGuard's quarantine folder.\n\n"
            f"File:\n{file_path}\n\n"
            "The file will be scanned again before moving.\n\n"
            "Do you want to continue?"
        )

        if not confirmed:
            self.status_text.set(
                "Quarantine cancelled by user."
            )
            return

        self.quarantine_in_progress = True

        self.status_text.set(
            "Quarantine operation in progress..."
        )

        threading.Thread(
            target=self.quarantine_worker,
            args=(scan_id,),
            daemon=True
        ).start()

    def quarantine_worker(self, scan_id):

        try:
            result = quarantine_file(scan_id)

            self.ui_queue.put((
                "quarantine_complete",
                result
            ))

        except Exception as error:

            self.ui_queue.put((
                "quarantine_complete",
                {
                    "success": False,
                    "message": f"Quarantine operation failed: {error}"
                }
            ))

    # -------------------------------
    # MANUAL RESTORATION
    # -------------------------------

    def restore_selected(self):

        if self.quarantine_in_progress or self.restore_in_progress:
            messagebox.showinfo(
                "DownloadGuard",
                "Another file operation is already in progress."
            )
            return

        selected_items = self.quarantine_table.selection()

        if not selected_items:
            messagebox.showinfo(
                "DownloadGuard",
                "Select a quarantine-history entry first."
            )
            return

        selected_item = selected_items[0]

        try:
            quarantine_id = int(selected_item)
        except ValueError:
            messagebox.showerror(
                "DownloadGuard",
                "Could not identify the selected quarantine record."
            )
            return

        values = self.quarantine_table.item(
            selected_item,
            "values"
        )

        original_path = values[1]
        status = values[3]

        if status != "QUARANTINED":
            messagebox.showwarning(
                "Restoration rejected",
                "Only QUARANTINED files can be restored.\n\n"
                f"Selected file status: {status}"
            )
            return

        confirmed = messagebox.askyesno(
            "Confirm file restoration",
            "You are about to restore this file to its original location.\n\n"
            f"Original location:\n{original_path}\n\n"
            "IMPORTANT:\n"
            "This file was previously detected by a scanner. "
            "Restoring it does NOT make it safe.\n\n"
            "Do not open the file unless you have independently "
            "verified that it is safe.\n\n"
            "Do you want to continue?"
        )

        if not confirmed:
            self.status_text.set(
                "Restoration cancelled by user."
            )
            return

        self.restore_in_progress = True

        self.status_text.set(
            "File restoration in progress..."
        )

        threading.Thread(
            target=self.restore_worker,
            args=(quarantine_id,),
            daemon=True
        ).start()

    def restore_worker(self, quarantine_id):

        try:
            result = restore_quarantined_file(quarantine_id)

            self.ui_queue.put((
                "restore_complete",
                result
            ))

        except Exception as error:

            self.ui_queue.put((
                "restore_complete",
                {
                    "success": False,
                    "message": f"Restoration failed: {error}"
                }
            ))

    # -------------------------------
    # UPDATE TKINTER FROM MAIN THREAD
    # -------------------------------

    def process_ui_events(self):

        try:

            while True:

                event_type, message = self.ui_queue.get_nowait()

                if event_type == "unstable":

                    self.status_text.set(
                        f"File not ready: {message}"
                    )

                elif event_type == "scan_complete":

                    result = message

                    self.status_text.set(
                        f"Scan complete: {result['overall_status']} - "
                        f"{result['file_path']}"
                    )

                    self.refresh_history()

                    if result["overall_status"] == "DETECTED":

                        messagebox.showwarning(
                            "DownloadGuard - Detection",
                            f"A scanner detected a match!\n\n"
                            f"File: {result['file_path']}\n\n"
                            f"{result['details']}\n\n"
                            "No file has been deleted or quarantined."
                        )

                    elif result["overall_status"] == "INCOMPLETE":

                        messagebox.showwarning(
                            "DownloadGuard - Incomplete Scan",
                            f"The scan could not be completed fully.\n\n"
                            f"{result['details']}"
                        )

                elif event_type == "scan_error":

                    self.status_text.set(
                        f"Scanning error: {message}"
                    )

                elif event_type == "quarantine_complete":

                    self.quarantine_in_progress = False

                    if message["success"]:

                        self.status_text.set(
                            "File successfully quarantined."
                        )

                        self.refresh_history()
                        self.refresh_quarantine_history()

                        messagebox.showinfo(
                            "Quarantine successful",
                            f"{message['message']}\n\n"
                            f"Original location:\n"
                            f"{message['original_path']}\n\n"
                            f"Quarantine location:\n"
                            f"{message['quarantine_path']}"
                        )

                    else:

                        self.status_text.set(
                            "Quarantine operation failed."
                        )

                        messagebox.showwarning(
                            "Quarantine unsuccessful",
                            message["message"]
                        )

                elif event_type == "restore_complete":

                    self.restore_in_progress = False

                    if message["success"]:

                        self.status_text.set(
                            "File successfully restored."
                        )

                        self.refresh_quarantine_history()

                        messagebox.showinfo(
                            "Restoration successful",
                            f"{message['message']}\n\n"
                            f"Restored location:\n"
                            f"{message['original_path']}\n\n"
                            "Remember: restoration does not mean "
                            "the file is safe."
                        )

                    else:

                        self.status_text.set(
                            "Restoration operation failed."
                        )

                        self.refresh_quarantine_history()

                        messagebox.showwarning(
                            "Restoration unsuccessful",
                            message["message"]
                        )

        except queue.Empty:
            pass

        if self.running:

            self.root.after(
                200,
                self.process_ui_events
            )

    # -------------------------------
    # DATABASE: SCAN HISTORY
    # -------------------------------

    def refresh_history(self):

        for item in self.history_table.get_children():
            self.history_table.delete(item)

        try:

            records = get_recent_scans()

            for record in records:

                self.history_table.insert(
                    "",
                    "end",
                    iid=str(record["id"]),
                    values=(
                        record["scanned_at"],
                        record["file_path"],
                        record["clamav_result"],
                        record["yara_result"],
                        record["overall_status"]
                    )
                )

        except Exception as error:

            messagebox.showerror(
                "Database error",
                str(error)
            )

    # -------------------------------
    # DATABASE: QUARANTINE HISTORY
    # -------------------------------

    def refresh_quarantine_history(self):

        for item in self.quarantine_table.get_children():
            self.quarantine_table.delete(item)

        try:

            records = get_recent_quarantines()

            for record in records:

                self.quarantine_table.insert(
                    "",
                    "end",
                    iid=str(record["id"]),
                    values=(
                        record["quarantined_at"],
                        record["original_path"],
                        record["quarantine_path"],
                        record["status"]
                    )
                )

        except Exception as error:

            messagebox.showerror(
                "Quarantine database error",
                str(error)
            )

    # -------------------------------
    # APPLICATION SHUTDOWN
    # -------------------------------

    def close(self):

        self.running = False

        for watcher in list(self.watchers.values()):
            watcher.stop()

        self.watchers.clear()

        self.root.destroy()


def main():

    root = tk.Tk()

    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass

    DownloadGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

