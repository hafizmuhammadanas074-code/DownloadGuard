
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class DownloadGuardHandler(FileSystemEventHandler):
    """Receives file-system events from monitored folders."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def on_created(self, event):
        if not event.is_directory:
            self.callback(Path(event.src_path))

    def on_modified(self, event):
        if not event.is_directory:
            self.callback(Path(event.src_path))

    def on_moved(self, event):
        if not event.is_directory:
            self.callback(Path(event.dest_path))


class FolderWatcher:
    """Starts and stops monitoring for one selected folder."""

    def __init__(self, folder, callback):
        self.folder = Path(folder).resolve()
        self.observer = Observer()
        self.handler = DownloadGuardHandler(callback)
        self.started = False

    def start(self):
        if self.started:
            return

        if not self.folder.is_dir():
            raise NotADirectoryError(self.folder)

        self.observer.schedule(
            self.handler,
            str(self.folder),
            recursive=True
        )

        self.observer.start()
        self.started = True

    def stop(self):
        if self.started:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.started = False
