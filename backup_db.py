"""Safe online SQLite backup script for Windows Task Scheduler."""
import pathlib
import sqlite3
from datetime import datetime, timedelta

BASE_DIR = pathlib.Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "db.sqlite3"
BACKUP_DIR = BASE_DIR / "backups"
RETENTION_DAYS = 30


def run_backup() -> pathlib.Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_path = BACKUP_DIR / f"gatepass_backup_{timestamp}.sqlite3"

    with sqlite3.connect(DB_PATH) as src, sqlite3.connect(dest_path) as dst:
        src.backup(dst)

    with sqlite3.connect(DB_PATH) as live_conn:
        live_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    with sqlite3.connect(dest_path) as check_conn:
        result = check_conn.execute("PRAGMA integrity_check;").fetchone()
        if result[0] != "ok":
            raise RuntimeError(f"Backup integrity check failed: {result}")

    cutoff = datetime.now() - timedelta(days=RETENTION_DAYS)
    for old_file in BACKUP_DIR.glob("gatepass_backup_*.sqlite3"):
        if datetime.fromtimestamp(old_file.stat().st_mtime) < cutoff:
            old_file.unlink()

    return dest_path


if __name__ == "__main__":
    out = run_backup()
    print(f"Backup completed and verified: {out}")
