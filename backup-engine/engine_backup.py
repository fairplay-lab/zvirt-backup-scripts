#!/opt/ovirt-backup-venv/bin/python
"""Remote zVirt Engine backup initiated and stored by the Backup Server."""

import argparse
import configparser
import datetime as dt
import fcntl
import gzip
import hashlib
import logging
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile

LOG = logging.getLogger("engine-backup")
ARCHIVE_PATTERN = re.compile(r"^engine_(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})(?:_\d{1,3})?\.backup$")
REMOTE_FILE = "/var/lib/ovirt-engine-backup/engine-auto.backup"
BACKUP_CMD = ["sudo", "-n", "/usr/bin/engine-backup", "--mode=backup", "--scope=all", f"--file={REMOTE_FILE}", "--log=/var/log/ovirt-engine-backup/engine-auto.log"]
VERIFY_CMD = ["sudo", "-n", "/usr/bin/engine-backup", "--mode=verify", f"--file={REMOTE_FILE}", "--log=/var/log/ovirt-engine-backup/engine-auto-verify.log"]
READ_CMD = ["sudo", "-n", "/usr/bin/cat", REMOTE_FILE]


class BackupError(RuntimeError):
    pass


def load_config(path):
    cfg = configparser.ConfigParser(interpolation=None)
    if not cfg.read(path):
        raise BackupError(f"Cannot read config: {path}")
    for group in ("ssh", "storage", "events"):
        if not cfg.has_section(group):
            raise BackupError(f"Missing config section [{group}]")
    if cfg.getint("storage", "retention_days") < 1:
        raise BackupError("retention_days must be >= 1")
    if cfg.getint("storage", "minimum_archives") < 1:
        raise BackupError("minimum_archives must be >= 1")
    return cfg


def ssh_prefix(cfg):
    host = cfg.get("ssh", "host")
    user = cfg.get("ssh", "user")
    # Validate fields used as an SSH destination, not as a shell command.
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", host) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", user):
        raise BackupError("Invalid SSH host or user")
    key = Path(cfg.get("ssh", "identity_file"))
    known = Path(cfg.get("ssh", "known_hosts"))
    if not key.is_file() or not known.is_file():
        raise BackupError("SSH key or known_hosts file is missing")
    return ["ssh", "-i", str(key), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", f"ConnectTimeout={cfg.getint('ssh', 'connect_timeout')}", "-o", "IdentitiesOnly=yes", f"{user}@{host}"]


def check_host_error(cfg, proc):
    if proc.returncode != 255:
        return
    error = proc.stderr
    if isinstance(error, bytes):
        error = error.decode(errors="replace")
    if "Host key verification failed" in error or "REMOTE HOST IDENTIFICATION HAS CHANGED" in error:
        host = cfg.get("ssh", "host")
        known = cfg.get("ssh", "known_hosts")
        raise BackupError(f"SSH refused host key for {host}. Check {known} for this exact "
                          f"hostname and verify the fingerprint on the host console. {error[-1200:]}")


def remote(cfg, command, *, output=None):
    args = ssh_prefix(cfg) + [shlex.join(command)]
    timeout = cfg.getint("ssh", "command_timeout")
    try:
        if output is None:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
            check_host_error(cfg, proc)
            if proc.returncode != 0:
                raise BackupError(f"Remote command failed ({proc.returncode}): {(proc.stdout + proc.stderr)[-2500:]}")
            LOG.info("Remote command succeeded: %s", command[2] if len(command) > 2 else command[0])
            return proc.stdout + proc.stderr
        with output.open("wb") as sink:
            proc = subprocess.run(args, stdout=sink, stderr=subprocess.PIPE, timeout=timeout, check=False)
        check_host_error(cfg, proc)
        if proc.returncode != 0:
            raise BackupError(f"Remote download failed ({proc.returncode}): {proc.stderr.decode(errors='replace')[-2500:]}")
        return None
    except subprocess.TimeoutExpired as exc:
        raise BackupError(f"Remote operation timed out after {timeout}s") from exc


def verify_gzip(path):
    if path.stat().st_size == 0:
        raise BackupError("Downloaded archive is empty")
    sha = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            sha.update(chunk)
    try:
        with gzip.open(path, "rb") as stream:
            while stream.read(1024 * 1024):
                pass
    except (OSError, EOFError) as exc:
        raise BackupError(f"Gzip integrity check failed: {exc}") from exc
    return sha.hexdigest()


def scan_archives(directory):
    matches = []
    for candidate in directory.iterdir():
        if candidate.is_symlink() or not candidate.is_file():
            continue
        match = ARCHIVE_PATTERN.fullmatch(candidate.name)
        if match:
            try:
                when = dt.datetime.strptime(match.group(1), "%Y-%m-%d_%H-%M-%S")
            except ValueError:
                continue
            matches.append((when, candidate))
    return sorted(matches, key=lambda x: (x[0], x[1].name))


def rotate(directory, days, minimum, *, dry_run=False):
    archives = scan_archives(directory)
    cutoff = dt.datetime.now() - dt.timedelta(days=days)
    if len(archives) <= minimum:
        LOG.info("Rotation: %d archive(s); keeping minimum %d", len(archives), minimum)
        return
    removed = 0
    for timestamp, path in archives[:-minimum]:
        if timestamp >= cutoff:
            continue
        if dry_run:
            LOG.info("[DRY RUN] Would delete old archive: %s", path)
        else:
            path.unlink()
            LOG.info("Deleted expired archive: %s", path)
        removed += 1
    LOG.info("Rotation complete: selected=%d, retained=%d", removed, len(archives) - removed)


def report_error(cfg, message):
    if not cfg.getboolean("events", "enabled", fallback=False):
        return
    try:
        import ovirtsdk4 as sdk
        import ovirtsdk4.types as types
        credential_cfg = configparser.ConfigParser(interpolation=None)
        credential_path = cfg.get("events", "connection_config")
        if not credential_cfg.read(credential_path):
            raise RuntimeError("Cannot read Engine connection config")
        auth = credential_cfg[cfg.get("events", "connection_section")]
        connection = sdk.Connection(
            url=auth["engine_url"].rstrip("/") + "/ovirt-engine/api",
            username=auth["username"],
            password=auth["password"],
            ca_file=auth["cafile"],
        )
        try:
            connection.system_service().events_service().add(
                event=types.Event(
                    origin="backup-server-engine",
                    custom_id=secrets.randbelow(2_147_483_647) + 1,
                    severity=types.LogSeverity.ERROR,
                    description=("Engine backup failed: " + message)[:900],
                )
            )
        finally:
            connection.close()
    except Exception as exc:
        LOG.warning("Could not send event to zVirt: %s", exc)


def ensure_storage(path):
    if not path.is_dir():
        raise BackupError(f"Backup directory does not exist: {path}")
    if path.resolve() != Path("/backup/engine") and not path.resolve().is_relative_to(Path("/backup")):
        raise BackupError("Archive directory must be under /backup")
    if not os.path.ismount("/backup"):
        raise BackupError("/backup is not mounted; refusing to write to system disk")


def do_backup(cfg, directory, dry_run):
    ensure_storage(directory)
    now = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    dest = directory / f"engine_{now}.backup"
    if dest.exists():
        raise BackupError(f"Archive already exists: {dest}")
    if dry_run:
        LOG.info("[DRY RUN] Would run Engine backup, verify it, download to %s", dest)
        rotate(directory, cfg.getint("storage", "retention_days"), cfg.getint("storage", "minimum_archives"), dry_run=True)
        return
    LOG.info("Starting remote Engine backup")
    result = remote(cfg, BACKUP_CMD)
    if not re.search(r"(?m)^Done\.\s*$", result):
        raise BackupError("Engine backup did not confirm completion with 'Done.'")
    LOG.info("Verifying archive on hypervisor")
    result = remote(cfg, VERIFY_CMD)
    if not re.search(r"(?m)^Done\.\s*$", result):
        raise BackupError("Engine backup verification did not confirm 'Done.'")
    fd, temp_name = tempfile.mkstemp(prefix=".engine-download-", suffix=".part", dir=directory)
    os.close(fd)
    tmp = Path(temp_name)
    try:
        os.chmod(tmp, 0o600)
        LOG.info("Downloading Engine archive via SSH")
        remote(cfg, READ_CMD, output=tmp)
        digest = verify_gzip(tmp)
        # Synchronize temp archive before atomic publication.
        with tmp.open("rb") as source:
            os.fsync(source.fileno())
        if dest.exists():
            raise BackupError(f"Refusing to overwrite existing archive: {dest}")
        tmp.replace(dest)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        LOG.info("SUCCESS: %s (%d bytes, sha256=%s)", dest, dest.stat().st_size, digest)
    finally:
        if tmp.exists():
            tmp.unlink()
    rotate(directory, cfg.getint("storage", "retention_days"), cfg.getint("storage", "minimum_archives"))


def main():
    parser = argparse.ArgumentParser(description="Back up zVirt Engine remotely and retain daily archives for 30 days")
    parser.add_argument("--config", default="/root/backup-scripts/backup-engine/engine_config.ini")
    parser.add_argument("--dry-run", action="store_true", help="Show intended actions without SSH or filesystem changes")
    parser.add_argument("--rotate-only", action="store_true", help="Only perform local retention, without backing up Engine")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = None
    try:
        cfg = load_config(args.config)
        directory = Path(cfg.get("storage", "backup_dir"))
        ensure_storage(directory)
        if args.dry_run:
            if args.rotate_only:
                rotate(directory, cfg.getint("storage", "retention_days"), cfg.getint("storage", "minimum_archives"), dry_run=True)
            else:
                do_backup(cfg, directory, True)
        else:
            lockpath = directory / ".engine-backup.lock"
            with lockpath.open("a+") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args.rotate_only:
                    rotate(directory, cfg.getint("storage", "retention_days"), cfg.getint("storage", "minimum_archives"))
                else:
                    do_backup(cfg, directory, False)
        return 0
    except (BackupError, OSError, ValueError, configparser.Error, BlockingIOError) as exc:
        LOG.error("Backup failed: %s", exc)
        if cfg is not None and not args.dry_run:
            report_error(cfg, str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
