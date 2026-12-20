#!/opt/ovirt-backup-venv/bin/python
"""Conservative oVirt/zVirt backup orchestrator.

Uses the official vendored backup_vm.py; only finished managed chains rotate.
Records owned API backup sessions so an interrupted run can be recovered safely.
"""
import argparse
import configparser
import datetime as dt
import fcntl
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

import ovirtsdk4 as sdk
import ovirtsdk4.types as types

BASE = Path(__file__).resolve().parent
METADATA = 'metadata.json'
LOG = logging.getLogger('backup')
FILENAME_RE = re.compile(r'^\d{14}\.([0-9a-f-]{36})\.([0-9a-f-]{36})\.(full|incremental)\.qcow2$')
CHAIN_RE = re.compile(r'^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d(?:_\d\d)?$')
BACKUP_ID_RE = re.compile(r"Waiting until backup ['\"]([0-9a-fA-F-]{36})['\"] is ready")
BITMAP_RE = re.compile(r'(?:bitmap.{0,120}(?:does not exist|not found|invalid|missing)|'
                       r'(?:does not exist|not found|invalid|missing).{0,120}bitmap|'
                       r'full (?:vm )?backup (?:is )?(?:now )?needed)', re.I | re.S)
TRANSFER_STOP_RE = re.compile(r'(?:transfer was stopped by system|'
                              r'failed to create a signed image ticket)', re.I)
TERMINAL_BACKUP_PHASES = {'succeeded', 'failed'}
SESSION_SCHEMA = 1


class BackupError(Exception):
    pass


class SkippedVM(BackupError):
    pass


class VendorBackupError(BackupError):
    def __init__(self, message, output, started_at):
        super().__init__(message)
        self.output = output
        self.started_at = started_at


class PostBackupRetentionError(BackupError):
    """The backup is valid, but post-backup free-space policy failed."""
    def __init__(self, message, alert_already_sent=False):
        super().__init__(message)
        self.alert_already_sent = alert_already_sent


def fail(message):
    raise BackupError(message)


def read_config(path):
    c = configparser.ConfigParser(interpolation=None)
    if not c.read(path):
        fail(f'Config missing: {path}')
    for s in ('general', 'schedule', 'retention'):
        if not c.has_section(s):
            fail(f'Missing config section [{s}]')
    vms = [(s, c[s]['vm_uuid']) for s in c.sections()
           if s not in ('general', 'schedule', 'retention', 'recovery')]
    if not vms:
        fail('No VMs configured')
    for name, vmid in vms:
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', name):
            fail(f'Invalid VM config section: {name}')
        uuid.UUID(vmid)
    if len(set(v for _, v in vms)) != len(vms):
        fail('Duplicate VM UUID')
    return c, vms


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def write_json_atomic(path, value):
    fd, tmp = tempfile.mkstemp(prefix='.metadata-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_metadata(folder, expected_vm=None):
    path = folder / METADATA
    if not path.is_file() or path.is_symlink():
        fail(f'No valid metadata: {folder}')
    try:
        with path.open(encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        fail(f'Cannot read metadata in {folder}: {exc}')
    if data.get('schema') != 1 or data.get('state') != 'complete':
        fail(f'Unfinished/unknown chain: {folder}')
    if expected_vm and data.get('vm_name') != expected_vm:
        fail(f'Wrong VM metadata in {folder}')
    if not data.get('backups') or data['backups'][0].get('kind') != 'full':
        fail(f'No valid base full backup: {folder}')
    if not isinstance(data.get('disk_ids'), list) or not data['disk_ids']:
        fail(f'No disk list in metadata: {folder}')
    if not data.get('created_at') or not data.get('last_checkpoint'):
        fail(f'Incomplete metadata: {folder}')
    return data


def safe_chain_dirs(root, vm_names):
    results = {vm: [] for vm in vm_names}
    for vm in vm_names:
        vm_dir = root / vm
        if vm_dir.is_symlink():
            fail(f'Symlink VM directory not permitted: {vm_dir}')
        if not vm_dir.exists():
            continue
        for folder in vm_dir.iterdir():
            if folder.is_symlink():
                fail(f'Symlink in backup directory: {folder}')
            if not folder.is_dir():
                continue  # Existing unorganized backups are intentionally unmanaged.
            if not CHAIN_RE.fullmatch(folder.name):
                continue  # Unknown directory is never eligible for deletion.
            if not (folder / METADATA).exists():
                # Unmanaged or interrupted folder: never delete it automatically.
                LOG.warning('Unmanaged directory is protected: %s', folder)
                continue
            try:
                meta = load_metadata(folder, vm)
            except BackupError as exc:
                LOG.warning('Invalid chain protected from deletion: %s', exc)
                continue
            results[vm].append((folder, meta))
        results[vm].sort(key=lambda p: p[1]['created_at'])
    return results


def verify_chain(folder, meta, check_qcow=True):
    seen = set()
    expected_disks = set(meta['disk_ids'])
    for index, step in enumerate(meta['backups']):
        if step.get('kind') != ('full' if index == 0 else 'incremental'):
            fail(f'Invalid backup sequence in {folder}')
        expected_checkpoint = step.get('checkpoint')
        try:
            uuid.UUID(expected_checkpoint)
        except (TypeError, ValueError):
            fail(f'Invalid checkpoint in {folder}')
        files = step.get('files', [])
        if len(files) != len(expected_disks):
            fail(f'Incomplete disk set in {folder}')
        found_disks = set()
        for fname in files:
            if Path(fname).name != fname or fname in seen:
                fail(f'Unsafe/duplicate backup filename: {fname}')
            seen.add(fname)
            m = FILENAME_RE.fullmatch(fname)
            if not m or m.group(1) != expected_checkpoint or m.group(3) != step['kind']:
                fail(f'Unexpected backup filename: {fname}')
            found_disks.add(m.group(2))
            file_path = folder / fname
            if not file_path.is_file() or file_path.is_symlink() or file_path.stat().st_size == 0:
                fail(f'Backup file missing/empty: {file_path}')
            if check_qcow:
                cmd = subprocess.run(['qemu-img', 'check', str(file_path)], text=True, capture_output=True)
                if cmd.returncode != 0:
                    fail(f'qemu-img check failed: {file_path}: {cmd.stderr.strip()} {cmd.stdout.strip()}')
                info = subprocess.run(['qemu-img', 'info', '--output=json', str(file_path)],
                                      text=True, capture_output=True, check=True)
                obj = json.loads(info.stdout)
                if obj.get('format') != 'qcow2':
                    fail(f'Not QCOW2: {file_path}')
                backing = obj.get('backing-filename')
                if index == 0 and backing:
                    fail(f'Full backup unexpectedly has backing file: {file_path}')
                if index > 0:
                    prev = meta['backups'][index - 1]
                    expected = next((x for x in prev['files'] if FILENAME_RE.fullmatch(x).group(2) == m.group(2)), None)
                    if backing != expected:
                        fail(f'Broken incremental backing link: {file_path} -> {backing!r}, expected {expected!r}')
        if found_disks != expected_disks:
            fail(f'Disk UUID set changed within chain: {folder}')
    if meta['last_checkpoint'] != meta['backups'][-1]['checkpoint']:
        fail(f'Last checkpoint mismatch: {folder}')


def list_backup_files(folder):
    return sorted(p.name for p in folder.glob('*.qcow2') if p.is_file() and not p.is_symlink())


def inspect_generated_files(folder, existing, kind, disk_ids):
    files = sorted(set(list_backup_files(folder)) - set(existing))
    if len(files) != len(disk_ids):
        fail(f'Expected {len(disk_ids)} new images, got {len(files)} in {folder}')
    checkpoint = None
    actual = set()
    for name in files:
        m = FILENAME_RE.fullmatch(name)
        if not m or m.group(3) != kind:
            fail(f'Unexpected generated file: {name}')
        uuid.UUID(m.group(1))
        if checkpoint is not None and checkpoint != m.group(1):
            fail('Multiple checkpoint UUIDs in single backup')
        checkpoint = m.group(1)
        actual.add(m.group(2))
    if actual != set(disk_ids):
        fail(f'Unexpected disk IDs in generated backup: {actual}')
    return checkpoint, files


def load_auth(section):
    conf = configparser.ConfigParser(interpolation=None)
    path = Path('/root/.config/ovirt.conf')
    if not conf.read(path) or section not in conf:
        fail(f'Auth configuration [{section}] not found in {path}')
    a = conf[section]
    if not a.get('password'):
        fail('Unattended backup requires password in ovirt.conf')
    if not a.getboolean('secure', fallback=True):
        fail('secure=false is not allowed')
    ca = a.get('cafile')
    if not ca or not Path(ca).is_file():
        fail('Valid CA file required')
    return a


def engine_connection(auth):
    return sdk.Connection(url=auth['engine_url'].rstrip('/') + '/ovirt-engine/api',
                          username=auth['username'], password=auth['password'],
                          ca_file=auth['cafile'])


def wait_engine_ready(conn, timeout=120, delay=10):
    """Avoid running a catch-up timer while Engine is still booting."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            conn.system_service().get()
            return
        except sdk.AuthError:
            raise  # Wrong credentials: waiting cannot solve this.
        except sdk.Error as exc:
            if time.monotonic() >= deadline:
                fail(f'Engine was not ready within {timeout}s: {exc}')
            LOG.warning('Engine is not ready yet (%s); retrying in %ss', exc, delay)
            time.sleep(delay)


def phase_name(phase):
    """SDK enum values differ in string representation across versions."""
    return str(getattr(phase, 'value', phase)).lower()


def session_path(root, name):
    state_dir = root / '.backup-automation'
    if state_dir.is_symlink() or (state_dir.exists() and not state_dir.is_dir()):
        fail(f'Invalid session state directory: {state_dir}')
    return state_dir / (name + '.json')


def read_session(path, vmid):
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        fail(f'Unsafe backup session journal: {path}')
    try:
        with path.open(encoding='utf-8') as f:
            record = json.load(f)
        if record.get('schema') != SESSION_SCHEMA or record.get('vm_uuid') != vmid:
            fail(f'Session journal does not belong to configured VM: {path}')
        uuid.UUID(record['backup_uuid'])
        dt.datetime.fromisoformat(record['started_at'])
        return record
    except (OSError, ValueError, TypeError, KeyError) as exc:
        fail(f'Corrupt backup session journal {path}: {exc}')


def save_session(path, name, vmid, backup_id, pid):
    uuid.UUID(backup_id)
    if path.exists() or path.is_symlink():
        fail(f'Cannot replace unresolved backup session journal: {path}')
    path.parent.mkdir(mode=0o700, exist_ok=True)
    write_json_atomic(path, dict(schema=SESSION_SCHEMA, vm_name=name,
                                 vm_uuid=vmid, backup_uuid=backup_id,
                                 started_at=utc_now(), vendor_pid=pid))
    os.chmod(path, 0o600)
    LOG.info('Tracked owned backup session %s for %s', backup_id, name)


def vendor_still_running(record):
    """Never finalize if the old vendor subprocess is still executing."""
    pid = record.get('vendor_pid')
    if not isinstance(pid, int) or pid < 2:
        return True  # Unknown owner process status: do not guess.
    try:
        cmdline = (Path('/proc') / str(pid) / 'cmdline').read_bytes()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return b'backup_vm.py' in cmdline and record['vm_uuid'].encode() in cmdline


def backup_service(conn, vmid, backup_id):
    return conn.system_service().vms_service().vm_service(vmid).backups_service().backup_service(backup_id)


def poll_finalized(service, backup_id, timeout=120):
    until = time.monotonic() + timeout
    while True:
        phase = phase_name(service.get().phase)
        if phase in TERMINAL_BACKUP_PHASES:
            return phase
        if phase not in ('ready', 'finalizing'):
            fail(f'Backup {backup_id} in unexpected phase {phase}; manual inspection needed')
        if time.monotonic() >= until:
            fail(f'Timeout waiting for backup {backup_id} finalization (phase={phase})')
        time.sleep(3)


def active_transfers_for_backup(conn, backup_id):
    """Look for transfers explicitly associated with this backup UUID."""
    transfers = conn.system_service().image_transfers_service().list()
    active = []
    terminal = {'finished_success', 'finished_failure', 'cancelled', 'canceled'}
    for transfer in transfers:
        owner = getattr(transfer, 'backup', None)
        if owner is not None and getattr(owner, 'id', None) == backup_id:
            if phase_name(transfer.phase) not in terminal:
                active.append(transfer.id)
    return active


def finish_owned_session(conn, path, vmid, immediate=False, min_age_minutes=60):
    """Finalize *only* a session whose UUID this script persisted locally."""
    record = read_session(path, vmid)
    if record is None:
        return
    backup_id = record['backup_uuid']
    service = backup_service(conn, vmid, backup_id)
    try:
        phase = phase_name(service.get().phase)
    except sdk.NotFoundError:
        LOG.warning('Previously owned session %s no longer exists in Engine', backup_id)
        path.unlink()
        return
    if phase in TERMINAL_BACKUP_PHASES:
        LOG.info('Owned session %s already finished (%s)', backup_id, phase)
        path.unlink()
        return
    if vendor_still_running(record):
        fail(f'Owned backup {backup_id} has a running/unknown vendor process; will not stop')
    age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(record['started_at'])).total_seconds()
    if not immediate and age < min_age_minutes * 60:
        fail(f'Owned backup {backup_id} is only {age/60:.0f} min old; '
             f'automatic cleanup requires {min_age_minutes} min')
    if phase not in ('ready', 'finalizing'):
        fail(f'Owned backup {backup_id} is in phase {phase}, not safe to finalize')
    # An active ImageIO transfer must finish or be investigated separately.
    transfers = active_transfers_for_backup(conn, backup_id)
    if transfers:
        fail(f'Backup {backup_id} still has active image transfers {transfers}; refusing finalize')
    if phase == 'ready':
        LOG.warning('Finalizing abandoned owned backup %s', backup_id)
        service.finalize()
    result = poll_finalized(service, backup_id)
    LOG.info('Owned backup %s finalized: %s', backup_id, result)
    path.unlink()
    send_event(conn, 'WARNING',
               f'Recovered abandoned backup session for {record["vm_name"]}: '
               f'{backup_id}, final phase={result}')


def reconcile_sessions(conn, name, vmid, root, dry_run, stale_minutes):
    """Preflight: reject foreign active backups; recover stale owned ones."""
    path = session_path(root, name)
    record = read_session(path, vmid)
    if record:
        owned_id = record['backup_uuid']
        if dry_run:
            phase = phase_name(backup_service(conn, vmid, owned_id).get().phase)
            LOG.warning('[DRY RUN] owned session %s phase=%s; no cleanup performed',
                        owned_id, phase)
        else:
            # Check the exact journaled session, not a possibly paginated list.
            finish_owned_session(conn, path, vmid, min_age_minutes=stale_minutes)
    backups = conn.system_service().vms_service().vm_service(vmid).backups_service().list()
    active = {b.id: phase_name(b.phase) for b in backups
              if phase_name(b.phase) not in TERMINAL_BACKUP_PHASES}
    foreign = {bid: phase for bid, phase in active.items()
               if not record or bid != record['backup_uuid']}
    if foreign:
        fail(f'VM {name} has unowned active backup sessions {foreign}; '
             'manual inspection required; no session will be stopped')
    if active and not dry_run:
        fail(f'VM {name} still has active backup sessions: {active}')
    return path


def send_event(conn, severity, description):
    if conn is None:
        LOG.warning('Engine event unavailable: %s', description)
        return
    try:
        conn.system_service().events_service().add(event=types.Event(
            origin='backup-server', custom_id=secrets.randbelow(2_147_483_647) + 1,
            severity=getattr(types.LogSeverity, severity), description=description[:900]))
    except Exception as exc:
        LOG.warning('Cannot publish event: %s', exc)


def get_vm_state(conn, vmid):
    system = conn.system_service()
    vm = system.vms_service().vm_service(vmid).get()
    if vm.status != types.VmStatus.UP:
        raise SkippedVM(f'VM {vm.name} is not UP (status={vm.status})')
    atts = system.vms_service().vm_service(vmid).disk_attachments_service().list()
    if not atts:
        fail(f'VM {vm.name} has no disks')
    disks = []
    for att in atts:
        disk = system.disks_service().disk_service(att.disk.id).get()
        if disk.status != types.DiskStatus.OK:
            fail(f'Disk {disk.alias} not OK: {disk.status}')
        if disk.format != types.DiskFormat.COW:
            fail(f'Disk {disk.alias} not QCOW2: {disk.format}')
        if disk.backup != types.DiskBackup.INCREMENTAL:
            fail(f'Disk {disk.alias} incremental backup not enabled: {disk.backup}')
        disks.append(disk)
    return vm, disks


def wait_vm_ready(conn, vmid, dry_run=False, attempts=4, delay=15):
    """Allow Engine, disks, and guests a short startup grace period."""
    for attempt in range(attempts):
        try:
            return get_vm_state(conn, vmid)
        except SkippedVM:
            if dry_run or attempt == attempts - 1:
                raise
            LOG.warning('VM not running/ready (attempt %s/%s); retry in %ss',
                        attempt + 1, attempts, delay)
        except BackupError as exc:
            # Disk LOCKED/ILLEGAL may be transient. Configuration errors are not.
            if 'not OK:' not in str(exc) or dry_run or attempt == attempts - 1:
                raise
            LOG.warning('VM disk not ready: %s; retry in %ss', exc, delay)
        time.sleep(delay)


def require_storage(root):
    if root.is_symlink() or not root.is_dir() or not os.path.ismount(root):
        fail(f'Backup root must be a mounted filesystem: {root}')
    # Only allow a dedicated physical/virtual disk mounted at this path.
    if root.resolve() == Path('/').resolve():
        fail('Backup root is system filesystem')
    usage = shutil.disk_usage(root)
    return usage.free


def chain_size(path):
    total = 0
    for directory, subdirs, files in os.walk(path, followlinks=False):
        for name in files:
            f = Path(directory) / name
            if f.is_symlink():
                fail(f'Unsafe symlink in chain: {f}')
            total += f.stat().st_size
        for name in subdirs:
            if (Path(directory) / name).is_symlink():
                fail(f'Unsafe symlink subdirectory: {directory}/{name}')
    return total


def rotation(root, all_chains, free_target, protected, dry_run, conn, enabled, min_count):
    """Global oldest-first deletion, threshold supplied by current VM."""
    free = require_storage(root)
    if free > free_target:
        return True
    if not enabled:
        fail(f'Insufficient disk free space: {free/2**30:.1f} GiB <= {free_target/2**30:.1f} GiB')
    counts = {vm: len(chains) for vm, chains in all_chains.items()}
    candidates = sorted(((meta['created_at'], vm, folder, meta)
                         for vm, chains in all_chains.items() for folder, meta in chains), key=lambda x: x[0])
    planned = 0
    for _, vm, folder, meta in candidates:
        if folder in protected or counts[vm] <= min_count:
            continue
        verify_chain(folder, meta, check_qcow=False)
        size = chain_size(folder)
        LOG.warning('%sROTATE: %s (%0.2f GiB)', '[DRY RUN] ' if dry_run else '', folder, size / 2**30)
        if dry_run:
            counts[vm] -= 1
            planned += size
            if free + planned > free_target:
                return True
        else:
            shutil.rmtree(folder)
            counts[vm] -= 1
            all_chains[vm] = [(p, m) for p, m in all_chains[vm] if p != folder]
            free = require_storage(root)
            if free > free_target:
                return True
    msg = (f'ALERT: free space below threshold: {free/2**30:.1f} GiB '
           f'(required > {free_target/2**30:.1f} GiB), no deletable complete chains')
    if dry_run:
        msg += ' [DRY RUN: projected free %.1f GiB]' % ((free + planned)/2**30)
    LOG.error(msg)
    if not dry_run:
        send_event(conn, 'ALERT', msg)
    return False


def choose_chain_folder(vm_dir):
    name = dt.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    folder = vm_dir / name
    if folder.exists():
        folder = vm_dir / (name + '_01')
    if folder.exists():
        fail(f'Chain directory already exists: {folder}')
    return folder



def quarantine_failed_images(folder, old_files):
    """Preserve failed incremental images without poisoning the valid chain."""
    new_files = [p for p in folder.glob('*.qcow2') if p.name not in old_files]
    if not new_files:
        return
    quarantine_root = folder / '.failed-attempts'
    if quarantine_root.is_symlink() or (quarantine_root.exists() and not quarantine_root.is_dir()):
        fail(f'Unsafe failed-attempts directory: {quarantine_root}')
    attempt_dir = quarantine_root / dt.datetime.now().strftime('%Y-%m-%d_%H-%M-%S_%f')
    attempt_dir.mkdir(mode=0o700, parents=True)
    for f in new_files:
        if f.is_symlink() or not f.is_file():
            fail(f'Unsafe backup artifact; move manually: {f}')
        f.rename(attempt_dir / f.name)
    LOG.warning('Moved %s failed files for manual inspection to %s', len(new_files), attempt_dir)


def has_bitmap_failure(conn, exc):
    """Use vendor stderr and, if necessary, recent Engine audit events."""
    if BITMAP_RE.search(exc.output):
        return True
    try:
        # The Engine may log the VDSM bitmap error even when the vendor
        # process only sees a generic image-transfer failure.
        since = exc.started_at - dt.timedelta(seconds=15)
        for event in conn.system_service().events_service().list(max=100):
            description = getattr(event, 'description', '') or ''
            timestamp = getattr(event, 'time', None)
            if not timestamp or not BITMAP_RE.search(description):
                continue
            if isinstance(timestamp, str):
                timestamp = dt.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=dt.timezone.utc)
            if since <= timestamp.astimezone(dt.timezone.utc) <= dt.datetime.now(dt.timezone.utc):
                LOG.warning('Engine recently reported missing/invalid bitmap: %s', description[:400])
                return True
    except Exception as lookup_error:
        LOG.warning('Cannot examine Engine bitmap events: %s', lookup_error)
    if TRANSFER_STOP_RE.search(exc.output):
        LOG.warning('Ambiguous transfer failure: a single conservative FULL retry is permitted')
        return True
    return False


def run_vendor(py, script, section, kind, name, vm_uuid, folder, checkpoint,
               disk_ids, conn, journal):
    cmd = [py, '-u', script, '-c', section, kind, '--backup-dir', str(folder)]
    for d in disk_ids:
        cmd += ['--disk-uuid', d]
    if kind == 'incremental':
        cmd += ['--from-checkpoint-uuid', checkpoint]
    cmd += [vm_uuid]
    LOG.info('Running vendor backup for %s in %s', kind, folder)
    # Vendor reads ~/.config/ovirt.conf. Never log its password.
    started_at = dt.datetime.now(dt.timezone.utc)
    recent_output = []
    success = False
    with subprocess.Popen(cmd, cwd=str(BASE / 'vendor'), text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1) as proc:
        for line in proc.stdout:
            line = line.rstrip('\n')
            LOG.info('vendor: %s', line)
            recent_output.append(line)
            if len(recent_output) > 600:
                del recent_output[:100]
            # The official vendor example emits this immediately after its
            # Engine start call, before waiting for READY.
            match = BACKUP_ID_RE.search(line)
            if match and not journal.exists():
                save_session(journal, name, vm_uuid, match.group(1), proc.pid)
            if 'completed successfully' in line:
                success = True
        result = proc.wait()
    # Vendor has exited: clean up its *recorded* session even on failure.
    # Never remove a journal when Engine cleanup failed.
    try:
        finish_owned_session(conn, journal, vm_uuid, immediate=True)
    except Exception as exc:
        fail(f'Vendor exited but own backup session cleanup failed: {exc}; '
             f'original vendor exit code={result}')
    if result:
        raise VendorBackupError(f'Vendor backup failed with exit code {result}, see journal',
                                '\n'.join(recent_output), started_at)
    if not success:
        raise VendorBackupError('Vendor did not report successful completion',
                                '\n'.join(recent_output), started_at)


def needs_full(vm_dir, current):
    """Retry a missed full even on an incremental day. Never adopt partial data."""
    if current is None:
        return True
    latest = current[0].name
    # Chain names are sortable local timestamps, with an optional counter.
    return any(p.name > latest and CHAIN_RE.fullmatch(p.name)
               and not p.is_symlink() and p.is_dir()
               and not (p / METADATA).exists()
               for p in vm_dir.iterdir())


def process_vm(name, vmid, mode, c, root, all_chains, conn, dry_run):
    stale_minutes = c.getint('recovery', 'stale_session_minutes', fallback=60)
    if stale_minutes < 15:
        fail('recovery.stale_session_minutes must be >= 15')
    journal = reconcile_sessions(conn, name, vmid, root, dry_run, stale_minutes)
    vm, disks = wait_vm_ready(conn, vmid, dry_run=dry_run)
    disk_ids = sorted(x.id for x in disks)
    size_sum = sum(x.provisioned_size for x in disks)
    target = int(size_sum * c.getfloat('retention', 'free_space_multiplier'))
    min_count = c.getint('retention', 'min_full_chains_per_vm')
    if min_count < 1:
        fail('min_full_chains_per_vm must be >= 1')
    vm_dir = root / name
    current = all_chains[name][-1] if all_chains[name] else None
    if current:
        folder, metadata = current
        if metadata.get('vm_uuid') != vmid or sorted(metadata['disk_ids']) != disk_ids:
            fail('VM/disk set differs from existing chain; manual review needed')
        verify_chain(folder, metadata, check_qcow=not dry_run)
        if sorted(list_backup_files(folder)) != sorted(f for b in metadata['backups'] for f in b['files']):
            fail(f'Unregistered QCOW2 files in {folder}; manual recovery required')

    protected = {current[0]} if current else set()
    enabled = c.getboolean('retention', 'enabled')
    if c.getboolean('retention', 'check_before_backup'):
        if not rotation(root, all_chains, target, protected, dry_run, conn, enabled, min_count):
            fail(f'{name}: insufficient space before backup')

    if mode == 'incremental' and needs_full(vm_dir, current):
        LOG.warning('%s has no complete latest full: starting a FULL backup', name)
        kind = 'full'
    else:
        kind = mode

    def new_full():
        path = choose_chain_folder(vm_dir)
        meta = dict(schema=1, state='in_progress', vm_name=name, vm_uuid=vmid,
                    created_at=utc_now(), disk_ids=disk_ids,
                    last_checkpoint=None, backups=[])
        return path, meta

    if kind == 'full':
        folder, metadata = new_full()
    else:
        folder, metadata = current

    if dry_run:
        LOG.info('[DRY RUN] %s %s -> %s (required free > %.1f GiB)', kind, name, folder, target/2**30)
        return

    # Exactly one custom NORMAL event at the start of this VM backup.
    # Engine also emits its own system audit events; these cannot be
    # suppressed by the backup client.
    send_event(conn, 'NORMAL', f'Backup started: VM={name}, type={kind}')

    if not vm_dir.exists():
        vm_dir.mkdir(mode=0o700)

    def perform(backup_kind, target_folder, prior_metadata, from_checkpoint):
        if backup_kind == 'full':
            target_folder.mkdir(mode=0o700)
        # Never rewrite previously valid metadata until ALL checks succeed.
        old_files = set(list_backup_files(target_folder))
        try:
            run_vendor(c['general']['python_path'], c['general']['script_path'],
                       c['general']['connection'], backup_kind, name, vmid,
                       target_folder, from_checkpoint, disk_ids, conn, journal)
            checkpoint, files = inspect_generated_files(target_folder, old_files,
                                                         backup_kind, disk_ids)
            new_meta = json.loads(json.dumps(prior_metadata))
            new_meta['backups'].append(dict(kind=backup_kind, checkpoint=checkpoint,
                                            timestamp=utc_now(), files=files))
            new_meta['last_checkpoint'] = checkpoint
            new_meta['state'] = 'complete'
            verify_chain(target_folder, new_meta)
            write_json_atomic(target_folder / METADATA, new_meta)
            if backup_kind == 'full':
                all_chains[name].append((target_folder, new_meta))
            else:
                all_chains[name][-1] = (target_folder, new_meta)
            return checkpoint
        except Exception:
            if backup_kind == 'incremental':
                # Quarantine only new files, without changing the complete
                # metadata or backing images of the working full chain.
                quarantine_failed_images(target_folder, old_files)
            LOG.error('Backup incomplete, contents retained for inspection: %s', target_folder)
            raise

    recovered_with_full = mode == 'incremental' and kind == 'full'
    if kind == 'incremental':
        try:
            checkpoint = perform('incremental', folder, metadata, metadata['last_checkpoint'])
        except VendorBackupError as exc:
            if not has_bitmap_failure(conn, exc):
                raise
            LOG.warning('Missing/invalid bitmap or aborted image transfer for %s; '
                        'attempting a fresh FULL backup (old chain preserved)', name)
            send_event(conn, 'WARNING',
                       f'Incremental failed for {name}: suspected invalid bitmap; retrying as FULL')
            # Ensure the failed attempt did not leave an active backup session.
            reconcile_sessions(conn, name, vmid, root, dry_run=False,
                               stale_minutes=stale_minutes)
            folder, metadata = new_full()
            kind = 'full'
            checkpoint = perform('full', folder, metadata, None)
            recovered_with_full = True
    else:
        checkpoint = perform('full', folder, metadata, None)

    LOG.info('SUCCESS: %s %s checkpoint=%s', name, kind, checkpoint)
    send_event(conn, 'NORMAL', f'Backup completed: VM={name}, type={kind}, checkpoint={checkpoint}')

    if c.getboolean('retention', 'check_after_backup'):
        # Keep the just-completed chain. Rotation never deletes an active chain.
        protected_after = {folder}
        if recovered_with_full and current:
            protected_after.add(current[0])  # Keep original chain during recovery run.
        try:
            enough_space = rotation(root, all_chains, target, protected_after,
                                    dry_run, conn, enabled, min_count)
        except BackupError as exc:
            raise PostBackupRetentionError(f'{name}: backup saved; post-backup retention failed: {exc}') from exc
        if not enough_space:
            # rotation() has already emitted the detailed Engine ALERT.
            raise PostBackupRetentionError(
                f'{name}: backup saved; free space is below threshold, operator action needed',
                alert_already_sent=True)


def main():
    ap = argparse.ArgumentParser(description='Safe zVirt backup orchestrator')
    ap.add_argument('--config', default=str(BASE / 'config.ini'))
    ap.add_argument('--mode', choices=['auto', 'full', 'incremental'], default='auto')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s',
                        handlers=[logging.StreamHandler(sys.stdout)])
    c, vms = read_config(args.config)
    root = Path(c['general']['backup_root']).resolve()
    if root != Path('/backup'):
        fail(f'Unexpected backup root {root}; expected /backup (change only after code review)')
    require_storage(root)
    auth = load_auth(c['general']['connection'])
    if not Path(c['general']['script_path']).resolve().is_relative_to(BASE / 'vendor'):
        fail(f'Vendor script must reside under {BASE / "vendor"}')
    if not Path(c['general']['script_path']).is_file():
        fail('Vendor backup script missing')
    lock = BASE / '.backup.lock'
    with lock.open('a+') as lf:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('Another backup.py instance is running')
        schedule = c['schedule']
        full_day = schedule.get('full_day', 'sunday').lower()
        days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
        if full_day not in days:
            fail(f'Invalid full_day: {full_day}')
        mode = args.mode if args.mode != 'auto' else ('full' if dt.datetime.now().weekday() == days.index(full_day) else 'incremental')
        chains = safe_chain_dirs(root, [n for n, _ in vms])
        failures = 0
        conn = None
        try:
            conn = engine_connection(auth)
            # A missed systemd timer may fire before Engine has finished booting.
            wait_engine_ready(conn)
            for name, vmid in vms:
                try:
                    process_vm(name, vmid, mode, c, root, chains, conn, args.dry_run)
                except SkippedVM as exc:
                    failures += 1
                    LOG.warning('SKIPPED %s: %s', name, exc)
                    if not args.dry_run:
                        send_event(conn, 'WARNING', f'Backup skipped for {name}: {exc}')
                except PostBackupRetentionError as exc:
                    failures += 1
                    LOG.error('BACKUP SAVED, RETENTION FAILED %s: %s', name, exc)
                    if not args.dry_run and not exc.alert_already_sent:
                        send_event(conn, 'ALERT', f'Backup saved for {name}, retention FAILED: {exc}')
                except Exception as exc:
                    failures += 1
                    LOG.exception('FAILED %s: %s', name, exc)
                    if not args.dry_run:
                        send_event(conn, 'ERROR', f'Backup FAILED for {name}: {exc}')
                    # Continue to other VMs even if this VM failed.
        finally:
            if conn:
                conn.close()
        LOG.info('Completed: %s, failures=%s', mode, failures)
        return 1 if failures else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        LOG.exception('FATAL: %s', exc)
        sys.exit(2)
