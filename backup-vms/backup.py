#!/opt/ovirt-backup-venv/bin/python
"""Conservative oVirt/zVirt backup orchestrator.

Run from /root/backup-script. Uses the vendored official backup_vm.py.
Only finished, managed full-backup chains are eligible for rotation.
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
import uuid

import ovirtsdk4 as sdk
import ovirtsdk4.types as types

BASE = Path(__file__).resolve().parent
METADATA = 'metadata.json'
LOG = logging.getLogger('backup')
FILENAME_RE = re.compile(r'^\d{14}\.([0-9a-f-]{36})\.([0-9a-f-]{36})\.(full|incremental)\.qcow2$')
CHAIN_RE = re.compile(r'^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d(?:_\d\d)?$')


class BackupError(Exception):
    pass


class SkippedVM(BackupError):
    pass


def fail(message):
    raise BackupError(message)


def read_config(path):
    c = configparser.ConfigParser(interpolation=None)
    if not c.read(path):
        fail(f'Config missing: {path}')
    for s in ('general', 'schedule', 'retention'):
        if not c.has_section(s):
            fail(f'Missing config section [{s}]')
    vms = [(s, c[s]['vm_uuid']) for s in c.sections() if s not in ('general', 'schedule', 'retention')]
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


def run_vendor(py, script, section, kind, vm_uuid, folder, checkpoint, disk_ids):
    cmd = [py, script, '-c', section, kind, '--backup-dir', str(folder)]
    for d in disk_ids:
        cmd += ['--disk-uuid', d]
    if kind == 'incremental':
        cmd += ['--from-checkpoint-uuid', checkpoint]
    cmd += [vm_uuid]
    LOG.info('Running vendor backup for %s in %s', kind, folder)
    # Vendor reads ~/.config/ovirt.conf. Never log its password.
    success = False
    with subprocess.Popen(cmd, cwd=str(BASE / 'vendor'), text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1) as proc:
        for line in proc.stdout:
            line = line.rstrip('\n')
            LOG.info('vendor: %s', line)
            if 'completed successfully' in line:
                success = True
        result = proc.wait()
    if result:
        fail(f'Vendor backup failed with exit code {result}, see journal')
    if not success:
        fail('Vendor did not report successful completion')


def process_vm(name, vmid, mode, c, root, all_chains, conn, dry_run):
    vm, disks = get_vm_state(conn, vmid)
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

    if mode == 'incremental' and current is None:
        LOG.warning('%s has no managed chain: starting a FULL backup', name)
        kind = 'full'
    else:
        kind = mode

    if kind == 'full':
        folder = choose_chain_folder(vm_dir)
        metadata = dict(schema=1, state='in_progress', vm_name=name, vm_uuid=vmid,
                        created_at=utc_now(), disk_ids=disk_ids,
                        last_checkpoint=None, backups=[])
    else:
        folder, metadata = current
        metadata = json.loads(json.dumps(metadata))
        metadata['state'] = 'in_progress'

    if dry_run:
        LOG.info('[DRY RUN] %s %s -> %s (required free > %.1f GiB)', kind, name, folder, target/2**30)
        return

    # Exactly one custom NORMAL event at the start of this VM backup.
    # Engine also emits its own system audit events; these cannot be
    # suppressed by the backup client.
    send_event(conn, 'NORMAL', f'Backup started: VM={name}, type={kind}')

    if not vm_dir.exists():
        vm_dir.mkdir(mode=0o700)
    if kind == 'full':
        folder.mkdir(mode=0o700)
    # Do not rewrite previously valid metadata on incremental failure.
    old_files = list_backup_files(folder)
    try:
        run_vendor(c['general']['python_path'], c['general']['script_path'],
                   c['general']['connection'], kind, vmid, folder,
                   current[1]['last_checkpoint'] if current else None, disk_ids)
        checkpoint, files = inspect_generated_files(folder, old_files, kind, disk_ids)
        metadata['backups'].append(dict(kind=kind, checkpoint=checkpoint,
                                        timestamp=utc_now(), files=files))
        metadata['last_checkpoint'] = checkpoint
        metadata['state'] = 'complete'
        verify_chain(folder, metadata)
        write_json_atomic(folder / METADATA, metadata)
        if kind == 'full':
            all_chains[name].append((folder, metadata))
        else:
            all_chains[name][-1] = (folder, metadata)
        LOG.info('SUCCESS: %s %s checkpoint=%s', name, kind, checkpoint)
        send_event(conn, 'NORMAL', f'Backup completed: VM={name}, type={kind}, checkpoint={checkpoint}')
    except Exception:
        # Leave partial files in place for manual diagnosis. Never delete them.
        LOG.error('Backup incomplete, contents retained for inspection: %s', folder)
        raise

    if c.getboolean('retention', 'check_after_backup'):
        # Keep the just-completed chain. Rotation never deletes an active chain.
        if not rotation(root, all_chains, target, {folder}, dry_run, conn, enabled, min_count):
            fail(f'{name}: backup succeeded but disk space below threshold; operator action needed')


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
        fail('Vendor script must reside under /root/backup-script/vendor')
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
            # Validate authentication first, without changing anything.
            conn.system_service().get()
            for name, vmid in vms:
                try:
                    process_vm(name, vmid, mode, c, root, chains, conn, args.dry_run)
                except SkippedVM as exc:
                    failures += 1
                    LOG.warning('SKIPPED %s: %s', name, exc)
                    if not args.dry_run:
                        send_event(conn, 'WARNING', f'Backup skipped for {name}: {exc}')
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
