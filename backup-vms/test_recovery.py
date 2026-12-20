import configparser
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import backup

spec = importlib.util.spec_from_file_location(
    'engine_backup', Path(__file__).resolve().parents[1] / 'backup-engine/engine_backup.py')
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class RecoveryTests(unittest.TestCase):
    def test_interrupted_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(backup.needs_full(root, None))
            current = (root / '2026-12-17_03-00-00', {})
            (root / '2026-12-16_03-00-00').mkdir()
            (root / 'unmanaged').mkdir()
            self.assertFalse(backup.needs_full(root, current))
            partial = root / '2026-12-20_15-01-13'
            partial.mkdir()
            image = partial / 'partial.qcow2'
            image.write_bytes(b'partial')
            self.assertTrue(backup.needs_full(root, current))
            self.assertFalse(backup.needs_full(root, (root / '2026-12-21_03-00-00', {})))
            self.assertEqual(image.read_bytes(), b'partial')

    def test_active_transfer_blocks_finalize(self):
        service = Mock()
        service.get.return_value.phase = 'ready'
        with patch.object(backup, 'read_session', return_value=dict(
                backup_uuid='owned', started_at='2026-01-01T00:00:00+00:00')), \
                patch.object(backup, 'backup_service', return_value=service), \
                patch.object(backup, 'vendor_still_running', return_value=False), \
                patch.object(backup, 'active_transfers_for_backup', return_value=['active']):
            with self.assertRaisesRegex(backup.BackupError, 'active image transfers'):
                backup.finish_owned_session(None, None, 'vm', immediate=True)
            service.finalize.assert_not_called()

    def test_host_key_diagnostics(self):
        cfg = configparser.ConfigParser()
        cfg['ssh'] = dict(host='host.lab', known_hosts='/tmp/known_hosts')
        for msg in ('Host key verification failed.', b'REMOTE HOST IDENTIFICATION HAS CHANGED'):
            with self.assertRaisesRegex(engine.BackupError, 'host.lab.*known_hosts'):
                engine.check_host_error(cfg, Mock(returncode=255, stderr=msg))
        engine.check_host_error(cfg, Mock(returncode=255, stderr='Permission denied'))
