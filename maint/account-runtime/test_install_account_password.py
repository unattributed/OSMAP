"""Local installer refusal/disposition checks; no installed paths or services."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import install_account_password as installer


class InstallerFailures(unittest.TestCase):
    def test_entrypoint_preserves_exact_refusal_and_unknown_disposition(self):
        script = (
            'import runpy,socket,sys;'
            'socket.gethostname=lambda:"unqualified.invalid";'
            'sys.argv=[sys.argv[1],"--stage","/nonexistent",'
            '"--manifest-sha256","a"*64,"--source-commit","b"*40];'
            'runpy.run_path(sys.argv[0],run_name="__main__")'
        )
        result = subprocess.run(
            [sys.executable, '-I', '-B', '-c', script, installer.__file__],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
            check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'')
        body = json.loads(result.stdout)
        self.assertEqual(body['failure'], 'fixed_installation_authority')
        self.assertEqual(body['rollback'], 'UNKNOWN')
        self.assertFalse(body['installed'])

    def test_exception_payloads_are_not_exported(self):
        for error in (OSError(13, 'private password or path'),
                      ValueError('private password or path'),
                      installer.Refused('private password or path')):
            with self.subTest(error_type=type(error).__name__):
                self.assertNotIn('private', installer.failure_code(error))
        self.assertEqual(installer.failure_code(installer.Refused('publication_write_zero')),
                         'publication_write_zero')

    def test_publication_and_rollback_keep_separate_failure_causes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / 'runtime'
            runtime.mkdir(mode=0o700)
            backups = root / 'backups'
            backups.mkdir()
            binary, rc = root / 'binary', root / 'rc'
            record = {'old_binary_sha256': None, 'old_rc_sha256': None,
                      'binary_sha256': 'a' * 64, 'rc_sha256': 'b' * 64}
            source_identity = ((), (0, 1), ())

            def publication(path, data, mode, owner, group, end, owned):
                path.write_bytes(data)
                path.chmod(0o600)
                owned[path] = ((), 'c' * 64)
                raise installer.Refused('published_readback_refused')

            def same(path, prior, cap, end):
                if path.exists():
                    raise installer.Refused('prior_absence_changed')

            with patch.multiple(installer, RUNTIME=runtime, BINARY=binary, RC=rc,
                                BACKUPS=backups), \
                    patch.object(installer, 'parents', return_value=()), \
                    patch.object(installer, 'admission', return_value=(
                        record, b'local binary', b'local rc', source_identity)), \
                    patch.object(installer, 'snapshot', return_value=None), \
                    patch.object(installer, 'same_snapshot', side_effect=same), \
                    patch.object(installer, 'require_helper_absent'), \
                    patch.object(installer, 'publish', side_effect=publication), \
                    patch.object(installer.signal, 'signal'):
                result = installer.install(root / 'stage', 'd' * 64, 'e' * 40,
                                           time.monotonic() + 60)
            self.assertEqual(result['failure'], 'published_readback_refused')
            self.assertEqual(result['rollback'], 'UNKNOWN')
            self.assertEqual(result['rollback_failures'], {
                str(binary): 'rollback_current_not_owned'})
            self.assertEqual(binary.read_bytes(), b'local binary')
            self.assertFalse(rc.exists())
            self.assertEqual(json.loads((Path(result['backup']) / 'result.json').read_bytes()),
                             result)


class NumericFstatContract(unittest.TestCase):
    def observe(self, header, images=()):
        row = b'root account-passwd 42 text 4, 2 88 100555 r 9041720\n'
        def producer(name, end):
            return b'' if name == 'ps' else header + b'\n' + row
        with patch.object(installer, 'fixed_observation', side_effect=producer):
            installer.require_helper_absent(set(images), time.monotonic() + 2)

    def test_numeric_header_without_optional_name_accepts_and_still_checks_image(self):
        header = b'USER CMD PID FD DEV INUM MODE R/W SZ|DV'
        self.observe(header)
        with self.assertRaises(installer.Refused) as error:
            self.observe(header, [(4, 2, 88)])
        self.assertEqual(str(error.exception), 'active_account_helper_text')

    def test_optional_name_is_accepted_but_changed_columns_refuse(self):
        header = b'USER CMD PID FD DEV INUM MODE R/W SZ|DV'
        self.observe(header + b' NAME')
        with self.assertRaises(installer.Refused) as error:
            self.observe(header.replace(b'DEV', b'MOUNT'))
        self.assertEqual(str(error.exception), 'installation_fstat_header')


class FixedHostAdmission(unittest.TestCase):
    def test_two_fixed_mail_hosts_dispatch_and_other_host_refuses(self):
        for hostname, admitted in (
                ('mail.blackbagsecurity.com', True),
                ('obsd1.blackbagsecurity.com', True),
                ('unqualified.invalid', False)):
            with self.subTest(hostname=hostname), \
                    patch.object(sys, 'argv', ['installer', '--stage', '/nonexistent',
                                               '--manifest-sha256', 'a' * 64,
                                               '--source-commit', 'b' * 40]), \
                    patch.object(installer.os, 'getuid', return_value=0), \
                    patch.object(installer.os, 'geteuid', return_value=0), \
                    patch.object(installer.os, 'getgid', return_value=0), \
                    patch.object(installer.os, 'getegid', return_value=0), \
                    patch.object(installer.os, 'uname', return_value=SimpleNamespace(
                        sysname='OpenBSD', machine='amd64')), \
                    patch.object(installer.socket, 'gethostname', return_value=hostname), \
                    patch.object(installer.signal, 'signal'), \
                    patch.object(installer.signal, 'alarm'), \
                    patch.object(installer, 'install', return_value={'installed': True}) as install:
                if admitted:
                    self.assertEqual(installer.main(), 0)
                    install.assert_called_once()
                else:
                    with self.assertRaises(installer.Refused) as error:
                        installer.main()
                    self.assertEqual(str(error.exception), 'fixed_installation_authority')
                    install.assert_not_called()


class RealAdmissionAndRollback(unittest.TestCase):
    def run_case(self, fail_rc):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            root = Path(directory)
            runtime = root / 'runtime'
            runtime.mkdir(mode=0o700)
            backups = root / 'backups'
            backups.mkdir(mode=0o700)
            binary, rc = root / 'account-passwd', root / 'osmap_account_password'
            old_binary, old_rc = b'prior binary', b'prior rc script'
            binary.write_bytes(old_binary)
            rc.write_bytes(old_rc)
            binary.chmod(0o600)
            rc.chmod(0o600)
            new_binary, new_rc = b'candidate binary', b'candidate rc script'
            binary_source, rc_source = root / 'candidate-binary', root / 'candidate-rc'
            for path, data in ((binary_source, new_binary), (rc_source, new_rc)):
                path.write_bytes(data)
                path.chmod(0o600)
            source = 'b' * 40
            real_publish = installer.publish

            def publish(path, data, mode, owner, group, end, owned):
                if fail_rc and path == rc:
                    raise installer.Refused('fixture_rc_publication')
                return real_publish(path, data, mode, owner, group, end, owned)

            with patch.multiple(installer, RUNTIME=runtime, BINARY=binary, RC=rc,
                                BACKUPS=backups, STAGE_PARENT=root), \
                    patch.object(installer, 'parents', return_value=()), \
                    patch.object(installer, 'require_helper_absent'), \
                    patch.object(installer, 'publish', side_effect=publish):
                stage, expected = installer.prepare_stage(
                    source, binary_source, rc_source,
                    installer.digest(new_binary), installer.digest(new_rc),
                    installer.digest(old_binary), installer.digest(old_rc),
                    'c' * 64, 'd' * 64, os.geteuid(), os.getegid(),
                    time.monotonic() + 20)
                result = installer.install(stage, expected, source,
                                           time.monotonic() + 20)
            self.assertEqual(stage.name,
                             'osmap-account-password-install-' + source[:16])
            self.assertEqual(installer.digest((stage / 'admission.json').read_bytes()),
                             expected)
            self.assertEqual({path.name for path in stage.iterdir()},
                             {'account-passwd', 'osmap_account_password', 'admission.json'})
            self.assertEqual(result['installed'], not fail_rc)
            self.assertEqual(result['activation'], False)
            self.assertEqual(result['service_controls_executed'], False)
            self.assertEqual(result['enablement'], 'UNKNOWN_UNMODIFIED')
            if fail_rc:
                self.assertEqual(result['failure'], 'fixture_rc_publication')
                self.assertEqual(result['rollback'], 'PASS')
                self.assertEqual(binary.read_bytes(), old_binary)
                self.assertEqual(rc.read_bytes(), old_rc)
                expected_modes = (0o600, 0o600)
            else:
                self.assertEqual(result['result'], 'INSTALLED_NOT_ACTIVATED')
                self.assertEqual(binary.read_bytes(), new_binary)
                self.assertEqual(rc.read_bytes(), new_rc)
                expected_modes = (0o500, 0o555)
            for path, mode in zip((binary, rc), expected_modes):
                metadata = path.stat()
                self.assertEqual(stat.S_IMODE(metadata.st_mode), mode)
                self.assertEqual((metadata.st_uid, metadata.st_gid),
                                 (os.geteuid(), os.getegid()))
            backup = Path(result['backup'])
            self.assertEqual((backup / 'binary.before').read_bytes(), old_binary)
            self.assertEqual((backup / 'rc.before').read_bytes(), old_rc)
            self.assertEqual(json.loads((backup / 'result.json').read_bytes()), result)

    def test_real_stage_admission_installs_without_activation(self):
        self.run_case(False)

    def test_real_stage_rc_failure_rolls_back_binary(self):
        self.run_case(True)

    def test_stage_write_failure_retains_exact_stage_and_bounded_receipt(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            root = Path(directory)
            binary, rc = root / 'installed-binary', root / 'installed-rc'
            candidate_binary, candidate_rc = root / 'candidate-binary', root / 'candidate-rc'
            for path, content in ((binary, b'old binary'), (rc, b'old rc'),
                                  (candidate_binary, b'new binary'),
                                  (candidate_rc, b'new rc')):
                path.write_bytes(content)
                path.chmod(0o600)
            real_write = installer.write_exclusive

            def fail_second(path, data, end):
                if path.name == 'osmap_account_password':
                    raise installer.Refused('fixture_stage_rc_refused')
                return real_write(path, data, end)

            source = 'e' * 40
            with patch.multiple(installer, BINARY=binary, RC=rc,
                                STAGE_PARENT=root), \
                    patch.object(installer, 'parents', return_value=()), \
                    patch.object(installer, 'write_exclusive', side_effect=fail_second):
                with self.assertRaises(installer.StagePrepareFailure) as raised:
                    installer.prepare_stage(
                        source, candidate_binary, candidate_rc,
                        installer.digest(b'new binary'), installer.digest(b'new rc'),
                        installer.digest(b'old binary'), installer.digest(b'old rc'),
                        'a' * 64, 'b' * 64, os.geteuid(), os.getegid(),
                        time.monotonic() + 20)
            failure = raised.exception
            self.assertEqual(failure_code := installer.failure_code(failure),
                             'fixture_stage_rc_refused')
            self.assertEqual(failure.phase, 'stage_rc')
            self.assertEqual(failure.disposition, 'RETAINED')
            self.assertEqual(failure.stage.name,
                             'osmap-account-password-install-' + source[:16])
            self.assertEqual((failure.stage / 'account-passwd').read_bytes(),
                             b'new binary')
            self.assertEqual(json.loads(
                (failure.stage / 'prepare-failure.json').read_bytes()),
                {'failure': failure_code, 'phase': 'stage_rc',
                 'stage': str(failure.stage), 'disposition': 'RETAINED'})
            self.assertEqual(binary.read_bytes(), b'old binary')
            self.assertEqual(rc.read_bytes(), b'old rc')


class CandidateInstallerFailures(InstallerFailures):
    def setUp(self):
        path = (Path(__file__).resolve().parents[1] / 'ux' /
                's04_02_startup_candidate/sources/backend/install_account_password.py')
        spec = importlib.util.spec_from_file_location('review_candidate_installer', path)
        candidate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(candidate)
        replacement = patch(__name__ + '.installer', candidate)
        replacement.start()
        self.addCleanup(replacement.stop)


if __name__ == '__main__':
    unittest.main()
