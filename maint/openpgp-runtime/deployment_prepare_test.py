"""Disposable foreground listener; no application, account or key operations."""
import importlib.util
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


HERE = pathlib.Path(__file__).resolve().parent
KSH = shutil.which("ksh")
spec = importlib.util.spec_from_file_location("deployment_prepare", HERE / "deployment_prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
spec = importlib.util.spec_from_file_location("deployment_admin_prepare", HERE / "deployment_admin_prepare.py")
admin_prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin_prepare)
RECOVERY = pathlib.Path(os.environ.get("OSMAP_TEST_RECOVERY_SOURCE", HERE.parent / "service_socket_recovery.py"))
spec = importlib.util.spec_from_file_location("socket_recovery", RECOVERY)
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)

FIXTURE = r'''
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
int main(int argc, char **argv) {
    struct sockaddr_un address = {0};
    const char *path = getenv("OSMAP_TEST_SOCKET");
    const char *barrier = getenv("OSMAP_TEST_BARRIER");
    const char *ready_prefix = getenv("OSMAP_TEST_READY_PREFIX");
    if (argc != 3 || !path || strlen(path) >= sizeof(address.sun_path)) return 1;
    (void) argv;
    if (barrier && ready_prefix) {
        char ready[512];
        int ready_length = snprintf(ready, sizeof(ready), "%s.%ld", ready_prefix, (long)getpid());
        if (ready_length < 0 || ready_length >= (int)sizeof(ready)) return 4;
        int marker = open(ready, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (marker == -1) return 4;
        close(marker);
        for (int i = 0; i < 4 && access(barrier, F_OK) != 0; i++) sleep(1);
        if (access(barrier, F_OK) != 0) return 4;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == -1) return 2;
    address.sun_family = AF_UNIX;
#ifdef __OpenBSD__
    address.sun_len = sizeof(address);
#endif
    memcpy(address.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) || listen(fd, 1)) return 3;
    printf("%ld\n", (long)getpid()); fflush(stdout);
    for (;;) pause();
}
'''


class PreparationGuards(unittest.TestCase):
    def test_actual_authority_guards_refuse_before_effects_under_optimization(self):
        driver = r'''
import importlib.util, sys
source = sys.argv[1]
spec = importlib.util.spec_from_file_location("preparation_guard_fixture", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.os.geteuid = lambda: 0
module.socket.gethostname = lambda: "wrong-preparation-host.invalid"
effects = []
def forbidden_effect(*args, **kwargs):
    effects.append(True)
    raise SystemExit(2)
module.resource.setrlimit = forbidden_effect
module.os.umask = forbidden_effect
module.subprocess.run = forbidden_effect
sys.argv = [source, "--prepare"]
try:
    module.main()
except AssertionError:
    if effects:
        raise SystemExit("PREPARATION_GUARD_RESULT_REFUSED") from None
else:
    raise SystemExit("PREPARATION_GUARD_BYPASSED")
print("PREPARATION_AUTHORITY_GUARD_PASS_NO_EFFECTS")
'''
        for name in ("deployment_prepare.py", "deployment_admin_prepare.py"):
            for mode in ("ordinary", "flag", "environment"):
                with self.subTest(source=name, mode=mode):
                    environment = dict(os.environ)
                    environment.pop("PYTHONOPTIMIZE", None)
                    if mode == "environment":
                        environment["PYTHONOPTIMIZE"] = "1"
                    command = [sys.executable, "-B"]
                    if mode == "flag":
                        command.append("-O")
                    result = subprocess.run(
                        command + ["-c", driver, str(HERE / name)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, env=environment, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, "actual preparation authority guard failed")
                    self.assertEqual(result.stdout, b"PREPARATION_AUTHORITY_GUARD_PASS_NO_EFFECTS\n")
                    self.assertEqual(result.stderr, b"")


class CryptoServiceScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="osmap-rc-")
        cls.root = pathlib.Path(cls.directory.name)
        for name in ("bin", "config", "run"):
            (cls.root / name).mkdir(mode=0o700)
        cls.binary = cls.root / "bin/osmap_crypto_helper"
        source = cls.root / "listener.c"
        source.write_text(FIXTURE)
        subprocess.run([shutil.which("cc"), "-Wall", "-Wextra", "-Werror", str(source), "-o", str(cls.binary)], check=True, timeout=10)
        cls.old_root = prepare.ROOT
        prepare.ROOT = cls.root
        cls.wrapper = cls.root / "bin/osmap_crypto-run.ksh"
        cls.socket = cls.root / "run/crypto.sock"
        for name in ("crypto.json", "crypto.key"):
            (cls.root / "config" / name).write_text("synthetic fixture only\n")

    @classmethod
    def tearDownClass(cls):
        prepare.ROOT = cls.old_root
        cls.directory.cleanup()

    def start(self, legacy=False):
        wrapper, _ = prepare.crypto_service_scripts()
        if legacy:
            # Exact previous background-child/trap structure. No product file
            # or standard service is executed by this regression control.
            wrapper = wrapper.replace('exec "', '"')
            wrapper = wrapper.rstrip() + ' &\nchild=$!\n'
            wrapper += 'cleanup() { kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; [ ! -S "$socket" ] || rm -f "$socket"; }\n'
            wrapper += 'trap cleanup EXIT HUP INT TERM\nwait "$child"\n'
        self.wrapper.write_text(wrapper)
        self.wrapper.chmod(0o700)
        process = subprocess.Popen([KSH, str(self.wrapper)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   env=dict(os.environ, OSMAP_TEST_SOCKET=str(self.socket)), start_new_session=True)
        self.addCleanup(self.stop, process)
        # Output is emitted only after the real kernel listen succeeds.
        import select
        self.assertTrue(select.select([process.stdout], [], [], 2)[0], "listener startup timed out")
        pid = int(process.stdout.readline())
        return process, pid

    def stop(self, process):
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=2)
        process.stdout.close()
        process.stderr.close()
        if self.socket.exists():
            self.socket.unlink()

    def test_managed_pid_is_the_listener_not_a_background_child(self):
        process, listener_pid = self.start(legacy=os.environ.get("OSMAP_TEST_OLD_WRAPPER") == "1")
        self.assertEqual(listener_pid, process.pid)
        self.assertIsNone(process.poll())
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25)
            probe.connect(str(self.socket))

    def test_term_reaps_listener_and_only_dead_socket_recovery_removes_inode(self):
        process, listener_pid = self.start()
        self.assertEqual(listener_pid, process.pid)
        self.socket.chmod(0o660)
        original = recovery.identity(self.socket.lstat())
        with self.assertRaisesRegex(recovery.Refused, "present"):
            recovery.recover(self.socket, os.getuid(), (str(self.binary) + " ",))
        self.assertEqual(recovery.identity(self.socket.lstat()), original)
        process.terminate()
        self.assertEqual(process.wait(timeout=2), -signal.SIGTERM)
        self.assertTrue(self.socket.exists(), "no shell may unlink on an unverified stop")
        self.assertEqual(recovery.recover(self.socket, os.getuid(), (str(self.binary) + " ",)), "recovered")
        self.assertFalse(self.socket.exists())

    def test_existing_live_socket_is_preserved_before_exec(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.socket)); listener.listen(1)
            original = recovery.identity(self.socket.lstat())
            wrapper, _ = prepare.crypto_service_scripts()
            self.wrapper.write_text(wrapper)
            result = subprocess.run([KSH, str(self.wrapper)], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(recovery.identity(self.socket.lstat()), original)
        self.socket.unlink()

    def test_rc_matches_only_exact_helper_arguments_and_keeps_fixed_recovery(self):
        wrapper, rc = prepare.crypto_service_scripts()
        pattern = next(line for line in rc.splitlines() if line.startswith("pexp=")).split('"')[1]
        exact = f"{self.binary} {self.root}/config/crypto.json {self.root}/config/crypto.key"
        self.assertIsNotNone(re.fullmatch(pattern, exact))
        for changed in (exact + " other", exact.replace("crypto.json", "cryptoXjson"), f"/bin/ksh {self.wrapper}"):
            self.assertIsNone(re.fullmatch(pattern, changed))
        self.assertIn("service_socket_recovery.py osmap_crypto\n", rc)
        self.assertNotIn("rm ", wrapper)
        self.assertNotIn("trap ", wrapper)
        self.assertEqual(subprocess.run([KSH, "-n"], input=wrapper.encode(), timeout=2).returncode, 0)
        self.assertEqual(subprocess.run([KSH, "-n"], input=rc.encode(), timeout=2).returncode, 0)

    def test_inventory_and_admin_concurrent_start_preserves_winner(self):
        original_admin_root = admin_prepare.ROOT
        admin_prepare.ROOT = self.root
        try:
            for service, label, binary_name, scripts in (
                ("osmap_public_inventory", "inventory", "osmap_public_inventory_helper", prepare.inventory_service_scripts),
                ("osmap_public_admin", "admin", "osmap_public_admin_helper", admin_prepare.admin_service_scripts),
            ):
                with self.subTest(service=service):
                    binary = self.root / "bin" / binary_name
                    shutil.copyfile(self.binary, binary)
                    binary.chmod(0o700)
                    listener = self.root / "run" / (label + ".sock")
                    wrapper = self.root / "bin" / (service + "-run.ksh")
                    source, rc = scripts()
                    self.assertNotIn("rm ", source)
                    self.assertNotIn("trap ", source)
                    self.assertEqual(subprocess.run([KSH, "-n"], input=source.encode(), timeout=2).returncode, 0)
                    self.assertEqual(subprocess.run([KSH, "-n"], input=rc.encode(), timeout=2).returncode, 0)
                    process_pattern = next(line for line in rc.splitlines() if line.startswith("pexp=")).split('"')[1]
                    exact = f"{binary} {self.root}/config/{label}.json {self.root}/config/{label}.key"
                    self.assertIsNotNone(re.fullmatch(process_pattern, exact))
                    self.assertIsNone(re.fullmatch(process_pattern, f"/bin/ksh {wrapper}"))
                    wrapper.write_text(source)
                    wrapper.chmod(0o700)
                    barrier = self.root / (label + ".release")
                    ready_prefix = self.root / (label + ".ready")
                    environment = dict(os.environ, OSMAP_TEST_SOCKET=str(listener),
                                       OSMAP_TEST_BARRIER=str(barrier),
                                       OSMAP_TEST_READY_PREFIX=str(ready_prefix))
                    processes = [subprocess.Popen([KSH, str(wrapper)], stdout=subprocess.PIPE,
                                                  stderr=subprocess.PIPE, text=True, env=environment,
                                                  start_new_session=True) for _ in range(2)]
                    try:
                        deadline = time.monotonic() + 2
                        while len(list(self.root.glob(ready_prefix.name + ".*"))) != 2 and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertEqual(len(list(self.root.glob(ready_prefix.name + ".*"))), 2,
                                         "both helpers must pass the wrapper precheck")
                        barrier.touch()
                        deadline = time.monotonic() + 2
                        while all(process.poll() is None for process in processes) and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertEqual(sum(process.poll() is None for process in processes), 1)
                        self.assertEqual(next(process.poll() for process in processes if process.poll() is not None), 3)
                        self.assertTrue(listener.is_socket(), "losing start must retain the winner's socket")
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                            probe.settimeout(0.25)
                            probe.connect(str(listener))
                    finally:
                        for process in processes:
                            if process.poll() is None:
                                os.killpg(process.pid, signal.SIGTERM)
                                process.wait(timeout=2)
                            process.stdout.close()
                            process.stderr.close()
                        if listener.exists():
                            listener.unlink()
        finally:
            admin_prepare.ROOT = original_admin_root


if __name__ == "__main__":
    unittest.main()
