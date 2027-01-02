#!/usr/bin/env python3
"""Setup regression tests using temporary host files and fake system services."""

import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bpf_setup", SCRIPTS / "setup-bpf-lsm.py")
bpf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bpf)


class BootSetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.write("sys/kernel/security/lsm", "capability,yama,apparmor")
        self.write("proc/cmdline", "quiet root=/dev/vda1")
        self.write("boot/config-" + platform.release(), 'CONFIG_BPF_LSM=y\nCONFIG_LSM="landlock,lockdown,yama,apparmor"\n')
        self.grub = self.write("etc/default/grub", 'GRUB_TIMEOUT=7\nGRUB_CMDLINE_LINUX="audit=1"\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n')
        self.dropin = self.root / "etc/default/grub.d/99-membrane-bpf-lsm.cfg"
        self.log = self.root / "grub-updates"
        command = self.write("bin/update-grub", '#!/bin/sh\nprintf "update\\n" >> "$GRUB_TEST_LOG"\n')
        command.chmod(0o700)
        env = patch.dict(os.environ, PATH=str(command.parent) + os.pathsep + os.environ["PATH"], GRUB_TEST_LOG=str(self.log))
        env.start()
        self.addCleanup(env.stop)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def test_configure_preserves_order_and_other_grub_options(self):
        self.write("etc/default/grub.d/60-custom.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=yama,landlock,apparmor console=ttyS0"\n')
        original = self.grub.read_bytes()
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.assertEqual(self.grub.read_bytes(), original)
        self.assertIn("lsm=yama,landlock,apparmor,bpf", self.dropin.read_text())
        files = [self.grub, *sorted(self.dropin.parent.glob("*.cfg"))]
        effective = subprocess.check_output(["sh", "-ec", 'for file do . "$file"; done; printf "%s\\n" "$GRUB_TIMEOUT" "$GRUB_CMDLINE_LINUX $GRUB_CMDLINE_LINUX_DEFAULT"', "sh", *map(str, files)], text=True)
        self.assertIn("7\n", effective)
        self.assertIn("audit=1", effective)
        self.assertIn("console=ttyS0", effective)
        self.assertEqual(effective.count("lsm="), 1)
        before = self.dropin.stat().st_mtime_ns
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.assertEqual(self.dropin.stat().st_mtime_ns, before)
        self.assertEqual(self.log.read_text(), "update\n")
        self.write("sys/kernel/security/lsm", "capability,yama,landlock,apparmor,bpf")
        self.assertEqual(bpf.configure(self.root), 0)
        self.assertEqual(bpf.configure(self.root), 0)
        self.assertEqual(self.dropin.stat().st_mtime_ns, before)
        self.assertEqual(self.log.read_text(), "update\n")

    def test_proc_config_and_cmdline_order(self):
        with gzip.open(self.root / "proc/config.gz", "wt") as stream:
            stream.write('CONFIG_BPF_LSM=y\nCONFIG_LSM="yama"\n')
        self.write("boot/config-" + platform.release(), "# CONFIG_BPF_LSM is not set\n")
        self.write("proc/cmdline", "lsm=apparmor,landlock,yama,bpf quiet")
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.assertIn("lsm=apparmor,landlock,yama,bpf", self.dropin.read_text())
        self.assertNotIn("bpf,bpf", self.dropin.read_text())

    def test_corrupt_proc_config_falls_back_to_boot(self):
        self.write("proc/config.gz", "not a gzip file")
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)

    def test_unsupported_does_not_change_boot_config(self):
        self.write("boot/config-" + platform.release(), "# CONFIG_BPF_LSM is not set\n")
        with self.assertRaisesRegex(RuntimeError, "does not support BPF LSM"):
            bpf.configure(self.root, automatic=True)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.log.exists())

    def test_unknown_support_and_already_active_without_config(self):
        (self.root / "boot" / ("config-" + platform.release())).unlink()
        with self.assertRaisesRegex(RuntimeError, "Cannot determine BPF LSM support"):
            bpf.configure(self.root, automatic=True)
        self.write("sys/kernel/security/lsm", "capability,bpf")
        self.assertEqual(bpf.configure(self.root), 0)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.log.exists())

    def test_native_consent_required(self):
        real_open = open

        def no_tty(path, *args, **kwargs):
            if str(path) == "/dev/tty":
                raise OSError("no controlling terminal")
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=no_tty):
            with self.assertRaisesRegex(RuntimeError, "Boot configuration unchanged"):
                bpf.configure(self.root)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.log.exists())

    def test_native_consent_accepts_only_yes(self):
        real_open = open
        for answer in ("n\n", "y\n"):
            with self.subTest(answer=answer):
                def terminal(path, *args, **kwargs):
                    if str(path) == "/dev/tty":
                        return io.StringIO(answer)
                    return real_open(path, *args, **kwargs)

                with patch("builtins.open", side_effect=terminal):
                    if answer == "n\n":
                        with self.assertRaisesRegex(RuntimeError, "Boot configuration unchanged"):
                            bpf.configure(self.root)
                        self.assertFalse(self.dropin.exists())
                    else:
                        self.assertEqual(bpf.configure(self.root), 75)

    def test_unreadable_lsm_list_does_not_modify_boot(self):
        (self.root / "sys/kernel/security/lsm").unlink()
        with self.assertRaisesRegex(RuntimeError, "securityfs mount"):
            bpf.configure(self.root, automatic=True)
        self.assertFalse(self.dropin.exists())

    def test_failed_update_grub_does_not_leave_stale_reboot_marker(self):
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.write("etc/default/grub.d/60-custom.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="lsm=apparmor,yama"\n')
        command = self.root / "bin/update-grub"
        command.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(subprocess.CalledProcessError):
            bpf.configure(self.root, automatic=True)
        self.assertFalse((self.root / "var/lib/membrane/bpf-lsm-reboot-required").exists())
        command.write_text('#!/bin/sh\nprintf "update\\n" >> "$GRUB_TEST_LOG"\n')
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.assertEqual(self.log.read_text(), "update\nupdate\n")

    def test_later_grub_override_does_not_report_ready_to_reboot(self):
        custom = self.write("etc/default/grub.d/zz-custom.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=yama,apparmor"\n')
        original = custom.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "Another GRUB drop-in overrides"):
            bpf.configure(self.root, automatic=True)
        self.assertEqual(custom.read_bytes(), original)
        self.assertFalse(self.log.exists())
        self.assertFalse((self.root / "var/lib/membrane/bpf-lsm-reboot-required").exists())

    def test_pending_config_is_rechecked_after_admin_edit(self):
        self.assertEqual(bpf.configure(self.root, automatic=True), 75)
        self.write("etc/default/grub.d/zz-custom.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="lsm=landlock,lockdown,yama,apparmor"\n')
        with self.assertRaisesRegex(RuntimeError, "Another GRUB drop-in overrides"):
            bpf.configure(self.root, automatic=True)
        self.assertEqual(self.log.read_text(), "update\n")


class ServiceSetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ)

    @unittest.skipIf(os.getuid() == 0, "Desktop setup requires a non-root login user")
    def test_desktop_runtime_conflict(self):
        # A pre-existing registration may belong to another project. Reject
        # it before pulling an image, touching a volume or rewriting settings.
        config = self.root / ".docker/daemon.json"
        config.parent.mkdir(mode=0o700)
        original = json.dumps({"runtimes": {"membrane-runsc": {"path": "/other/runsc"}}})
        config.write_text(original)
        config.chmod(0o600)
        for name, body in {
            "uname": "echo Darwin",
            "id": "echo admin",
            "docker": """case "$1" in
context) echo unix:///test.sock ;;
info) echo '{"OperatingSystem":"Docker Desktop","CgroupDriver":"cgroupfs","CgroupVersion":2,"DefaultRuntime":"runc","Architecture":"aarch64","Runtimes":{}}' ;;
*) exit 99 ;;
esac""",
            "curl": "exit 99",
        }.items():
            command = self.root / name
            command.write_text("#!/bin/sh\n" + body + "\n")
            command.chmod(0o700)
        env = dict(self.env, HOME=str(self.root), PATH=str(self.root) + os.pathsep + self.env["PATH"])
        result = subprocess.run(["bash", SCRIPTS / "install-macos.sh"], env=env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting runtime", result.stderr)
        self.assertEqual(config.read_text(), original)

    @unittest.skipUnless(shutil.which("visudo") and sys.platform == "linux", "requires Linux visudo")
    def test_cgroup_sudoers(self):
        # A bad upgrade must restore both the shared executable and the user's
        # previous grant. Only the sudoers syntax check uses the real parser.
        script = self.root / "install-linux.sh"
        source = (SCRIPTS / script.name).read_text()
        script.write_text(source.replace("/etc/sudoers.d", str(self.root)).replace("/usr/libexec", str(self.root))
                          .replace("/usr/bin/sudo", "sudo"))
        commands = r'''
source "$1"
SCRIPT_DIR=$2
stat() {
    if [[ $2 == %u ]]; then echo 0; else echo 755; fi
}
sudo() {
    case "$1" in
        -u) shift 3; "$@" ;;
        -kn) [[ "$5" != kill || -z "$FAIL_KILL" ]] ;;
        visudo) if [[ $# == 4 ]]; then command "$@"; fi ;;
        chown|/usr/bin/rmdir) return 0 ;;
        install) shift 5; command install "$@" ;;
        tee) /usr/bin/tee "$2" ;;
        test|mktemp|chmod|head|sed|ln|mv|rm) command "$@" ;;
        *) exit 99 ;;
    esac
}
install_cgroup_sudoers
'''
        def install(fail=""):
            env = dict(self.env, SUDO_UID="1000", FAIL_KILL=fail)
            return subprocess.run(["bash", "-c", commands, "bash", script, SCRIPTS], env=env, capture_output=True, text=True)

        uid = os.getuid() or 1000
        dest = self.root / f"membrane-{uid}"
        helper = self.root / "membrane-cgroup"
        self.assertNotEqual(install("1").returncode, 0)
        self.assertFalse(helper.exists() or dest.exists())
        marker = f"# Managed by Membrane for UID {uid}\n"
        dest.write_text(marker + "# old rule\n")
        for _ in range(2):
            result = install()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(dest.read_text(), marker + f"#{uid} ALL=(root:root) NOPASSWD: NOSETENV: {helper}\n")
            self.assertEqual(helper.read_bytes(), (SCRIPTS / helper.name).read_bytes())
        self.assertEqual(dest.stat().st_mode & 0o777, 0o440)
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        dest.unlink()
        dest.write_text(marker + "# previous grant\n")
        helper.write_text("#!/bin/bash -p\n# Membrane cgroup control\n# old\n")
        original = (dest.read_bytes(), helper.read_bytes())
        self.assertNotEqual(install("1").returncode, 0)
        self.assertEqual((dest.read_bytes(), helper.read_bytes()), original)
        for file in (helper, dest):
            file.write_text("# local admin\n")
            self.assertNotEqual(install().returncode, 0)
            self.assertEqual(file.read_text(), "# local admin\n")
            file.unlink()
        self.assertFalse(list(self.root.glob(".membrane-*")))

    @unittest.skipUnless(sys.platform == "linux", "Linux privileged Bash helper")
    def test_cgroup_arguments(self):
        # Sudoers allows arbitrary arguments. Exercise the validation boundary
        # without privileges, using only a scratch hierarchy and no systemd.
        helper = self.root / "membrane-cgroup"
        source = (SCRIPTS / helper.name).read_text()
        helper.write_text(source.replace("$EUID == 0", "1 == 1").replace("/sys/fs/cgroup", str(self.root))
                          .replace("/usr/bin/systemctl", "/bin/false"))
        helper.chmod(0o755)
        sid = "0123456789abcdef"
        env = dict(self.env, SUDO_UID="1234", BASHOPTS="nocasematch", BASH_ENV="/dev/null", PATH="/nonexistent")
        args = ["cgroupfs", "start", sid]
        for invalid in ([], args[:2], args + ["extra"], ["SYSTEMD", "start", sid], ["systemd", "restart", sid],
                        ["cgroupfs", "--help", sid], [*args[:2], "../" + sid], [*args[:2], sid.upper()], [*args[:2], sid[1:]]):
            self.assertEqual(subprocess.run([helper, *invalid], env=env).returncode, 64, invalid)
        for uid in ("", "0", "4294967295", "1/2"):
            self.assertEqual(subprocess.run([helper, *args], env=dict(env, SUDO_UID=uid)).returncode, 64)
        subprocess.run([helper, *args], env=env, check=True)
        path = self.root / f"membraneu1234s{sid}"
        subprocess.run([helper, "cgroupfs", "kill", sid], env=env, check=True)
        self.assertEqual((path / "cgroup.kill").read_text(), "1\n")


if __name__ == "__main__":
    unittest.main()
