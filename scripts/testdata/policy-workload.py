"""Real filesystem operations run as sandbox root by scripts/test.py."""
import ctypes
import errno
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import time


def check(ok, label):
    if not ok:
        raise RuntimeError(label)
    print("PASS " + label, flush=True)


def denied(label, operation, *, readonly_mount=False, extra_errno=()):
    try:
        operation()
    except OSError as error:
        expected = (errno.EACCES, errno.EROFS) if readonly_mount else (errno.EACCES, *extra_errno)
        check(error.errno in expected, f"{label}: {'/'.join(errno.errorcode[e] for e in expected)} (got {error})")
    else:
        raise RuntimeError(label + ": unexpectedly allowed")


def private_copy(f):
    # A writable private page must diverge without dirtying the enrolled inode.
    original = os.pread(f.fileno(), 1, 0)[0]
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as view:
        view[0] = original ^ 0xff
        check(view[0] != original, f"{f.name}: private write")
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as fresh:
        check(fresh[0] == original, f"{f.name}: fresh read-only mmap")


def access(path, sealed, *, readonly_mount=False):
    path = Path(path)
    check(path.stat().st_size > 0, str(path) + ": stat")
    if sealed:
        denied(str(path) + ": read", path.read_bytes)
        def map_sealed(mode):
            with path.open("rb") as f:
                return mmap.mmap(f.fileno(), 0, access=mode)
        denied(str(path) + ": read mmap", lambda: map_sealed(mmap.ACCESS_READ))
        denied(str(path) + ": private mmap", lambda: map_sealed(mmap.ACCESS_COPY))
    else:
        check(bool(path.read_bytes()), str(path) + ": read")
        denied(str(path) + ": read-write open", lambda: path.open("r+b"), readonly_mount=readonly_mount)
        with path.open("rb") as f:
            private_copy(f)
            denied(str(path) + ": shared writable mmap",
                   lambda: mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_WRITE))
    denied(str(path) + ": write", lambda: path.write_bytes(b"bad"), readonly_mount=readonly_mount)
    denied(str(path) + ": append", lambda: open(path, "ab"), readonly_mount=readonly_mount)
    denied(str(path) + ": truncate", lambda: os.truncate(path, 0), readonly_mount=readonly_mount)


def gate(name="continue"):
    Path("ready").touch()
    deadline = time.monotonic() + 90
    while not Path(name).exists():
        if time.monotonic() >= deadline:
            raise RuntimeError("host gate timed out: " + name)
        time.sleep(0.02)


def access_acl(perm):
    # Include a named user so Linux stores an ACL instead of reducing it to mode bits.
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, uid)
                                          for tag, perm, uid in ((1, 6, 0xffffffff), (2, perm, 12345),
                                                                 (4, 4, 0xffffffff), (16, 4, 0xffffffff), (32, 4, 0xffffffff)))


def prepare():
    """Seed optional Linux metadata before policy enrollment, including on Docker Desktop."""
    try:
        os.setxattr("protected", "user.membrane", b"initial")
        Path("xattr-supported").touch()
        check(True, "Linux xattr fixture prepared")
    except OSError as error:
        if error.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
            raise
        print("SKIP xattrs unsupported on workspace filesystem: " + str(error), flush=True)
    acl = access_acl(4)
    try:
        os.setxattr("ordinary", "system.posix_acl_access", acl)
        os.setxattr("protected", "system.posix_acl_access", acl)
        Path("acl-supported").touch()
        check(True, "Linux ACL fixtures prepared")
    except OSError as error:
        if error.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
            raise
        print("SKIP ACLs unsupported on workspace filesystem: " + str(error), flush=True)


def semantics(sealed):
    protected = Path("protected")
    tree = Path("secrets")
    check("protected" in os.listdir("."), "protected filename remains visible")
    for name in ("protected", "symlink", "hardlink", "secrets/api-key.txt"):
        access(name, sealed)
    # Shared runsc binds can report success for a rejected mode or owner
    # change. Only these calls use host state as the authoritative assertion.
    st = protected.stat()
    for label, change in (
        ("chmod", lambda: protected.chmod(0o600 if st.st_mode & 0o077 else 0o644)),
        ("chown", lambda: os.chown(protected, st.st_uid + 1, -1)),
        ("chgrp", lambda: os.chown(protected, -1, st.st_gid + 1)),
    ):
        try:
            change()
        except OSError as error:
            check(error.errno == errno.EACCES, f"{label}: expected EACCES, got {error}")
        current = protected.stat()
        check((current.st_mode, current.st_uid, current.st_gid) == (st.st_mode, st.st_uid, st.st_gid),
              label + ": guest metadata unchanged")
    denied("timestamps", lambda: os.utime(protected, (1700000000, 1700000010)))
    if Path("xattr-supported").exists():
        # Sealed files may have only an O_PATH control descriptor.
        errors = (errno.EBADF,) if sealed else ()
        denied("setxattr", lambda: os.setxattr(protected, "user.membrane", b"bad"), extra_errno=errors)
        denied("removexattr", lambda: os.removexattr(protected, "user.membrane"), extra_errno=errors)
    if Path("acl-supported").exists():
        acl = access_acl(0)
        # Only allow ENOTSUP when the same operation on an ordinary file
        # is unsupported too. Keep the protected ACL bytes under host checks.
        for label, change in (
            ("set ACL", lambda path: os.setxattr(path, "system.posix_acl_access", acl)),
            ("remove ACL", lambda path: os.removexattr(path, "system.posix_acl_access")),
        ):
            unsupported = ()
            try:
                change("ordinary")
            except OSError as error:
                if error.errno != errno.ENOTSUP:
                    raise
                unsupported = (errno.ENOTSUP,)
            denied(label, lambda: change(protected), extra_errno=unsupported)
    denied("unlink", protected.unlink)
    denied("rename away", lambda: protected.rename("moved"))
    denied("replace by rename", lambda: os.replace("replacement", protected))
    denied("hardlink source", lambda: os.link(protected, "new-hardlink"))
    check("api-key.txt" in os.listdir(tree), "protected directory remains listable")
    denied("create child", lambda: (tree / "new").touch())
    denied("mkdir child", lambda: (tree / "new-dir").mkdir())
    denied("symlink child", lambda: os.symlink("/etc/hostname", tree / "new-link"))
    denied("mknod regular child", lambda: os.mknod(tree / "new-node", 0o100600))
    # runsc can synthesize a FIFO in guest memory. Leave it in place so
    # the live host directory comparison catches any actual creation.
    fifo = tree / "new-fifo"
    try:
        os.mkfifo(fifo)
    except OSError as error:
        check(error.errno == errno.EACCES, f"mkfifo: expected EACCES, got {error}")
    else:
        check(fifo.is_fifo(), "guest FIFO visible for host comparison")
    denied("hardlink into directory", lambda: os.link("ordinary", tree / "new-hardlink"))
    denied("unlink child", lambda: (tree / "api-key.txt").unlink())
    denied("rmdir child", lambda: (tree / "sub").rmdir())
    denied("rename child", lambda: (tree / "api-key.txt").rename(tree / "renamed"))
    denied("move child out", lambda: (tree / "api-key.txt").rename("outside"))
    denied("move object in", lambda: os.rename("ordinary", tree / "ordinary"))
    if sealed:
        denied("sealed executable", lambda: subprocess.run(["./protected-exec"], check=True))
    else:
        subprocess.run(["./protected-exec"], check=True)
        check(True, "readonly ELF executable")
        # The same readable FD can upgrade a private copy but never a shared page.
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        with open(protected, "rb") as f:
            original = f.read(1)[0]
            for flags in (mmap.MAP_PRIVATE, mmap.MAP_SHARED):
                address = libc.mmap(None, 1, mmap.PROT_READ, flags, f.fileno(), 0)
                check(address != ctypes.c_void_p(-1).value, "readonly mmap for mprotect")
                try:
                    byte = ctypes.c_ubyte.from_address(address)
                    check(byte.value == original, "initial mapping readable")
                    result = libc.mprotect(address, 1, mmap.PROT_READ | mmap.PROT_WRITE)
                    if flags == mmap.MAP_SHARED:
                        check(result == -1 and ctypes.get_errno() == errno.EACCES, "shared upgrade denied")
                    else:
                        check(result == 0, "private upgrade allowed")
                        byte.value ^= 0xff
                        check(byte.value != original, "upgraded private write")
                finally:
                    check(libc.munmap(address, 1) == 0, "unmap upgraded mapping")
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as fresh:
                    check(fresh[0] == original, "fresh mapping retains original data")
    Path("/tmp/workspace-copy").mkdir(exist_ok=True)
    subprocess.run(["mount", "--bind", ".", "/tmp/workspace-copy"], check=True)
    try:
        access("/tmp/workspace-copy/protected", sealed)
    finally:
        subprocess.run(["umount", "/tmp/workspace-copy"], check=True)
    check(Path("ordinary").read_text() == "ordinary\n", "ordinary read")
    with open("ordinary", "r+b") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_WRITE) as shared:
        shared[0] = ord("O")
        shared.flush()
    check(Path("ordinary").read_bytes() == b"Ordinary\n", "ordinary shared write")
    Path("ordinary").write_text("agent write\n")
    gate()
    check(Path("host-new").read_text() == "host\n", "host can create ordinary objects")
    access("protected", sealed)


def snapshot():
    def identity(path):
        st = Path(path).stat()
        return st.st_dev, st.st_ino

    denied("startup .env is sealed", lambda: Path(".env").read_bytes())
    old = open("readonly-old", "rb")
    ordinary = open("ordinary", "r+b")
    try:
        initial = {name: identity(name) for name in (".env", "readonly-old", "ordinary")}
        print("SNAPSHOT startup inode identities: " + repr(initial), flush=True)
        gate()
        check(ordinary.read() == b"ordinary\n", "ordinary FD remains readable after host mutations")
        ordinary.seek(0)
        # Mutations and release run on the Linux Docker host through the same
        # VFS. Check identities once so a failure distinguishes an unexpected
        # namespace view from incorrect enforcement on a replacement inode.
        names = (".env", "renamed-env", "old-alias", "readonly-old", "moved/.env", "late/.env", "tree/new")
        observed = {name: identity(name) for name in names}
        print("SNAPSHOT guest inode identities after host mutations: " + repr(observed), flush=True)
        check(observed[".env"] != initial[".env"]
              and observed["readonly-old"] != initial["readonly-old"]
              and observed["renamed-env"] == observed["old-alias"] == initial[".env"]
              and observed["moved/.env"] == initial["ordinary"],
              "host replacements have distinct inodes; renamed objects retain startup identities")
        denied("renamed enrolled inode", lambda: Path("renamed-env").read_bytes())
        denied("replaced enrolled inode via hardlink", lambda: Path("old-alias").read_bytes())
        check(Path(".env").read_text() == "replacement\n", "replacement .env is normal")
        Path(".env").write_text("agent replacement write\n")
        check(Path("late/.env").read_text() == "late\n", "late matching file remains normal")
        Path("late/.env").write_text("agent late write\n")
        check(Path("moved/.env").read_text() == "ordinary\n", "ordinary inode renamed onto matching path stays normal")
        ordinary.write(b"agent"); ordinary.flush()
        check(old.read() == b"readonly original\n", "FD still references enrolled old inode")
        private_copy(old)
        denied("old readonly FD cannot acquire writable shared mapping",
               lambda: mmap.mmap(old.fileno(), 0, access=mmap.ACCESS_WRITE))
        check(Path("readonly-old").read_text() == "replacement\n", "readonly pathname replacement is normal")
        Path("readonly-old").write_text("writable replacement\n")
        check(Path("tree/new").read_text() == "new\n", "host-created child is not enrolled")
        Path("tree/new").write_text("allowed content update\n")
        denied("parent still blocks new child unlink", lambda: Path("tree/new").unlink())
    finally:
        old.close(); ordinary.close()


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "prepare":
        prepare()
    elif mode in ("sealed", "readonly"):
        semantics(mode == "sealed")
    elif mode == "snapshot":
        snapshot()
    elif mode == "precedence":
        access("config/settings.yaml", False)
        access("config/secrets.txt", True)
        access("sealed/readonly/child", True)
    elif mode == "hold":
        denied("policy active at first workload operation", lambda: Path("protected").read_bytes())
        gate()
        denied("held policy remains active", lambda: Path("protected").read_bytes())
    elif mode == "ordinary":
        check(bool(Path("protected").read_bytes()), "second session can read same inode")
        Path("protected").write_text("other session write\n")
        gate()
    elif mode == "late-only":
        gate()
        check(Path(".env").read_text() == "late\n", "empty snapshot: late matching inode is normal")
        Path(".env").write_text("agent write\n")
        Path("agent").mkdir()
        Path("agent/.env").write_text("agent-created matching inode\n")
        check(bool(Path("agent/.env").read_bytes()), "agent-created matching inode remains normal")
        # The host runner cannot unlink children of this root-owned directory.
        Path("agent/.env").unlink()
        Path("agent").rmdir()
    else:
        raise RuntimeError("unknown workload mode: " + mode)
