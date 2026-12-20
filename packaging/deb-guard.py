#!/usr/bin/python3 -I
"""Embedded dpkg guards. Only the path watcher may be enabled or started."""

import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


WATCH = "jetclash-tund.path"
SERVICE = "jetclash-tund.service"
GRANTS = Path("/etc/jetclash-tund")
SYSTEM = Path("/usr/lib/systemd/system")
LINK = Path("/etc/systemd/system/multi-user.target.wants") / WATCH


def require(ok):
    if not ok:
        sys.exit("JetClash: conflicting or modified installation; revoke TUN in the app "
                 "and resolve conflicts before changing the package")


def inspect(path, directory=False):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return False
    require(meta.st_uid == 0 and not meta.st_mode & 0o022)
    if directory:
        require(stat.S_ISDIR(meta.st_mode))
    else:
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
    return True


def query(*command):
    return subprocess.check_output(command, text=True, timeout=60,
                                   env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})


def systemctl(*args):
    return query("/usr/bin/systemctl", "--no-pager", *args)


def check_files(files, modes, owned, preinst):
    for name, expected in files.items():
        path = Path(name)
        for parent in reversed(path.parents):
            inspect(parent, True)
        present = inspect(path)
        require(not query("/usr/bin/dpkg-divert", "--list", name))
        require(present or preinst)
        if present:
            require(name in owned)
            # During upgrades the old prerm checks the old bytes. New preinst
            # checks ownership of every destination, including newly added files.
            if not preinst:
                require(stat.S_IMODE(path.stat().st_mode) == modes[name])
                require("security.capability" not in os.listxattr(path))
                with path.open("rb") as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest() == expected)
    # The portable layout takes precedence in bundled_resources().
    require(not os.path.lexists("/usr/lib/jetclash/engines/mihomo"))


def check_units(owned, preinst):
    for directory in reversed(LINK.parents):
        inspect(directory, True)
    if os.path.lexists(LINK):
        require(str(SYSTEM / WATCH) in owned and LINK.is_symlink() and LINK.lstat().st_uid == 0
                and LINK.readlink() == SYSTEM / WATCH)
    for unit in (WATCH, SERVICE):
        canonical = str(SYSTEM / unit)
        for base in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                     "/usr/lib/systemd/system"):
            directory = Path(base)
            require(not os.path.lexists(directory / (unit + ".d")))
            if str(directory / unit) != canonical:
                require(not os.path.lexists(directory / unit))
            require(all(link == LINK for link in directory.glob(f"*.wants/{unit}")))
            require(not any(directory.glob(f"*.requires/{unit}")))
        info = systemctl("show", "--all",
                         "--property=ActiveState,FragmentPath,DropInPaths,Names,UnitFileState,LoadState", unit)
        fields = dict(line.split("=", 1) for line in info.splitlines())
        state = fields["UnitFileState"]
        require(fields["DropInPaths"] == "" and fields["Names"] == unit)
        require(state in ("", "disabled", "static") or
                (unit == WATCH and state == "enabled" and LINK.is_symlink()))
        fragment = fields["FragmentPath"]
        if preinst:
            require(fields["ActiveState"] == "inactive")
            if not fragment:
                require(fields["LoadState"] == "not-found")
                continue
        require(canonical in owned and fragment == canonical and fields["LoadState"] == "loaded")


def lifecycle(stage, action, grant):
    if stage == "postinst":
        if action == "abort-upgrade" and not LINK.is_symlink():
            return  # No previous enablement to restore.
        # Manage just this link: systemctl disable can remove unrelated links.
        if not LINK.is_symlink():
            LINK.parent.mkdir(mode=0o755, exist_ok=True)
            LINK.symlink_to(SYSTEM / WATCH)
        systemctl("daemon-reload")
        systemctl("start", WATCH)
    elif stage == "prerm":
        systemctl("stop", WATCH)
        if action == "remove" and grant:
            grant.unlink()
        systemctl("stop", SERVICE)
        # Keep the verified enablement through upgrade. If dpkg rolls back,
        # the old postinst can distinguish an enabled watcher from a disabled one.
        if action == "remove" and LINK.is_symlink():
            LINK.unlink()
        systemctl("daemon-reload")


def main(stage, files, modes):
    action = sys.argv[1]
    if stage == "prerm" and action == "failed-upgrade":
        # A successful new-prerm here tells dpkg to continue unpacking despite
        # old-prerm failure. Force rollback to old-postinst with its own hashes.
        sys.exit("JetClash: previous package could not stop safely; aborting upgrade")
    if action in ("abort-install", "abort-deconfigure", "abort-remove") or (
            action == "abort-upgrade" and stage == "preinst"):
        return
    require(action in {"preinst": ("install", "upgrade"), "postinst": ("configure", "abort-upgrade"),
                       "prerm": ("remove", "upgrade")}[stage])
    preinst = stage == "preinst"
    owned = set() if action == "install" else set(query("/usr/bin/dpkg-query", "-L", "jetclash").splitlines())
    check_files(files, modes, owned, preinst)
    if preinst:
        require(not os.path.lexists("/run/jetclash-tund"))
    if action == "install":
        require(not os.path.lexists("/usr/lib/jetclash"))
    require(inspect(GRANTS.parent, True))
    if not inspect(GRANTS, True):
        require(action == "install")
        check_units(owned, preinst)
        return
    require(action != "install" and str(GRANTS) in owned and stat.S_IMODE(GRANTS.stat().st_mode) == 0o755)
    # Synchronize with authorize.rs while checking and changing grant state.
    fd = os.open(GRANTS, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        grant = GRANTS / "authorized"
        require(all(path == grant for path in GRANTS.iterdir()))
        if inspect(grant):
            require(grant.stat().st_size <= 24 and stat.S_IMODE(grant.stat().st_mode) == 0o644)
            match = re.fullmatch(rb"jetclash-tund-v1:([1-9][0-9]{3,4})\n", grant.read_bytes())
            require(match and int(match[1]) <= 60000)
        else:
            grant = None
        if stage == "postinst":
            systemctl("daemon-reload")
        check_units(owned, preinst)
        lifecycle(stage, action, grant)
    finally:
        os.close(fd)
