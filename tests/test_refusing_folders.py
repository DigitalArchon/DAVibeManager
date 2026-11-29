"""Folders that don't take a file's permissions: a desktop's gvfs share (SMB through FUSE) refuses chmod (Operation not
supported) and shows every file as 0700; a FAT USB drive takes the chmod without making it, and runs no AppImage.
What isn't private (a shared app, an exported AppImage, an install, an app's source) is saved there all the same, and
an AppImage put where no program can run is said; a private file keeps the strict rule. Until Nov 2026 every one of
these failed there with a bare "[Errno 95] Operation not supported"."""

import errno
import os
from pathlib import Path

import pytest

from davibemanager import apps, appmanager, config, delivery, folders
from davibemanager.models import UserError
from test_apps import ARGS, GTHUMB, gthumb  # noqa: F401 - the fixture


def refusing(monkeypatch, folder: Path, shows: int | None = None, err: int = errno.EOPNOTSUPP):
    """chmod and fchmod of anything in `folder` refused with `err`, as a gvfs share refuses them. `shows`: the mode the
    folder shows every file with, whatever was asked (gvfs: 0700); else a file stays as it was made."""
    real_chmod, real_fchmod = os.chmod, os.fchmod

    def inside(target) -> bool:
        path = os.readlink(f"/proc/self/fd/{target}") if isinstance(target, int) else os.fspath(target)
        return path == str(folder) or path.startswith(f"{folder}{os.sep}")

    def chmod(target, mode, *a, **k):
        if inside(target):
            if shows is not None:
                real_chmod(target, shows)
            raise OSError(err, os.strerror(err), str(target))
        return real_chmod(target, mode, *a, **k)

    def fchmod(fd, mode):
        if inside(fd):
            if shows is not None:
                real_fchmod(fd, shows)
            raise OSError(err, os.strerror(err))
        return real_fchmod(fd, mode)
    monkeypatch.setattr(os, "chmod", chmod)
    monkeypatch.setattr(os, "fchmod", fchmod)


def ignoring(monkeypatch, folder: Path):
    """chmod of anything in `folder` taken without being made, as a FAT drive takes it (a file stays as it was made)."""
    real_chmod, real_fchmod = os.chmod, os.fchmod

    def inside(target) -> bool:
        path = os.readlink(f"/proc/self/fd/{target}") if isinstance(target, int) else os.fspath(target)
        return path.startswith(f"{folder}{os.sep}")
    monkeypatch.setattr(os, "chmod", lambda t, mode, *a, **k: None if inside(t) else real_chmod(t, mode, *a, **k))
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: None if inside(fd) else real_fchmod(fd, mode))


@pytest.fixture
def umask_022():
    was = os.umask(0o022)
    yield
    os.umask(was)


@pytest.mark.parametrize("err", [errno.EOPNOTSUPP, errno.EPERM])
async def test_a_shared_app_is_saved_in_a_downloads_that_refuses_permissions(gthumb, tmp_path, monkeypatch, err):
    engine, _, _, _ = gthumb
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    refusing(monkeypatch, downloads, err=err)
    out = await engine.sharing.export_async("gthumb")
    saved = Path(out["path"])
    assert saved.parent == downloads and saved.stat().st_size == out["size"] > 0
    assert [p.name for p in downloads.iterdir()] == [saved.name]          # nothing half-written beside it


async def test_an_appimage_exported_to_a_gvfs_share_is_saved_and_runs_there(gthumb, tmp_path, monkeypatch, umask_022):
    """gvfs refuses the chmod but shows the file as 0700, and runs it: nothing to say."""
    engine, sb, _, _ = gthumb
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    refusing(monkeypatch, downloads, shows=0o700)
    out = await engine.app_manager.export_appimage_async("gthumb")
    saved = Path(out["path"])
    assert saved.read_bytes() == sb.appimage and folders.runnable(saved) and "note" not in out
    assert [p.name for p in downloads.iterdir()] == [saved.name]


@pytest.mark.parametrize("folder_does", ["refuse", "ignore"])
async def test_an_appimage_exported_where_no_program_can_run_is_saved_and_says_so(gthumb, tmp_path, monkeypatch,
                                                                                  umask_022, folder_does):
    """A FAT drive takes the chmod without making it: the AppImage is kept (0644), and the user told it has to be
    copied elsewhere to run."""
    engine, sb, _, _ = gthumb
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    (refusing if folder_does == "refuse" else ignoring)(monkeypatch, downloads)
    out = await engine.app_manager.export_appimage_async("gthumb")
    saved = Path(out["path"])
    assert saved.read_bytes() == sb.appimage and not folders.runnable(saved)
    assert out["note"] == appmanager.CANT_RUN_THERE and "copy it to a folder" in out["note"]
    assert [p.name for p in downloads.iterdir()] == [saved.name]


async def test_an_app_is_installed_in_a_gvfs_share_and_not_where_no_program_can_run(gthumb, tmp_path, monkeypatch,
                                                                                    umask_022):
    """An install there runs from there (gvfs) or isn't made, saying why: never a menu entry for an app that can't
    open."""
    engine, _, _, _ = gthumb
    share = tmp_path / "share"
    share.mkdir()
    engine.cfg.settings.install_dir = str(share)
    with pytest.MonkeyPatch.context() as mp:
        refusing(mp, share)                                            # a folder that runs nothing
        with pytest.raises(UserError, match="doesn't let a program run from it, so apps can't be installed there"):
            await engine.install_delivery_async("D1")
    assert list(share.iterdir()) == [] and apps.load("gthumb")["installed"] is None
    with pytest.MonkeyPatch.context() as mp:
        refusing(mp, share, shows=0o700)                               # gvfs: refused, and runs all the same
        meta = await engine.install_delivery_async("D1")
    assert Path(meta["installed_to"]).parent == share and folders.runnable(meta["installed_to"])


def test_an_appimage_delivery_isnt_installed_where_no_program_can_run(tmp_path, monkeypatch, umask_022):
    d = tmp_path / "D7"
    d.mkdir()
    (d / "Glass-Harbor.AppImage").write_bytes(b"\x7fELF glass harbor")
    meta = {"id": "D7", "kind": "appimage", "name": "Glass Harbor", "version": "1.0", "file": "Glass-Harbor.AppImage",
            "sha256": delivery.sha256_file(d / "Glass-Harbor.AppImage")}
    usb = tmp_path / "usb"
    usb.mkdir()
    ignoring(monkeypatch, usb)
    with pytest.raises(delivery.DeliveryError, match="doesn't let a program run from it"):
        delivery.install(d, meta, usb, home=tmp_path)
    assert list(usb.iterdir()) == []


def test_an_apps_source_is_installed_in_a_folder_that_refuses_permissions(tmp_path, monkeypatch):
    d = tmp_path / "D8"
    (d / "source" / "src").mkdir(parents=True)
    (d / "source" / "meson.build").write_text("project('glass-harbor')\n")
    (d / "source" / "src" / "tide.c").write_text("int main(void) { return 0; }\n")
    (d / "source" / "README").symlink_to("meson.build")
    meta = {"id": "D8", "kind": "source", "name": "Glass Harbor", "version": "1.0"}
    share = tmp_path / "share"
    share.mkdir()
    refusing(monkeypatch, share, shows=0o700)
    out = delivery.install(d, meta, share, home=tmp_path)
    dest = Path(out["installed_to"])
    assert (dest / "src" / "tide.c").read_text().startswith("int main") and os.readlink(dest / "README") == "meson.build"


def test_a_private_file_keeps_the_strict_rule_where_permissions_are_refused(tmp_path, monkeypatch):
    """Only what isn't private is left as the folder allows: a file that must be this user's alone and run (0700) is
    refused there, nothing of it left; one made 0600 from the start is written; any other error is raised."""
    share = tmp_path / "share"
    share.mkdir()
    with pytest.MonkeyPatch.context() as mp:
        refusing(mp, share)
        with pytest.raises(OSError) as e:
            config.write_private(share / "wrapper", "#!/bin/sh\n", mode=0o700)
        assert e.value.errno == errno.EOPNOTSUPP and list(share.iterdir()) == []
        config.write_private(share / "notes.json", "{}")                       # 0600 from the start: no chmod asked
        config.write_private(share / "entry.desktop", "[Desktop Entry]\n", mode=0o644)     # not private: kept
        assert sorted(p.name for p in share.iterdir()) == ["entry.desktop", "notes.json"]
    with pytest.MonkeyPatch.context() as mp:
        refusing(mp, share, err=errno.EIO)
        with pytest.raises(OSError) as e:
            folders.set_mode(share / "entry.desktop", 0o644)
        assert e.value.errno == errno.EIO
