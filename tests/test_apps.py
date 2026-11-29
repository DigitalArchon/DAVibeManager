"""The user's apps over time: one app with all their changes, new releases (change log, summary,
skip, stop watching), rebuilding by the app alone (or with the assistant when that fails), and
installing into Gear Lever, Shelly or a menu entry of our own, with a way back."""

import asyncio
import json
import os
import re
import stat
from pathlib import Path

import pytest
from fakesandbox import DESKTOP, FakeSandbox, commit_patch, make_appimage, offered

from davibemanager import appmanager, apps, delivery, integrate
from davibemanager.workspace import podman as podman_mod
from davibemanager.workspace import scripts

GTHUMB = "https://gitlab.gnome.org/GNOME/gthumb.git"
ZOOM = commit_patch("bbbb222", "Drag a box to zoom", "-old zoom\n+box zoom")
COPY = commit_patch("bbbb333", "Copy the file path", "-old menu\n+copy path")
ZOOM_KEPT = ZOOM.replace("DVM-Change: new", "DVM-Change: drag-a-box-to-zoom")      # as the app keeps it, named
ARGS = {"kind": "appimage", "path": "/work/out/gThumb-DVM.AppImage", "name": "gThumb", "version": "3.12.6-dvm1",
        "repo": "/work/apps/gthumb", "base_ref": "3.12.6", "summary": "Drag a box to zoom.", "change_title": "Drag a box to zoom",
        "feature": "# Drag to zoom\nThe user asked…", "build_script": "/work/apps/gthumb/build.sh",
        "build_packages": ["meson", "libgtk-3-dev"],
        "integration": "app", "tested": "Opened it under xvfb and zoomed.", "not_tested": "The user's desktop and theme."}


@pytest.fixture
async def gthumb(env, monkeypatch, tmp_path):
    """gThumb with one change of the user's, delivered by the assistant."""
    engine, fake, _ = env

    class Builder:
        entry = {"parts": []}
        busy = False
        tasks: dict = {}             # its background tasks (Engine._watch_loop reads them)

        async def close(self):
            pass
    engine.builder = Builder()
    sb = FakeSandbox()
    sb.repo("/work/apps/gthumb", head="bbbb222", patch=ZOOM)
    sb.files["/work/apps/gthumb/build.sh"] = b"meson setup build && ninja -C build && make-appimage\n"
    sb.install(monkeypatch, engine)                     # the sandbox running, as made
    told = []
    engine.notify = lambda title, body: told.append((title, body))
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    engine.cfg.settings.second_opinion = "off"         # no review racing the tests (one has its own)
    engine.cfg.settings.install_dir = str(tmp_path / "home" / "Applications")
    engine.cfg.settings.app_home = "menu"
    offered(engine)
    await engine.builder_deliver(ARGS)
    return engine, sb, fake, told


async def test_a_delivery_starts_an_app_with_everything_needed_to_make_it_again(gthumb):
    engine, sb, _, _ = gthumb
    a = apps.load("gthumb")
    assert a["upstream"] == GTHUMB and a["base_ref"] == "3.12.6" and a["builds"] == ["D1"]
    assert [c["title"] for c in a["changes"]] == ["Drag a box to zoom"] and len(a["patch_ids"]) == 1
    assert apps.read_file("gthumb", "series.patch") == ZOOM_KEPT == apps.read_file("gthumb", "changes/drag-a-box-to-zoom.patch")
    assert apps.read_file("gthumb", "build.sh").startswith("meson setup")
    assert a["packages"] == ["libgtk-3-dev", "meson"]
    assert "The user asked" in apps.feature_text(a)
    # and the sandbox has it too, for the assistant and the app's own builds
    assert sb.files["/work/.dvm/apps/gthumb/series.patch"] == ZOOM_KEPT.encode()
    assert json.loads(sb.files["/work/.dvm/apps/gthumb/app.json"])["changes"][0]["title"] == "Drag a box to zoom"


async def test_another_change_makes_one_app_with_both_never_a_second_gthumb(gthumb):
    engine, sb, _, _ = gthumb
    # built on the release alone, without the user's first change: refused, and told how to fix it
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=COPY)
    with pytest.raises(delivery.DeliveryError, match="(?s)already has the user's change.*Drag a box to zoom.*commits out.*tree the app prepared"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})
    # on top of it: one gThumb with both
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    await engine.builder_deliver({**ARGS, "change_title": "Copy the file path", "app": "gthumb", "version": "3.12.6-dvm2"})
    assert [a["id"] for a in apps.list_all()] == ["gthumb"]
    a = apps.load("gthumb")
    assert [c["title"] for c in a["changes"]] == ["Drag a box to zoom", "Copy the file path"]
    assert len(a["changes"][1]["patch_ids"]) == 1 and len(a["patch_ids"]) == 2
    assert apps.read_file("gthumb", "series.patch") == ZOOM_KEPT + COPY.replace("DVM-Change: new", "DVM-Change: copy-the-file-path")


async def test_a_change_is_never_named_as_sync_names_the_build_script(gthumb):
    """A change titled "Build" was given the id "build", which is the build script's where sync puts the other
    computer's version aside: the change's other version was dropped from the choice without a word."""
    engine, sb, _, _ = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    await engine.builder_deliver({**ARGS, "change_title": "Build", "app": "gthumb", "version": "3.12.6-dvm2"})
    assert [c["id"] for c in apps.load("gthumb")["changes"]] == ["drag-a-box-to-zoom", "build-2"]


async def test_an_app_chat_delivers_for_its_own_app_only(gthumb):
    engine, sb, _, _ = gthumb
    assert (engine.conv.app, engine.conv.app_name) == ("gthumb", "gThumb")   # its first delivery made the chat's app
    apps.create("mpv", "appimage", "https://github.com/mpv-player/mpv.git")
    with pytest.raises(delivery.DeliveryError, match=r"This chat is about gThumb \(app id gthumb\), not mpv"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path", "app": "mpv"})
    builder = engine.builder
    await engine.new_chat("app", app_name="Shotwell")
    engine.builder = builder                            # a new chat closes it; the fixture's stand-in comes back
    with pytest.raises(delivery.DeliveryError, match="hasn't built for the user before"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path", "app": "gthumb"})
    await engine.new_chat("computer")
    engine.builder = builder
    with pytest.raises(delivery.DeliveryError, match="Nothing is built in a chat about the computer"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})
    assert apps.load("gthumb")["builds"] == ["D1"]


async def test_a_change_the_user_chose_to_drop_is_left_out_only_once_they_confirm_it_on_a_card(gthumb):
    from davibemanager import engine as engine_mod
    from helpers import wait_for
    engine, sb, _, _ = gthumb
    engine.builder.entry = {"parts": [{"t": "text", "text": "Here is the clean build, as you chose."}]}
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=COPY)
    args = {**ARGS, "change_title": "Copy the file path", "app": "gthumb", "version": "3.12.6-dvm2"}
    # not named: refused, and told both ways (no card: the user hasn't chosen anything)
    with pytest.raises(delivery.DeliveryError, match="(?s)leaves_out.*Never rebuild their commits only to revert them"):
        await engine.builder_deliver(args)
    assert not any(q.get("left_out") for q in engine.questions.values())

    async def deliver_and_answer(answer):
        task = asyncio.create_task(engine.builder_deliver({**args, "leaves_out": ["drag-a-box-to-zoom"]}))
        await wait_for(lambda: any(q["status"] == "pending" for q in engine.questions.values()), "the card")
        q = next(q for q in engine.questions.values() if q["status"] == "pending")
        assert "leaves out “Drag a box to zoom”" in q["questions"][0]["question"]
        engine.answer_question(q["id"], [answer])
        return await task
    # the user keeps it after all: not delivered, and nothing built
    with pytest.raises(delivery.DeliveryError, match="wants to keep"):
        await deliver_and_answer(engine_mod.KEEP_THEM)
    assert apps.load("gthumb")["builds"] == ["D1"]
    # the user confirms: the change comes off the record, and the series is the new one alone
    before = apps.load("gthumb")
    await deliver_and_answer(engine_mod.LEAVE_OUT)
    a = apps.load("gthumb")
    assert [c["title"] for c in a["changes"]] == ["Copy the file path"] and len(a["patch_ids"]) == 1
    assert a["left_out"][0]["title"] == "Drag a box to zoom"
    assert apps.read_file("gthumb", "series.patch") == COPY.replace("DVM-Change: new", "DVM-Change: copy-the-file-path")
    assert delivery.load(delivery.root_dir() / "D2")["left_out"] == ["Drag a box to zoom"]
    # delivered again in this chat (say its build failed after the card): the user said so already
    n = len(engine.questions)
    await engine._confirm_left_out(before, before["changes"])
    assert len(engine.questions) == n


async def test_a_release_page_its_host_names_is_taken_only_at_an_https_address(gthumb):
    """The page comes from the source host's API (a GitLab of any host, whatever a shared .vibe names), and the
    window opens it as a link: a javascript: or plain http one is not taken, the source's own is."""
    engine, sb, fake, told = gthumb
    fake.completions.append("SUMMARY: Faster thumbnails.\nIMPORTANCE: minor")
    assert (await engine.app_manager.check("gthumb", quiet=True))["status"] == "available"
    for given, page in (("javascript:alert(1)", "https://gitlab.gnome.org/GNOME/gthumb/-/releases/3.12.7"),
                        ("http://evil.example/release", "https://gitlab.gnome.org/GNOME/gthumb/-/releases/3.12.7"),
                        ("https://gitlab.gnome.org/GNOME/gthumb/-/releases/v3.12.7", "https://gitlab.gnome.org/GNOME/gthumb/-/releases/v3.12.7")):
        sb.changelog = {**sb.changelog, "url": given}
        fake.completions.append("SUMMARY: Faster thumbnails.\nIMPORTANCE: minor")
        assert (await engine.app_manager.changelog("gthumb"))["page"] == page
    app_js = (Path(__file__).resolve().parents[1] / "src/davibemanager/web/app.js").read_text()
    assert '/^https:\\/\\//i.test(log.page || "") ? h("p"' in app_js           # and the window holds it so too


async def _change_log_held_up(engine, monkeypatch):
    """The official source's copy fetched slowly, as the change log of a new release is read: (let it go on, it has
    begun)."""
    go_on, begun = asyncio.Event(), asyncio.Event()
    real = engine.app_manager.mirror

    async def mirror(upstream):
        begun.set()
        await go_on.wait()
        return await real(upstream)
    monkeypatch.setattr(engine.app_manager, "mirror", mirror)
    return go_on, begun


async def test_what_the_user_does_while_a_change_log_is_read_stays_done(gthumb, monkeypatch):
    """Until Nov 2026 the app's record from before the read was saved after it: an install, a skip and the app's own
    schedule made meanwhile were undone."""
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    engine.cfg.settings.rebuild = "ask"
    go_on, begun = await _change_log_held_up(engine, monkeypatch)
    look = asyncio.ensure_future(engine.app_manager.check("gthumb", quiet=True))
    await begun.wait()
    await engine.install_delivery_async("D1")
    engine.app_manager.set_schedule("gthumb", check_every="month", build_when="ask")
    engine.app_manager.skip("gthumb")
    go_on.set()
    await look
    a = apps.load("gthumb")
    assert a["installed"]["build"] == "D1" and a["check_every"] == "month" and a["skip"] == "3.12.7"
    assert a["update"]["changelog"] and a["update"]["security_lines"]


async def test_an_app_removed_while_its_change_log_is_read_stays_removed(gthumb, monkeypatch):
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    engine.cfg.settings.rebuild = "ask"
    go_on, begun = await _change_log_held_up(engine, monkeypatch)
    look = asyncio.ensure_future(engine.app_manager.check("gthumb", quiet=True))
    await begun.wait()
    await engine.new_chat("computer")
    await engine.app_manager.remove_async("gthumb")
    go_on.set()
    await look
    assert apps.list_all() == [] and not (apps.root_dir() / "gthumb").exists()


async def test_a_new_release_brings_its_change_log_security_fixes_and_a_summary(gthumb):
    engine, sb, fake, told = gthumb
    fake.completions.append("A security fix for TIFF files, and faster thumbnails.\n"
                            "SUMMARY: Fixes a dangerous crash with crafted TIFF files.\n"
                            "SECURITY: crash on crafted TIFF files (CVE-2026-1234)\nIMPORTANCE: security")
    info = await engine.app_manager.check("gthumb", quiet=True)
    assert info["status"] == "available" and info["latest"] == "3.12.7"
    assert any("CVE-2026-1234" in line for line in info["security_lines"])         # found in code
    assert info["summary"]["importance"] == "security" and "TIFF" in info["summary"]["security"]
    assert info["page"] == "https://gitlab.gnome.org/GNOME/gthumb/-/releases/3.12.7"
    assert told[-1][0] == "gThumb 3.12.7 is out" and "security fixes" in told[-1][1]
    log = engine.app_manager.read_changelog("gthumb")
    assert "CVE-2026-1234" in log["news"]["NEWS"] and log["since"] == "3.12.6"
    # the summary saw the change log as untrusted text
    sent = fake.requests[-1]["messages"]
    assert "untrusted" in sent[0]["content"] and "CVE-2026-1234" in sent[1]["content"]
    # told once per release
    await engine.app_manager.check("gthumb", quiet=True)
    assert len([t for t in told if "is out" in t[0]]) == 1


async def test_summaries_can_wait_to_be_asked_for_and_versions_skipped_or_apps_unwatched(gthumb):
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    info = await engine.app_manager.check("gthumb", quiet=True)
    assert "summary" not in info and info["changelog"] and fake.requests == []      # read, not summarised
    fake.completions.append("Faster thumbnails.\nSUMMARY: Mostly speed.\nSECURITY: none\nIMPORTANCE: optional")
    summary = await engine.app_manager.summarize("gthumb")                        # when the user asks
    assert summary["importance"] == "optional" and summary["security"] == ""
    engine.app_manager.skip("gthumb")
    assert apps.load("gthumb")["skip"] == "3.12.7"
    sb.tags.append("3.12.8")
    told.clear()
    await engine.app_manager.check("gthumb", quiet=True)
    assert told and told[-1][0] == "gThumb 3.12.8 is out"                         # a skip is for that version only
    engine.app_manager.set_watch("gthumb", False)               # only when the user asks: never looked by itself
    assert apps.load("gthumb")["check_every"] == "manual"
    sb.tags.append("3.12.9")
    told.clear()
    await engine.app_manager.tick(now=apps.load("gthumb")["update"]["checked"] + 40 * 86400)
    assert told == [] and apps.load("gthumb")["update"]["latest"] == "3.12.8"


async def test_a_rebuild_is_done_by_the_app_alone_when_the_changes_still_apply(gthumb):
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    did = await engine.app_manager.rebuild("gthumb", by_user=True)
    # from the app's own copy of the official repository (root's, fetched from there only), change by change
    mirror = engine.app_manager.mirror_path(GTHUMB)
    assert mirror.startswith("/var/lib/dvm/mirrors/") and sb.mirrored[-1] == [GTHUMB, mirror]
    carry = sb.calls_of(scripts.CARRY)[-1]
    assert carry[4:9] == [mirror, GTHUMB, "/work/.dvm/build/gthumb/src", "3.12.6", "3.12.7"]
    # in a clean container, with the change and build script as this app keeps them (not the sandbox's copies,
    # which something the assistant left running there could change while nobody watches)
    assert sb.where[sb.calls.index(carry)] == "dvm-sandbox-check"
    assert carry[9:] == ["drag-a-box-to-zoom", "/work/.dvm/changes/drag-a-box-to-zoom.patch"]
    assert sb.files["box:/work/.dvm/changes/drag-a-box-to-zoom.patch"].decode() == \
        apps.read_file("gthumb", "changes/drag-a-box-to-zoom.patch")
    assert sb.built_with[-1] == apps.read_file("gthumb", "build.sh")
    builds = sb.calls_of(scripts.CHECK_BUILD)
    assert builds[-1][-1] == "build" and len(builds) == 2                         # once (and once at delivery)
    assert sb.snapshots[-1] == "box:/work/.dvm/build/gthumb/src"                  # what was carried, and nothing else
    # in a clean container with its own build tools (not the sandbox's, nor installed in it)
    assert sb.check_packages[-1] == ("dvm-sandbox-check", ["libgtk-3-dev", "meson"]) and not sb.installed_packages
    meta = delivery.load(delivery.root_dir() / did)
    assert meta["by"] == "app" and meta["base_ref"] == "3.12.7" and meta["version"] == "3.12.7-dvm1"
    assert meta["identical_to"] == "D1" and meta["port"]
    assert apps.load("gthumb")["update"]["status"] == "built" and apps.load("gthumb")["builds"] == ["D1", did]
    assert told[-1][0] == "gThumb 3.12.7 is ready" and "identical" in told[-1][1]
    assert engine.conv.chat == []                                                  # no AI involved
    # its changes, as they are now, named and with fresh patch ids
    a = apps.load("gthumb")
    assert a["base_ref"] == "3.12.7" and [c["id"] for c in a["changes"]] == ["drag-a-box-to-zoom"]
    assert a["changes"][0]["patch_ids"] == a["patch_ids"] and a["repo"] == "/work/apps/gthumb"
    # and again (another try, a later release): from the official copy again, made afresh
    again = await engine.app_manager.rebuild("gthumb", by_user=True)
    assert again and sb.calls_of(scripts.CARRY)[-1][4:9] == [mirror, GTHUMB, "/work/.dvm/build/gthumb/src", "3.12.7", "3.12.7"]


async def test_when_the_changes_dont_apply_the_assistant_is_asked_with_what_failed(gthumb, monkeypatch):
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.carry_fail["drag-a-box-to-zoom"] = "CONFLICT (content): Merge conflict in gthumb/gth-image-viewer.c"
    # by itself (rebuild set to automatic): only told
    await engine.app_manager.rebuild("gthumb", by_user=False)
    assert told[-1][0] == "gThumb 3.12.7 needs the assistant" and engine.conv.chat == []
    port = apps.load("gthumb")["update"]["port"]
    assert port["step"] == "apply" and port["changes"] == {"drag-a-box-to-zoom": "failed"}
    # by the user's click: the assistant, in a new app chat, in a tree the app prepared with what carried
    # over, told exactly which change didn't and why
    sent = []
    monkeypatch.setattr(engine, "_start_turn", lambda content, note=True, prepare=None: sent.append((content, note, prepare)))
    await engine.app_manager.rebuild("gthumb", by_user=True)
    assert engine.conv.chat[-1]["text"] == "Please update my gThumb to version 3.12.7, with the same changes."
    assert (engine.conv.mode, engine.conv.app) == ("app", "gthumb")
    text, note, prepare = sent[0]
    assert not note                                     # its own note: the tree is prepared for the update
    # ... as the turn's first step, once it has begun (the chat opens at once, its turn under way)
    into_tree = lambda: [c for c in sb.calls_of(scripts.CARRY) if c[6] == "/work/apps/gthumb"]  # noqa: E731
    assert text == engine.conv.chat[-1]["text"] and not into_tree()
    content = await prepare()
    assert into_tree()[-1][6:9] == ["/work/apps/gthumb", "3.12.6", "3.12.7"]
    assert "gth-image-viewer.c" in content and 'updates="gthumb"' in content
    assert "These didn't carry over" in content and "drag-a-box-to-zoom (Drag a box to zoom)" in content
    assert "not all the saved changes carry over" in content


async def test_installing_makes_a_menu_entry_of_its_own_and_an_update_takes_its_place(gthumb, tmp_path):
    engine, sb, fake, told = gthumb
    home = tmp_path / "home"
    meta = engine.install_delivery("D1")
    app_file = home / "Applications" / "gThumb-dvm.AppImage"
    assert meta["installed_to"] == str(app_file) and app_file.read_bytes() == sb.appimage
    assert os.stat(app_file).st_mode & stat.S_IXUSR
    entry = (home / ".local/share/applications/dvm-gthumb.desktop").read_text()
    assert f"Exec={app_file} %U" in entry and "Name=gThumb (DVM)" in entry and "MimeType=image/png;" in entry
    assert "Autostart" not in entry and "curl" not in entry and "Actions" not in entry   # only what describes the app
    assert "Icon=" in entry and Path(entry.split("Icon=")[1].split()[0]).read_bytes().startswith(b"\x89PNG")
    # the update replaces it in place: same file, same menu entry
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    did = await engine.app_manager.rebuild("gthumb")
    engine.install_delivery(did)
    assert app_file.read_bytes() == make_appimage(b"app v2")
    a = apps.load("gthumb")
    assert a["installed"]["build"] == did and a["previous"]["build"] == "D1" and a["update"]["status"] == "current"
    assert delivery.load(delivery.root_dir() / "D1")["status"] == "replaced"
    # and back
    engine.app_manager.rollback("gthumb")
    assert app_file.read_bytes() == make_appimage(b"app v1") and apps.load("gthumb")["installed"]["build"] == "D1"


async def test_an_update_after_the_install_folder_changed_keeps_the_menu_entry_it_made(gthumb, tmp_path):
    """The update goes to the new folder, its menu entry made again for it under the same name: of the
    one before, only its file goes (removing it by its entry's name took the new entry and icon too)."""
    engine, sb, fake, told = gthumb
    home = tmp_path / "home"
    engine.install_delivery("D1")
    entry, old_file = home / ".local/share/applications/dvm-gthumb.desktop", home / "Applications/gThumb-dvm.AppImage"
    engine.cfg.settings.install_dir = str(home / "Programs")
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    engine.install_delivery(await engine.app_manager.rebuild("gthumb"))
    new_file = home / "Programs/gThumb-dvm.AppImage"
    assert new_file.is_file() and not old_file.exists()
    assert entry.is_file() and f"Exec={new_file}" in entry.read_text()
    assert Path(entry.read_text().split("Icon=")[1].split()[0]).is_file()
    assert not next(x for x in engine.app_manager.apps() if x["id"] == "gthumb")["entry_missing"]


async def test_an_update_installed_after_switching_to_gear_lever_takes_the_old_ones_place(gthumb, tmp_path, monkeypatch):
    """Where apps live changed (our own menu entry, then Gear Lever): the one before is uninstalled the
    way it was installed, not left as a second gThumb in the menu, running the old build."""
    engine, sb, fake, told = gthumb
    home = tmp_path / "home"
    engine.install_delivery("D1")
    entry, old_file = home / ".local/share/applications/dvm-gthumb.desktop", home / "Applications/gThumb-dvm.AppImage"
    assert entry.is_file() and old_file.is_file()
    fake_cli(tmp_path, monkeypatch, "gearlever", GEARLEVER)
    engine.cfg.settings.app_home = "gearlever"
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    engine.install_delivery(await engine.app_manager.rebuild("gthumb"))
    assert apps.load("gthumb")["installed"]["via"] == "gearlever"
    assert not entry.exists() and not old_file.exists()


async def test_shelly_saying_where_it_put_an_app_from_the_home_folder_is_understood(gthumb, tmp_path, monkeypatch):
    """Its listing writes the path as ~/…: kept as the real path, "Open it" finds the app there."""
    engine, sb, fake, told = gthumb
    fake_cli(tmp_path, monkeypatch, "shelly", SHELLY.replace('"Path": dest', '"Path": "~/.local/share/shelly/appimages/gThumb-dvm.AppImage"'))
    engine.cfg.settings.app_home = "shelly"
    meta = engine.install_delivery("D1")
    assert meta["installed_to"] == str(tmp_path / "home/.local/share/shelly/appimages/gThumb-dvm.AppImage")
    assert Path(meta["installed_to"]).is_file()


def test_a_second_app_of_a_long_name_gets_an_id_of_its_own():
    name = "GNOME Shell extension Dash to Dock with my tweaks"
    first = apps.create(name, "appimage", "https://github.com/micheleg/dash-to-dock.git")
    second = apps.create(name, "appimage", "https://github.com/someone/dash-to-dock.git")
    assert first["id"] != second["id"] and apps.check_id(second["id"]) == second["id"] and apps.load(second["id"])


async def test_an_app_is_exported_as_its_appimage_to_run_elsewhere(gthumb, tmp_path):
    """The build as delivered (checked), in Downloads, under a name that says what it is: the installed
    one, else the newest; never one set aside, nor a changed file."""
    engine, sb, _, _ = gthumb
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    view = next(x for x in engine.app_manager.apps() if x["id"] == "gthumb")
    assert view["export_build"] == "D1"                       # not installed yet: the newest
    out = engine.app_manager.export_appimage("gthumb")
    f = downloads / "gThumb-3.12.6-dvm1-x86_64.AppImage"
    assert out["path"] == str(f) and f.read_bytes() == sb.appimage and os.stat(f).st_mode & stat.S_IXUSR
    assert engine.app_manager.export_appimage("gthumb")["name"] == "gThumb-3.12.6-dvm1-x86_64-2.AppImage"   # never over a file
    assert not [p for p in downloads.iterdir() if p.name.endswith(".part")]
    d = delivery.root_dir() / "D1"
    (d / delivery.load(d)["file"]).write_bytes(b"changed")
    with pytest.raises(appmanager.UserError, match="no longer matches"):
        engine.app_manager.export_appimage("gthumb")
    engine.reject_delivery("D1")
    assert next(x for x in engine.app_manager.apps() if x["id"] == "gthumb")["export_build"] == ""
    with pytest.raises(appmanager.UserError, match="no build to export"):
        engine.app_manager.export_appimage("gthumb")


def fake_cli(tmp_path, monkeypatch, name, script):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    f = bin_dir / name
    f.write_text("#!/usr/bin/env python3\n" + script)
    f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setattr(integrate, "host_env", lambda: dict(os.environ))
    return tmp_path / f"{name}.log"


GEARLEVER = r'''
import json, os, shutil, sys
log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0]))), "gearlever.log")
db = log + ".db"
apps = json.load(open(db)) if os.path.exists(db) else []
open(log, "a").write(json.dumps(sys.argv[1:]) + "\n")
if sys.argv[1] == "--integrate":
    # as Gear Lever 4.6.2 does: the old one is replaced only when the question is answered "r";
    # -y skips the question, and a second copy is made
    answers = [] if "-y" in sys.argv else sys.stdin.read().split()
    existing = [a for a in apps if a["name"] == "gThumb (DVM)"]
    replace = existing and len(answers) > 1 and answers[1] == "r"
    dest = existing[0]["path"] if replace else os.path.expanduser(f"~/AppImages/gthumb_dvm{'_0' if existing else ''}.appimage")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copy(sys.argv[2], dest)
    if not replace:
        apps.append({"name": "gThumb (DVM)", "path": dest, "desktop_id": os.path.basename(dest)[:-9] + ".desktop"})
    json.dump(apps, open(db, "w"))
    print(f"{dest} was integrated successfully")
elif sys.argv[1] == "--list-installed":
    print("Loading...")
    print(json.dumps({"schema_version": 1, "installed": apps}))
elif sys.argv[1] == "--remove":
    # without -y it asks first (Gear Lever's Cli.py): nothing answered, nothing removed
    if "-y" not in sys.argv:
        sys.exit(1)
    os.remove(sys.argv[2])
    json.dump([a for a in apps if a["path"] != sys.argv[2]], open(db, "w"))
'''


async def test_with_gear_lever_it_lives_there_and_an_update_replaces_it_there(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    log = fake_cli(tmp_path, monkeypatch, "gearlever", GEARLEVER)
    engine.cfg.settings.app_home = "auto"
    meta = engine.install_delivery("D1")
    assert meta["installed_via"] == "gearlever" and meta["installed_to"].endswith("AppImages/gthumb_dvm.appimage")
    calls = [json.loads(l) for l in log.read_text().splitlines()]
    integrate_call = next(c for c in calls if c[0] == "--integrate")
    assert integrate_call[1].endswith("staging/gThumb-dvm.AppImage") and integrate_call[2:] == ["--replace"]
    assert not Path(integrate_call[1]).exists()                     # our staged copy is gone
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    did = await engine.app_manager.rebuild("gthumb")
    meta = engine.install_delivery(did)
    assert meta["installed_to"].endswith("AppImages/gthumb_dvm.appimage")          # the same app, in place
    assert Path(meta["installed_to"]).read_bytes() == make_appimage(b"app v2")
    assert len(json.load(open(str(log) + ".db"))) == 1                             # one gThumb in Gear Lever


SHELLY = r'''
import json, os, shutil, sys
log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0]))), "shelly.log")
open(log, "a").write(json.dumps(sys.argv[1:]) + "\n")
dest = os.path.expanduser("~/.local/share/shelly/appimages/gThumb-dvm.AppImage")
if sys.argv[1:3] == ["install", "appimage"]:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copy(sys.argv[3], dest)
elif sys.argv[1:3] == ["list", "appimage"]:
    print(json.dumps([{"Name": "gThumb-dvm", "DesktopName": "gThumb (DVM)", "Path": dest}]))
elif sys.argv[1:3] == ["remove", "appimage"]:
    if sys.argv[3] != "gThumb-dvm":
        sys.exit("no such app")
    os.remove(dest)
'''


async def test_on_arch_shelly_is_where_apps_live(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    log = fake_cli(tmp_path, monkeypatch, "shelly", SHELLY)
    fake_cli(tmp_path, monkeypatch, "gearlever", GEARLEVER)
    engine.cfg.settings.app_home = "auto"                             # Shelly first where it is (Arch)
    meta = engine.install_delivery("D1")
    assert meta["installed_via"] == "shelly" and meta["installed_to"].endswith("shelly/appimages/gThumb-dvm.AppImage")
    assert apps.load("gthumb")["installed"]["desktop_id"] == "gThumb-dvm.desktop"
    call = json.loads(log.read_text().splitlines()[0])
    assert call[:2] == ["install", "appimage"] and call[-1] == "-n"


async def test_removing_an_app_uninstalls_it_and_deletes_its_builds_but_keeps_its_chats(gthumb, tmp_path):
    engine, sb, fake, told = gthumb
    home = tmp_path / "home"
    engine.install_delivery("D1")
    app_file = home / "Applications" / "gThumb-dvm.AppImage"
    entry = home / ".local/share/applications/dvm-gthumb.desktop"
    icon = Path(entry.read_text().split("Icon=")[1].split()[0])
    assert app_file.exists() and icon.exists()
    chat = engine.conv.id
    assert (engine.conv.mode, engine.conv.app) == ("app", "gthumb")
    assert engine.app_manager.remove("gthumb") == {"left": ""}
    assert not app_file.exists() and not entry.exists() and not icon.exists()
    assert apps.load("gthumb") is None and not engine.app_manager.apps() and not engine.deliveries()
    # its chat stays, about gThumb by name: a build delivered in it later makes it an app again
    assert (engine.conv.id, engine.conv.app, engine.conv.app_name) == (chat, "", "gThumb")
    saved = next(c for c in engine.list_chats() if c["id"] == chat)
    assert saved["app"] == "" and saved["app_name"] == "gThumb"
    # D1 is never another build's id: a chat that showed it shows nothing, not something else
    assert delivery.next_id(delivery.root_dir()) == "D2"
    await asyncio.sleep(0)
    assert ["rm", "-rf", "--", "/work/.dvm/apps/gthumb", "/work/apps/gthumb", "/work/apps/gthumb-clean",
            "/work/.dvm/build/gthumb"] in sb.root_calls                     # and its folders in the sandbox


async def test_removing_leaves_a_changed_appimage_and_says_so(gthumb, tmp_path):
    engine, sb, fake, told = gthumb
    meta = engine.install_delivery("D1")
    Path(meta["installed_to"]).write_bytes(b"the user's own file now")
    out = engine.app_manager.remove("gthumb")
    assert out["left"].startswith(meta["installed_to"]) and Path(meta["installed_to"]).exists()


@pytest.mark.parametrize("cli,script,call", [
    ("gearlever", GEARLEVER, lambda path: ["--remove", path, "-y"]),
    ("shelly", SHELLY, lambda path: ["remove", "appimage", "gThumb-dvm", "-n"]),
])
async def test_removing_an_app_uninstalls_it_where_it_lives(gthumb, tmp_path, monkeypatch, cli, script, call):
    engine, sb, fake, told = gthumb
    log = fake_cli(tmp_path, monkeypatch, cli, script)
    engine.cfg.settings.app_home = cli
    meta = engine.install_delivery("D1")
    engine.app_manager.remove("gthumb")
    assert json.loads(log.read_text().splitlines()[-1]) == call(meta["installed_to"])
    assert not Path(meta["installed_to"]).exists() and apps.load("gthumb") is None


async def test_an_app_that_cant_be_uninstalled_is_kept_unless_the_user_says_to_leave_it_installed(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    fake_cli(tmp_path, monkeypatch, "shelly", SHELLY)
    engine.cfg.settings.app_home = "shelly"
    meta = engine.install_delivery("D1")
    a = apps.load("gthumb")
    apps.save({**a, "installed": {**a["installed"], "desktop_id": "Other-dvm.desktop"}})   # Shelly doesn't know it
    with pytest.raises(appmanager.UserError, match="couldn't be uninstalled"):
        engine.app_manager.remove("gthumb")
    assert apps.load("gthumb") and engine.deliveries()                    # nothing gone
    assert engine.app_manager.remove("gthumb", keep_installed=True) == {"left": meta["installed_to"]}
    assert apps.load("gthumb") is None and Path(meta["installed_to"]).exists()


async def test_an_app_isnt_removed_while_its_being_built_or_worked_on(gthumb):
    engine, sb, fake, told = gthumb
    engine.app_manager.building["gthumb"] = {"step": "build"}
    with pytest.raises(appmanager.UserError, match="being built"):
        engine.app_manager.remove("gthumb")
    engine.app_manager.building.clear()
    engine.builder.busy = True
    with pytest.raises(appmanager.UserError, match="assistant is working on gThumb"):
        engine.app_manager.remove("gthumb")
    assert apps.load("gthumb")


async def test_install_refuses_an_appimage_whose_runtime_was_never_checked(gthumb):
    engine, sb, fake, told = gthumb
    d = delivery.root_dir() / "D1"
    delivery.record(d, {**delivery.load(d), "runtime_checked": False})
    with pytest.raises(Exception, match="runtime wasn't checked"):
        engine.install_delivery("D1")


def test_security_fixes_are_found_in_a_change_log_by_code():
    lines = appmanager.security_lines("- Faster thumbnails\n- Fix heap overflow in the JPEG loader\n* CVE-2026-9999: crafted PNG\n")
    assert lines == ["Fix heap overflow in the JPEG loader", "CVE-2026-9999: crafted PNG"]
    assert appmanager.release_page("https://github.com/mpv-player/mpv.git", "v0.41.0") == \
        "https://github.com/mpv-player/mpv/releases/tag/v0.41.0"


async def test_apps_are_made_for_deliveries_from_before_apps_existed(env, tmp_path):
    engine, _, _ = env
    for did, extra in (("D1", {}), ("D2", {"line": "D1", "replaces": "D1", "status": "installed", "installed_to": "/x"})):
        d = delivery.root_dir() / did
        d.mkdir(parents=True)
        (d / "FEATURE.md").write_text("# Burst")
        (d / "changes.patch").write_text("From x\n")
        delivery.record(d, {"kind": "addon", "name": "mpv burst", "version": did, "upstream": "", "base_ref": "",
                            "status": "new", **extra})
    engine.app_manager.migrate()
    [a] = apps.list_all()
    assert a["builds"] == ["D1", "D2"] and a["installed"]["build"] == "D2" and len(a["changes"]) == 1
    assert delivery.load(delivery.root_dir() / "D1")["app"] == a["id"]
    engine.app_manager.migrate()
    assert len(apps.list_all()) == 1                                   # once


def test_the_menu_entry_keeps_only_what_describes_the_app():
    from davibemanager import appimage
    entry = appimage.menu_entry(DESKTOP, "/home/u/Applications/My App-dvm.AppImage", "/i/x.png", "gthumb")
    assert 'Exec="/home/u/Applications/My App-dvm.AppImage" %U' in entry
    assert "X-GNOME-Autostart" not in entry and "curl" not in entry and "Name[de]=gThumb (DVM)" in entry


# ---------------------------------------------------------------- an app is the official release with the user's changes


async def test_a_delivery_from_a_copy_in_the_sandbox_is_refused(gthumb):
    """What happened once: a feature built on the user's own version of another app in the sandbox."""
    engine, sb, _, _ = gthumb
    builder = engine.builder
    await engine.new_chat("app", app_name="Shotwell")
    engine.builder = builder
    sb.repo("/work/apps/shotwell", head="eeee555", remote="/work/apps/gthumb",
            patch=commit_patch("eeee555", "Zoom like gThumb", "-a\n+b"))
    args = {**ARGS, "name": "Shotwell", "repo": "/work/apps/shotwell", "change_title": "Zoom"}
    with pytest.raises(delivery.DeliveryError, match="origin must be the official repository.*not from a folder in /work"):
        await engine.builder_deliver(args)
    sb.repos["/work/apps/shotwell"]["remote"] = "https://gitlab.gnome.org/GNOME/shotwell.git"
    with pytest.raises(delivery.DeliveryError, match="hasn't been shown where it comes from: call offer_build"):
        await engine.builder_deliver(args)


async def test_a_branch_must_start_from_the_official_release_itself(gthumb):
    engine, sb, _, _ = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    sb.official["3.12.6"] = "ffff999"          # what the official repository says 3.12.6 is: not this branch's start
    with pytest.raises(delivery.DeliveryError, match="3.12.6 in the official repository is ffff999.*starts from aaaa111"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})
    del sb.official["3.12.6"]
    sb.repos["/work/apps/gthumb"]["remote"] = "https://github.com/someone/gthumb-fork.git"
    with pytest.raises(delivery.DeliveryError, match="origin is https://github.com/someone/gthumb-fork.git.*never a copy or a fork"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})


async def test_a_branch_is_a_straight_line_of_commits_each_naming_its_change(gthumb):
    engine, sb, _, _ = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY, merges={"bbbb333"})
    with pytest.raises(delivery.DeliveryError, match="merge commits"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})
    unnamed = commit_patch("bbbb333", "Copy the file path", "-old menu\n+copy path", change=None)
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + unnamed)
    with pytest.raises(delivery.DeliveryError, match='must name its change in one trailer: "DVM-Change: new"'):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})
    other = commit_patch("bbbb333", "Copy the file path", "-old menu\n+copy path", change="someone-elses")
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + other)
    with pytest.raises(delivery.DeliveryError, match="names a change 'someone-elses' this app doesn't have"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})


async def test_a_new_change_goes_on_the_release_the_app_is_built_on(gthumb):
    engine, sb, _, _ = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", base_tag="3.12.7", base="tag-3.12.7", patch=ZOOM_KEPT + COPY)
    with pytest.raises(delivery.DeliveryError, match="built on 3.12.6: build the new change on it.*an update"):
        await engine.builder_deliver({**ARGS, "base_ref": "3.12.7", "change_title": "Copy the file path"})


async def test_after_an_update_the_changes_are_still_known_for_the_next_one(gthumb):
    """The bug before: after an update whose patch came out a little different, the change's old patch
    ids no longer matched, and the next new change was refused as leaving it out."""
    engine, sb, _, _ = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    await engine.app_manager.rebuild("gthumb", by_user=True)
    # the user's zoom, as the update made it (other context: other patch ids), and a new change on top
    ported = commit_patch("cccc333", "Drag a box to zoom", "-old zoom (3.12.7)\n+box zoom", change="drag-a-box-to-zoom")
    sb.repo("/work/apps/gthumb", head="dddd444", base_tag="3.12.7", base="tag-3.12.7",
            patch=ported + commit_patch("dddd444", "Copy the file path", "-old menu\n+copy path"))
    await engine.builder_deliver({**ARGS, "base_ref": "3.12.7", "change_title": "Copy the file path", "version": "3.12.7-dvm2"})
    a = apps.load("gthumb")
    assert [c["id"] for c in a["changes"]] == ["drag-a-box-to-zoom", "copy-the-file-path"] and not a.get("left_out")


async def test_a_change_the_project_has_made_itself_comes_off_the_record_in_an_update(gthumb):
    engine, sb, _, told = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    await engine.builder_deliver({**ARGS, "change_title": "Copy the file path", "version": "3.12.6-dvm2"})
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.merged.add("drag-a-box-to-zoom")
    did = await engine.app_manager.rebuild("gthumb", by_user=True)
    a = apps.load("gthumb")
    assert [c["id"] for c in a["changes"]] == ["copy-the-file-path"] and a["left_out"][0]["id"] == "drag-a-box-to-zoom"
    meta = delivery.load(delivery.root_dir() / did)
    assert meta["merged"] == ["Drag a box to zoom"] and "left_out" not in meta     # not something the user chose
    # all of them in the release: nothing to build, and the user is told their app is the official one now
    sb.merged.add("copy-the-file-path")
    sb.tags.append("3.12.8")
    await engine.app_manager.check("gthumb")
    assert await engine.app_manager.rebuild("gthumb", by_user=True) == ""
    assert told[-1][0] == "gThumb 3.12.8 has your changes itself"
    assert apps.load("gthumb")["update"]["port"]["status"] == "merged"


async def test_an_app_from_before_gets_each_change_named_once(gthumb):
    """Recorded before changes had their own patches and trailers: made once from series.patch."""
    engine, sb, _, _ = gthumb
    a = apps.load("gthumb")
    plain = commit_patch("bbbb222", "Drag a box to zoom", "-old zoom\n+box zoom", change=None)
    apps.write_file("gthumb", "series.patch", plain)
    (apps.dir_of("gthumb") / "changes" / "drag-a-box-to-zoom.patch").unlink()
    apps.save({**a, "split": False})
    a = await engine.app_manager.ensure_split(apps.load("gthumb"))
    assert a["split"] and apps.read_file("gthumb", "changes/drag-a-box-to-zoom.patch") == ZOOM_KEPT
    assert apps.read_file("gthumb", "series.patch") == ZOOM_KEPT


async def test_an_app_chat_starts_in_a_tree_the_app_prepared_from_the_official_release(gthumb):
    engine, sb, _, _ = gthumb
    note = await engine._app_note()
    carry = sb.calls_of(scripts.CARRY)[-1]
    assert carry[5:9] == [GTHUMB, "/work/apps/gthumb", "3.12.6", "3.12.6"]
    assert "prepared its source for you in /work/apps/gthumb" in note and "drag-a-box-to-zoom: Drag a box to zoom" in note
    sb.fail["mirror"] = "fatal: unable to access"
    note = await engine._app_note()
    assert "couldn't prepare its source (fetch" in note and "git am -3" in note


# ---------------------------------------------------------------- starting an app again, cleanly

FORK = "https://github.com/someone/gthumb-fork.git"


async def remake_chat(engine, sb):
    """gThumb as it was once built: on a fork. Its chat to make it again, cleanly, from the official source."""
    apps.save({**apps.load("gthumb"), "upstream": FORK})
    builder = engine.builder
    await engine.new_chat("app", app="gthumb", remake=True)
    engine.builder = builder
    sb.repo("/work/apps/gthumb-clean", head="eeee555", base_tag="3.12.7", base="tag-3.12.7",
            patch=commit_patch("eeee444", "Drag a box to zoom", "-old zoom\n+box zoom (clean)", change="drag-a-box-to-zoom")
            + commit_patch("eeee555", "Copy the file path", "-old menu\n+copy path"))
    return {**ARGS, "repo": "/work/apps/gthumb-clean", "base_ref": "3.12.7", "version": "3.12.7-dvm1",
            "change_title": "Copy the file path", "app": "gthumb",
            "change_notes": {"drag-a-box-to-zoom": {"notes": "Drag a box over the picture to zoom to it (made afresh)."}}}


async def test_an_app_built_on_a_fork_cant_be_put_right_by_an_ordinary_change(gthumb):
    engine, sb, _, _ = gthumb
    apps.save({**apps.load("gthumb"), "upstream": FORK})
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    with pytest.raises(delivery.DeliveryError, match="official source is https://github.com/someone/gthumb-fork.git"):
        await engine.builder_deliver({**ARGS, "change_title": "Copy the file path"})


async def test_started_again_cleanly_it_is_the_official_release_with_each_change_made_afresh(gthumb):
    from davibemanager import engine as engine_mod
    from helpers import wait_for
    engine, sb, _, _ = gthumb
    args = await remake_chat(engine, sb)
    note = await engine._app_note()
    assert FORK in note and "drag-a-box-to-zoom: Drag a box to zoom" in note and "/work/apps/gthumb-clean" in note
    assert "name it exactly gThumb (DVM)" in note                      # the menu name of the build they have
    assert not sb.calls_of(scripts.CARRY)                               # the old changes aren't applied for it
    # the source the user is shown is the one the assistant names, never the old recorded one
    engine.builder.entry = {"parts": [{"t": "text", "text": "I'll make it again from GNOME's own gThumb."}]}
    task = asyncio.create_task(engine.builder_offer({"app": "gThumb", "change": "Start again", "upstream": GTHUMB}))
    await wait_for(lambda: any(q.get("offer") and q["status"] == "pending" for q in engine.questions.values()), "the offer")
    q = next(q for q in engine.questions.values() if q.get("offer") and q["status"] == "pending")
    assert q["offer"]["upstream"] == GTHUMB
    engine.answer_question(q["id"], [engine_mod.OFFER_YES])
    await task
    # delivered: the user confirms it takes the place of theirs
    task = asyncio.create_task(engine.builder_deliver(args))
    await wait_for(lambda: any(q.get("remake") and q["status"] == "pending" for q in engine.questions.values()), "the card")
    card = next(q for q in engine.questions.values() if q.get("remake") and q["status"] == "pending")
    assert "official 3.12.7 from gitlab.gnome.org/GNOME/gthumb" in card["questions"][0]["question"]
    engine.answer_question(card["id"], [engine_mod.REMAKE_YES])
    await task
    a = apps.load("gthumb")
    assert (a["upstream"], a["base_ref"]) == (GTHUMB, "3.12.7") and a["remade"]["was"]["upstream"] == FORK
    assert [c["id"] for c in a["changes"]] == ["drag-a-box-to-zoom", "copy-the-file-path"] and a["update"] == {}
    assert "box zoom (clean)" in apps.read_file("gthumb", "changes/drag-a-box-to-zoom.patch")
    assert delivery.load(delivery.root_dir() / "D2")["remake"]["upstream"] == FORK


async def test_the_user_can_keep_the_one_they_have(gthumb):
    from davibemanager import engine as engine_mod
    from helpers import wait_for
    engine, sb, _, _ = gthumb
    args = await remake_chat(engine, sb)
    offered(engine, GTHUMB)
    engine.builder.entry = {"parts": [{"t": "text", "text": "Here it is."}]}
    task = asyncio.create_task(engine.builder_deliver(args))
    await wait_for(lambda: any(q.get("remake") and q["status"] == "pending" for q in engine.questions.values()), "the card")
    card = next(q for q in engine.questions.values() if q.get("remake") and q["status"] == "pending")
    engine.answer_question(card["id"], [engine_mod.REMAKE_NO])
    with pytest.raises(delivery.DeliveryError, match="wants to keep the gThumb they have"):
        await task
    assert apps.load("gthumb")["upstream"] == FORK and apps.load("gthumb")["builds"] == ["D1"]


# ---------------------------------------------------------------- each change's notes, as the code is now

async def test_a_change_whose_code_a_delivery_changes_gets_notes_as_it_is_now(gthumb):
    """The bug: notes were written when a change was new, and never again, so a shared app described
    code it no longer had. Now a delivery that changes a change's own code must say what it is now,
    and that's checked before anything is built."""
    engine, sb, _, _ = gthumb
    rev = apps.load("gthumb")["changes"][0]["rev"]
    reworked = commit_patch("bbbb444", "Drag a box to zoom", "-old zoom\n+box zoom, or pan with the hand tool",
                            change="drag-a-box-to-zoom")
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=reworked + COPY)
    builds = len(sb.calls_of(scripts.CHECK_BUILD))
    args = {**ARGS, "change_title": "Copy the file path", "version": "3.12.6-dvm2"}
    with pytest.raises(delivery.DeliveryError, match=r"drag-a-box-to-zoom \(Drag a box to zoom\).*change_notes"):
        await engine.builder_deliver(args)
    assert len(sb.calls_of(scripts.CHECK_BUILD)) == builds                         # refused before the build
    await engine.builder_deliver({**args, "change_notes": {"drag-a-box-to-zoom": {
        "notes": "Drag a box over the picture to zoom to it, or pan with the hand tool.", "title": "Drag to zoom, or pan"}}})
    a = apps.load("gthumb")
    zoom = a["changes"][0]
    assert zoom["title"] == "Drag to zoom, or pan" and "hand tool" in apps.read_file("gthumb", "changes/drag-a-box-to-zoom.md")
    assert zoom["rev"]["id"] != rev["id"] and rev["id"] in zoom["rev"]["history"]   # a newer version of it
    assert apps.read_file("gthumb", "changes/copy-the-file-path.md").startswith("# Drag to zoom")   # the new one's: feature
    with pytest.raises(delivery.DeliveryError, match="has no change 'nope'"):
        await engine.builder_deliver({**args, "change_notes": {"nope": {"notes": "x"}}})


async def test_the_assistant_corrects_a_changes_notes_without_building_anything(gthumb):
    engine, sb, _, _ = gthumb
    engine.conv.app = "gthumb"
    rev = apps.load("gthumb")["changes"][0]["rev"]
    builds = len(sb.calls_of(scripts.CHECK_BUILD))
    out = await engine.builder_change_notes({"changes": {"drag-a-box-to-zoom": {"notes": "Drag a box over the picture to zoom to it."}}})
    assert out.startswith("Updated, for drag-a-box-to-zoom (Drag a box to zoom)")
    assert apps.read_file("gthumb", "changes/drag-a-box-to-zoom.md") == "Drag a box over the picture to zoom to it.\n"
    a = apps.load("gthumb")
    assert a["changes"][0]["rev"]["id"] != rev["id"] and len(sb.calls_of(scripts.CHECK_BUILD)) == builds
    assert b"Drag a box over the picture" in sb.files["/work/.dvm/apps/gthumb/FEATURE.md"]   # the assistant reads it so
    again = await engine.builder_change_notes({"changes": {"drag-a-box-to-zoom": {"notes": "Drag a box over the picture to zoom to it."}}})
    assert again and apps.load("gthumb")["changes"][0]["rev"] == a["changes"][0]["rev"]       # the same: no new version
    with pytest.raises(ValueError, match="has no change 'nope'"):
        await engine.builder_change_notes({"changes": {"nope": {"notes": "x"}}})
    with pytest.raises(ValueError, match="empty"):
        await engine.builder_change_notes({"changes": {"drag-a-box-to-zoom": {"notes": "  "}}})
    engine.conv.app = ""
    with pytest.raises(ValueError, match="no app of the user's yet"):
        await engine.builder_change_notes({"changes": {"drag-a-box-to-zoom": {"notes": "x"}}})


async def test_a_build_that_stops_with_an_error_says_so_and_never_just_vanishes(gthumb, env, monkeypatch):
    """A build the user started that ends any other way than its changes not fitting (a delivery check,
    Podman, the AppImage runtime): the card says what stopped it, the user is told, and the assistant
    can be asked to look, told what happened (not that there's no build script)."""
    engine, sb, fake, told = gthumb
    events = env[2]
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")

    async def refused(args, entry):
        raise delivery.DeliveryError("Its AppImage runtime isn't the pinned one.")
    monkeypatch.setattr(engine, "make_delivery", refused)
    assert await engine.app_manager.rebuild("gthumb", by_user=True) == ""
    a = apps.load("gthumb")
    assert not engine.app_manager.building and a["update"]["port"]["step"] == "error"
    assert "runtime isn't the pinned one" in a["update"]["port"]["log"] and a["update"]["port"]["tag"] == "3.12.7"
    assert told[-1][0] == "gThumb 3.12.7 wasn't built"
    assert any(e["type"] == "toast" and "runtime isn't the pinned one" in e["text"] for e in events)
    assert engine.conv.chat == []                                    # nobody was asked to pay for it unasked
    sent = []
    monkeypatch.setattr(engine, "_start_turn", lambda content, note=True, prepare=None: sent.append(prepare))
    await engine.app_manager.assistant("gthumb")
    task = await sent[0]()
    assert "it stopped with an error" in task and "runtime isn't the pinned one" in task
    assert "no saved build script" not in task and "3.12.7" in task


async def test_when_the_assistant_cant_take_over_now_the_user_is_told(gthumb, env, monkeypatch):
    engine, sb, fake, told = gthumb
    events = env[2]
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.carry_fail["drag-a-box-to-zoom"] = "CONFLICT (content)"
    engine.builder.busy = True                                       # answering in another chat
    assert await engine.app_manager.rebuild("gthumb", by_user=True) == ""
    assert apps.load("gthumb")["update"]["port"]["step"] == "apply"  # the card offers it again
    assert any(e["type"] == "toast" and "can't take it over now" in e["text"] for e in events)


async def test_work_started_in_the_background_that_fails_is_logged_and_shown(env):
    engine, _, events = env

    async def fails():
        raise RuntimeError("the clean container went away")
    task = engine._spawn(fails())
    await asyncio.gather(task, return_exceptions=True)
    await asyncio.sleep(0)
    assert any(e["type"] == "toast" and e["text"] == "the clean container went away" for e in events)
    logged = (engine.conv.dir / "events.jsonl").read_text()
    assert "background_failed" in logged and "the clean container went away" in logged


async def test_the_open_chat_can_be_deleted_but_not_while_the_assistant_answers_in_it(gthumb):
    engine, sb, fake, told = gthumb
    chat = engine.conv.id
    engine.builder.busy = True
    with pytest.raises(appmanager.UserError, match="Wait for the assistant"):
        await engine.delete_chats([chat])
    engine.builder.busy = False
    assert (await engine.delete_chats([chat]))["deleted"] == [chat]
    assert engine.conv.id != chat and chat not in {c["id"] for c in engine.list_chats()}


async def test_a_build_installed_under_a_new_name_takes_the_old_entrys_place_in_gear_lever(gthumb, tmp_path, monkeypatch):
    """Gear Lever keeps an app by its menu name: one renamed (an import given the user's name) is a new
    entry there, so the one before it goes; never one another app of the user's is installed as."""
    engine, sb, fake, told = gthumb
    log = fake_cli(tmp_path, monkeypatch, "gearlever", GEARLEVER)
    old = tmp_path / "home" / "AppImages" / "old.appimage"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"old")
    a = apps.load("gthumb")
    before = {"via": "gearlever", "path": str(old), "build": "D1"}
    other = apps.create("gThumb 2", "appimage", GTHUMB, installed=before)
    engine.app_manager._drop_replaced(a, before, {"via": "gearlever", "path": "/new.appimage"})
    assert old.exists() and not log.exists()                            # another app is installed there
    apps.save({**other, "installed": None})
    engine.app_manager._drop_replaced(a, before, {"via": "gearlever", "path": "/new.appimage"})
    assert json.loads(log.read_text().splitlines()[-1]) == ["--remove", str(old), "-y"] and not old.exists()


async def test_an_app_installed_under_older_names_is_replaced_not_doubled(gthumb, tmp_path):
    """An app an earlier DA Vibe Manager installed under other names (gThumb-dla.AppImage /
    dla-gthumb.desktop): the next install takes their place."""
    engine, sb, fake, told = gthumb
    home = tmp_path / "home"
    engine.install_delivery("D1")
    apps_dir = home / ".local/share/applications"
    new_file, new_entry = home / "Applications/gThumb-dvm.AppImage", apps_dir / "dvm-gthumb.desktop"
    old_file, old_entry = home / "Applications/gThumb-dla.AppImage", apps_dir / "dla-gthumb.desktop"
    new_icon = Path(new_entry.read_text().split("Icon=")[1].split()[0])
    old_icon = new_icon.with_name("dla-gthumb.png")
    new_file.rename(old_file)
    new_icon.rename(old_icon)
    old_entry.write_text(new_entry.read_text().replace(str(new_file), str(old_file)).replace(str(new_icon), str(old_icon)))
    new_entry.unlink()
    a = apps.load("gthumb")
    apps.save({**a, "installed": {**a["installed"], "path": str(old_file), "desktop_id": "dla-gthumb.desktop"}})
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    engine.install_delivery(await engine.app_manager.rebuild("gthumb"))
    assert sorted(p.name for p in apps_dir.glob("*.desktop")) == ["dvm-gthumb.desktop"]
    assert sorted(p.name for p in (home / "Applications").iterdir()) == ["gThumb-dvm.AppImage"]
    assert not old_icon.exists() and new_icon.exists()


# ---------------------------------------------------------------- on Omarchy

def as_omarchy(monkeypatch, tmp_path, fuse=True):
    from davibemanager import omarchy
    monkeypatch.setattr(omarchy, "_detected", {"version": "4.0.4-1", "path": "/usr/share/omarchy"})
    if fuse:
        fake_cli(tmp_path, monkeypatch, "fusermount3", "")


async def test_on_omarchy_an_app_goes_in_its_menu_the_way_its_own_apps_do(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    as_omarchy(monkeypatch, tmp_path)
    fake_cli(tmp_path, monkeypatch, "shelly", SHELLY)               # Omarchy's own way first, even so
    engine.cfg.settings.app_home = "auto"
    meta = engine.install_delivery("D1")
    app_file = tmp_path / "home/Applications/gThumb-dvm.AppImage"
    entry = tmp_path / "data/applications/dvm-gthumb.desktop"            # its launcher reads XDG_DATA_HOME's
    icon = tmp_path / "data/icons/hicolor/256x256/apps/dvm-gthumb.png"
    assert meta["installed_via"] == "omarchy" and meta["installed_to"] == str(app_file)
    assert f"Exec={app_file} %U" in entry.read_text() and "\nIcon=dvm-gthumb\n" in entry.read_text()
    assert icon.read_bytes().startswith(b"\x89PNG") and not (tmp_path / "shelly.log").exists()
    assert not [v for v in engine.app_manager.apps() if v["entry_missing"]]
    # the update replaces it in place: one entry, one icon
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    did = await engine.app_manager.rebuild("gthumb")
    engine.install_delivery(did)
    assert app_file.read_bytes() == make_appimage(b"app v2")
    assert [p.name for p in entry.parent.glob("*.desktop")] == ["dvm-gthumb.desktop"]
    assert [p.name for p in (tmp_path / "data/icons/hicolor").rglob("*.png")] == ["dvm-gthumb.png"]
    # and removed, all of it goes
    assert engine.app_manager.remove("gthumb") == {"left": ""}
    assert not app_file.exists() and not entry.exists() and not icon.exists()


async def test_on_omarchy_without_fuse_an_app_isnt_installed_to_not_start(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    as_omarchy(monkeypatch, tmp_path, fuse=False)
    engine.cfg.settings.app_home = "auto"
    with pytest.raises(appmanager.UserError, match="needs FUSE.*Omarchy card"):
        engine.install_delivery("D1")
    assert not (tmp_path / "home/Applications/gThumb-dvm.AppImage").exists() and apps.load("gthumb").get("installed") is None


async def test_an_app_in_our_own_menu_entry_moves_to_omarchys_way_in_place(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    engine.install_delivery("D1")                                       # "menu", before Omarchy was known
    old_entry = tmp_path / "home/.local/share/applications/dvm-gthumb.desktop"
    old_icon = Path(old_entry.read_text().split("Icon=")[1].split()[0])
    as_omarchy(monkeypatch, tmp_path)
    engine.cfg.settings.app_home = "auto"
    engine.install_delivery("D1")
    assert not old_entry.exists() and not old_icon.exists()
    assert (tmp_path / "data/applications/dvm-gthumb.desktop").exists()
    assert apps.load("gthumb")["installed"]["via"] == "omarchy"


async def test_an_entry_removed_in_omarchys_launcher_is_offered_back(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    as_omarchy(monkeypatch, tmp_path)
    engine.cfg.settings.app_home = "auto"
    engine.install_delivery("D1")
    entry = tmp_path / "data/applications/dvm-gthumb.desktop"
    entry.unlink()                                      # what Omarchy's Remove does: the entry only
    view = next(v for v in engine.app_manager.apps() if v["id"] == "gthumb")
    assert view["entry_missing"] and view["installed"]["build"] == "D1"
    engine.install_delivery("D1")                       # "Put it back"
    assert entry.exists() and not next(v for v in engine.app_manager.apps() if v["id"] == "gthumb")["entry_missing"]
    assert apps.load("gthumb").get("previous") is None                 # the same build, not a step back to undo


async def test_going_back_says_why_it_couldnt(gthumb, tmp_path, monkeypatch):
    engine, sb, fake, told = gthumb
    engine.install_delivery("D1")
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    sb.appimage = sb.rebuilt = make_appimage(b"app v2")
    engine.install_delivery(await engine.app_manager.rebuild("gthumb"))
    as_omarchy(monkeypatch, tmp_path, fuse=False)
    engine.cfg.settings.app_home = "omarchy"
    with pytest.raises(appmanager.UserError, match="Could not go back to it: Omarchy needs FUSE"):
        engine.app_manager.rollback("gthumb")


async def test_the_change_log_is_read_from_the_apps_own_copy_of_the_official_source(gthumb):
    """Not from a clone in the sandbox, whose settings the assistant could change (another repository's
    history in place of the project's): from the mirror, which it can only read; and nothing of its own
    (a python usercustomize in its home) runs with the script."""
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    call = next(c for c in sb.calls if c[:2] == ["python3", "-I"] and c[3] == scripts.CHANGELOG)
    assert call[5] == appmanager.AppManager.mirror_path(GTHUMB) and sb.mirrored


@pytest.mark.parametrize("folder", ["My Apps", "My $Apps", 'say "hi"', "back\\slash", "tick`s`"])
def test_a_menu_entry_starts_the_app_wherever_its_folder_is(folder):
    """As the Desktop Entry spec reads Exec: a value's string escapes first (\\\\ is one backslash), then
    the Exec rules ($ " ` and \\ escaped inside quotes). GLib refused the entry, or ran another path."""
    from davibemanager import appimage
    path = f"/home/u/{folder}/gThumb-dvm.AppImage"
    value = appimage._quote(path)
    escapes = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}          # the only ones a string has
    assert all(m.group(1) in escapes for m in re.finditer(r"\\(.)", value)), value  # (GLib refuses any other)
    unescaped = re.sub(r"\\(.)", lambda m: escapes[m.group(1)], value)
    assert unescaped.startswith('"') and unescaped.endswith('"')
    assert re.sub(r'\\(["`$\\])', r"\1", unescaped[1:-1]) == path


def test_an_install_folder_menus_cant_start_programs_from_is_refused(env):
    from davibemanager.models import UserError
    engine, _, _ = env
    with pytest.raises(UserError, match="%"):
        engine.save_settings({"install_dir": "~/50%off"})


async def test_an_install_doesnt_stall_the_window_and_keeps_what_was_saved_meanwhile(gthumb, monkeypatch):
    """Gear Lever or Shelly can take seconds (minutes when stuck): the app goes on meanwhile (the window,
    the assistant's connections), and a look for a new version saved meanwhile isn't undone by the install."""
    import threading
    import time as time_mod
    engine, sb, fake, told = gthumb
    menu = engine.app_manager.integrator()
    started, go = threading.Event(), threading.Event()

    class Slow(type(menu)):
        def install(self, staged, app, desktop_dir, ready=None):
            started.set()
            go.wait(5)
            return super().install(staged, app, desktop_dir, ready=ready)
    slow = Slow(menu.install_dir, menu.icons_dir)
    monkeypatch.setattr(engine.app_manager, "integrator", lambda: slow)
    task = asyncio.create_task(engine.install_delivery_async("D1"))
    t = time_mod.monotonic()
    while not started.is_set():
        await asyncio.sleep(0.01)
    ticks = 0
    for _ in range(5):
        await asyncio.sleep(0.01)                     # the loop runs on while the install waits
        ticks += 1
    apps.save({**apps.load("gthumb"), "update": {"status": "current", "checked": 1.0}})
    go.set()
    meta = await task
    assert ticks == 5 and time_mod.monotonic() - t < 4 and meta["status"] == "installed"
    a = apps.load("gthumb")
    assert a["installed"]["build"] == "D1" and a["update"]["checked"] == 1.0


async def test_the_apps_copy_of_a_commit_is_sealed_before_any_build_script_runs(gthumb, monkeypatch):
    """The build script runs as the agent's user: before it does, the snapshot the app reads the patch
    from is made root's and read-only (its info/attributes could otherwise show the change as binary)."""
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    assert await engine.app_manager.rebuild("gthumb")
    assert ["sh", "-c", scripts.SEAL_SNAPSHOT, "sh", appmanager.SNAPSHOT_REPO] in sb.root_calls
    real = sb.exec_root

    async def refused(name, argv, **kw):
        if argv[2:3] == [scripts.SEAL_SNAPSHOT]:
            return 1, "chown: permission denied"
        return await real(name, argv, **kw)
    monkeypatch.setattr(podman_mod, "exec_root", refused)
    with pytest.raises(appmanager.PortFailed, match="couldn't keep its copy"):
        await engine.box_snapshot("dvm-sandbox-check", "/sandbox/apps/gthumb")


async def test_an_app_keeps_every_change_or_a_new_one_is_refused(gthumb):
    """apps.MAX_CHANGES, the most an app keeps (sharing and sync hold to it). Until Nov 2026 the 21st delivery cut the
    record to its newest 20: the user's first change left it, and updates, while its commits stayed in series.patch,
    and every delivery after it was refused for naming a change the app didn't have."""
    engine, sb, _, _ = gthumb
    series = ZOOM_KEPT
    for n in range(2, apps.MAX_CHANGES + 1):
        new = commit_patch(f"c{n:06x}", f"Change number {n}", f"-old {n}\n+new {n}")
        sb.repo("/work/apps/gthumb", head=f"c{n:06x}", patch=series + new)
        await engine.builder_deliver({**ARGS, "change_title": f"Change number {n}", "app": "gthumb", "version": f"3.12.6-dvm{n}"})
        series = apps.read_file("gthumb", "series.patch")
    assert len(apps.load("gthumb")["changes"]) == apps.MAX_CHANGES
    sb.repo("/work/apps/gthumb", head="d000021", patch=series + commit_patch("d000021", "One more", "-old\n+one more"))
    with pytest.raises(delivery.DeliveryError, match=f"has {apps.MAX_CHANGES} changes of the user's already"):
        await engine.builder_deliver({**ARGS, "change_title": "One more", "app": "gthumb", "version": "3.12.6-dvm21"})
    a = apps.load("gthumb")
    assert len(a["changes"]) == apps.MAX_CHANGES and a["changes"][0]["id"] == "drag-a-box-to-zoom"
    assert len(engine.app_manager.change_pairs(a)) == 2 * apps.MAX_CHANGES


async def test_two_apps_of_one_name_are_installed_as_files_of_their_own(gthumb, tmp_path):
    """Until Nov 2026 the installed file was named by the app's name alone: a second gThumb (another project's) was
    installed over the first one's file, and removing it took that file away from the first's menu entry."""
    import hashlib
    engine, sb, _, _ = gthumb
    home = tmp_path / "home"
    first = await engine.install_delivery_async("D1")
    assert first["installed_to"] == str(home / "Applications" / "gThumb-dvm.AppImage")     # as before
    builder = engine.builder
    await engine.new_chat("app", app_name="gThumb NG")
    engine.builder = builder
    fork = "https://github.com/someone/gthumb-ng.git"
    offered(engine, upstream=fork, app="gThumb")
    sb.appimage = make_appimage(b"another project's gThumb")
    sb.repo("/work/apps/gthumb-ng", head="eeee555", patch=commit_patch("eeee555", "Dark mode", "-light\n+dark"), remote=fork)
    sb.files["/work/apps/gthumb-ng/build.sh"] = b"make\n"
    await engine.builder_deliver({**ARGS, "repo": "/work/apps/gthumb-ng", "build_script": "/work/apps/gthumb-ng/build.sh",
                                  "change_title": "Dark mode"})
    assert apps.load("gthumb-2")["name"] == "gThumb"
    second = await engine.install_delivery_async("D2")
    assert second["installed_to"] == str(home / "Applications" / "gthumb-2-dvm.AppImage")
    first_file = Path(first["installed_to"])
    assert hashlib.sha256(first_file.read_bytes()).hexdigest() == first["sha256"]
    await engine.app_manager.remove_async("gthumb-2")
    assert first_file.is_file() and not Path(second["installed_to"]).exists()


async def test_an_app_installed_under_its_old_file_name_is_found_and_replaced(gthumb, tmp_path):
    """One installed before its file was named by its id: what its install recorded finds it, and installing again
    leaves no second copy."""
    engine, sb, _, _ = gthumb
    home = tmp_path / "home"
    a = apps.load("gthumb")
    apps.save({**a, "name": "Photos"})                    # its id isn't its name's now: "gthumb-dvm.AppImage" from here on
    old = home / "Applications" / "Photos-dvm.AppImage"
    old.parent.mkdir(parents=True)
    d, meta = engine._delivery("D1")
    old.write_bytes((d / meta["file"]).read_bytes())
    entry = home / ".local/share/applications/dvm-gthumb.desktop"
    apps.save({**apps.load("gthumb"), "installed": {"via": "menu", "path": str(old), "desktop_id": "dvm-gthumb.desktop",
                                                     "build": "D1", "version": meta["version"], "at": 0}})
    again = await engine.install_delivery_async("D1")
    assert again["installed_to"] == str(home / "Applications" / "gthumb-dvm.AppImage") and not old.exists()
    assert entry.is_file() and str(home / "Applications" / "gthumb-dvm.AppImage") in entry.read_text()
    await engine.app_manager.remove_async("gthumb")
    assert not (home / "Applications" / "gthumb-dvm.AppImage").exists() and not entry.exists()


async def test_a_delivery_cancelled_midway_leaves_nothing_behind(gthumb, monkeypatch):
    """Stopped (or the app quit) while its AppImage was copied out: until Nov 2026 the half-made deliveries/D2, the
    AppImage in it, stayed for good, listed nowhere."""
    engine, sb, _, _ = gthumb
    sb.repo("/work/apps/gthumb", head="bbbb333", patch=ZOOM_KEPT + COPY)
    real, copying = podman_mod.copy_out, asyncio.Event()

    async def slow_copy(name, src, dest):
        await real(name, src, dest)
        if str(src).endswith(".AppImage"):
            copying.set()
            await asyncio.sleep(30)
    monkeypatch.setattr(podman_mod, "copy_out", slow_copy)
    task = asyncio.ensure_future(engine.builder_deliver({**ARGS, "change_title": "Copy the file path", "app": "gthumb",
                                                         "version": "3.12.6-dvm2"}))
    await copying.wait()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert sorted(p.name for p in delivery.root_dir().iterdir() if p.name.startswith("D")) == ["D1"]
    assert apps.load("gthumb")["builds"] == ["D1"]


async def test_an_appimage_exported_to_a_downloads_that_stops_answering_is_let_go(gthumb, tmp_path, monkeypatch):
    """The copy ran on asyncio.to_thread with no limit: waited for for good on a Downloads that is a share that has
    gone, and quitting waited with it; and the file was put in place whenever the share answered again."""
    import threading
    import time as _time

    from davibemanager import folders
    engine, _, _, _ = gthumb
    downloads = tmp_path / "home" / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(folders, "SHARE_SECONDS", 0.5)
    gate, real = threading.Event(), appmanager._copy

    def stuck(src, dest, beat):
        gate.wait(10)
        return real(src, dest, beat)
    monkeypatch.setattr(appmanager, "_copy", stuck)
    try:
        started = _time.monotonic()
        with pytest.raises(appmanager.UserError, match="didn't answer"):
            await asyncio.wait_for(engine.app_manager.export_appimage_async("gthumb"), 5)
        assert _time.monotonic() - started < 3
    finally:
        gate.set()
    await asyncio.sleep(0.5)
    assert list(downloads.iterdir()) == []                  # never put in place, nothing left behind


async def test_a_rebuild_can_be_stopped_and_its_clean_container_goes_with_it(gthumb, monkeypatch):
    """A rebuild had no Stop: scheduled, automatic or asked for, it could take three hours of building, with half an
    hour each to fetch the release and carry the changes over before it, and the other apps' builds waited behind it.
    Stopped, it ends at once, its clean container is removed, and it isn't built by itself again."""
    from helpers import wait_for
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    m = engine.app_manager
    gate, removed = asyncio.Event(), []

    async def build(box, head, script, packages, work, step=None, timeout=0):
        step("build")
        await gate.wait()                               # three hours of it
    monkeypatch.setattr(engine, "box_build", build)
    from davibemanager import engine as engine_mod

    async def remove_check(sandbox):
        removed.append(sandbox)
    monkeypatch.setattr(engine_mod.podman, "remove_check", remove_check)
    task = engine._spawn(m.rebuild("gthumb", by_user=False))
    await wait_for(lambda: (m.building.get("gthumb") or {}).get("step") == "build", "building")
    m.stop_build("gthumb")
    assert "gthumb" not in m.building                   # at once
    await asyncio.sleep(0.05)
    assert task.done() and task.cancelled() and removed     # its clean container removed as it ended
    assert not m._build_lock.locked()                   # the next app's build can go
    a = apps.load("gthumb")
    assert a["update"]["port"]["status"] == "stopped" and m.waiting(a) == ""      # not built by itself again
    with pytest.raises(appmanager.UserError, match="isn't being built"):
        m.stop_build("gthumb")


async def test_a_rebuild_waiting_for_its_turn_can_be_stopped(gthumb, monkeypatch):
    from helpers import wait_for
    engine, sb, fake, told = gthumb
    engine.cfg.settings.changelog_summary = "manual"
    await engine.app_manager.check("gthumb")
    m = engine.app_manager
    await m._build_lock.acquire()                       # another app's build, under way
    try:
        task = engine._spawn(m.rebuild("gthumb", by_user=True))
        await wait_for(lambda: "gthumb" in m.building, "queued")
        m.stop_build("gthumb")
        await asyncio.sleep(0.05)
        assert task.cancelled() and "gthumb" not in m.building and m._build_lock.locked()
    finally:
        m._build_lock.release()


async def test_a_summary_cut_short_by_the_app_ending_isnt_shown_as_under_way_for_good(gthumb):
    engine, _, _, _ = gthumb
    a = apps.load("gthumb")
    apps.save({**a, "update": {"status": "available", "latest": "3.12.8", "summary": {"status": "checking"}}})
    view = next(x for x in engine.app_manager.apps() if x["id"] == "gthumb")
    assert view["update"]["summary"]["status"] == "error"          # the card offers it again


async def test_an_install_that_hangs_is_let_go_and_the_next_one_can_start(gthumb, monkeypatch):
    """An install ran on asyncio.to_thread with no limit, under the one install lock: one that hung (its folder on a
    share that has gone) kept every install, removal and going back after it waiting, and the app from quitting."""
    import threading
    import time as _time

    from davibemanager import engine as engine_mod
    engine, _, _, _ = gthumb
    gate = threading.Event()
    monkeypatch.setattr(engine_mod, "INSTALL_SECONDS", 0.3)
    monkeypatch.setattr(engine.app_manager, "place_build", lambda did, ready=None: gate.wait(10))
    try:
        started = _time.monotonic()
        with pytest.raises(appmanager.UserError, match="didn't finish within"):
            await asyncio.wait_for(engine.install_delivery_async("D1"), 5)
        assert _time.monotonic() - started < 3 and not engine.install_lock.locked()
    finally:
        gate.set()


async def test_an_install_let_go_that_finishes_later_changes_nothing(gthumb, monkeypatch, tmp_path):
    """Seen live (Fedora 44, the install folder on an NFS share cut off, Nov 2026): an install let go after its ten
    minutes went on when the share came back, put the AppImage in the new folder, made the menu entry start that one
    and removed the install before it, while the records still named that one: Open said it wasn't where it was
    installed any more."""
    import threading

    from davibemanager import engine as engine_mod
    engine, _, _, _ = gthumb
    await engine.install_delivery_async("D1")
    menu = engine.app_manager.integrator()
    old = Path(apps.load("gthumb")["installed"]["path"])
    entry = menu.applications / menu.desktop_id(apps.load("gthumb"))
    was = entry.read_text()
    elsewhere = tmp_path / "elsewhere"
    engine.cfg.settings.install_dir = str(elsewhere)
    stuck, go, done = threading.Event(), threading.Event(), threading.Event()

    class Stuck(type(menu)):
        def install(self, staged, app, desktop_dir, ready=None):
            stuck.set()
            go.wait(10)                                  # the share has gone, and comes back after the ten minutes
            try:
                return super().install(staged, app, desktop_dir, **({"ready": ready} if ready else {}))
            finally:
                done.set()
    monkeypatch.setattr(engine.app_manager, "integrator", lambda: Stuck(elsewhere, menu.icons_dir, menu.applications))
    monkeypatch.setattr(engine_mod, "INSTALL_SECONDS", 0.3)
    with pytest.raises(appmanager.UserError, match="didn't finish within"):
        await asyncio.wait_for(engine.install_delivery_async("D1"), 5)
    assert stuck.is_set()
    go.set()
    assert await asyncio.to_thread(done.wait, 5)
    await asyncio.sleep(0.1)
    assert old.is_file() and apps.load("gthumb")["installed"]["path"] == str(old)   # as recorded
    assert not elsewhere.exists() or not any(elsewhere.iterdir())                  # nothing put in place
    assert entry.read_text() == was
