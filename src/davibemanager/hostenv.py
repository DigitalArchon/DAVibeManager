"""The environment for programs DA Vibe Manager starts on the user's behalf (their shell, ssh,
the file manager). When DA Vibe Manager runs from an AppImage, the AppImage runtime adds variables
describing its own mount; they mean nothing to those programs, and another AppImage started
from a DA Vibe Manager terminal would misread them, so they are left out. So is what the AppImage's
AppRun sets for DA Vibe Manager itself (see _set_by_apprun)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import threading

# where the system keeps its GObject introspection typelibs (Fedora, Debian/Ubuntu, Arch)
HOST_TYPELIB_DIRS = ("/usr/lib64/girepository-1.0", "/usr/lib/x86_64-linux-gnu/girepository-1.0",
                     "/usr/lib/girepository-1.0")
# AppRun's list of what it set (see _set_by_apprun) is the AppImage's own, like the runtime's variables
APPRUN_SET = "DVM_APPRUN_SET"
APPIMAGE_VARS = ("APPIMAGE", "APPDIR", "ARGV0", "OWD", "APPIMAGE_EXTRACT_AND_RUN", APPRUN_SET)
# The host CA bundles AppRun (packaging/appimage/AppRun) looks for, in its order: it points SSL_CERT_FILE
# at the first one there is, and REQUESTS_CA_BUNDLE at the same, when the user's environment sets neither.
APPRUN_CA_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                     "/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cert.pem", "/etc/ssl/cert.pem")
CA_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")
# what AppRun may name as set by it: the CA variables, and the tor in the AppImage's mount
APPRUN_VARS = (*CA_VARS, "DVM_TOR", "DAVIBEMANAGER_TINFOIL_V3")
# variables DA Vibe Manager changed for itself, with their values before (None: they weren't set)
ORIGINAL: dict[str, str | None] = {}


def set_for_self(name: str, value: str) -> None:
    """Set an environment variable for DA Vibe Manager's own process only: host_env() gives children
    the value it had before."""
    ORIGINAL.setdefault(name, os.environ.get(name))
    os.environ[name] = value


def put_back(name: str) -> None:
    """Undo `set_for_self`: the variable as it was before, for this process too (DA Toolkit's hostenv.put_back)."""
    if name not in ORIGINAL:
        return
    value = ORIGINAL.pop(name)
    if value is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = value


# webbrowser.open as it was, once browsers_get_the_original_environment put open_url in its place
_REAL_OPEN = None
_BROWSER_LOCK = threading.Lock()


def _set(values: dict[str, str | None]) -> None:
    for name, value in values.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def _launch(argv: list[str]) -> bool:
    """`argv` (the user's browser) started on its own, given the user's environment as it was (user_env), and never
    waited for: whether it could be started."""
    try:
        subprocess.Popen(argv, env=user_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    except OSError:
        return False
    return True


def _browsers(url: str) -> list[list[str]]:
    """What opens `url` in the user's browser without waiting on anything: each of BROWSER's commands (as webbrowser
    reads it: %s for the address, else it goes last), then xdg-open, as the user's environment was."""
    env = user_env()
    found = []
    for entry in (env.get("BROWSER") or "").split(os.pathsep):
        try:
            parts = shlex.split(entry)
        except ValueError:
            continue
        if parts and shutil.which(parts[0], path=env.get("PATH")):
            found.append([a.replace("%s", url) for a in parts] if any("%s" in a for a in parts) else [*parts, url])
    opener = shutil.which("xdg-open", path=env.get("PATH"))
    if opener:
        found.append([opener, url])
    return found


def open_url(url: str, new: int = 0, autoraise: bool = True) -> bool:
    """The user's browser on `url`, given the environment as it was before this app changed it for itself
    (set_for_self: GTK_USE_PORTAL=0, which the portal's refusal of an undumpable process asks for, and
    GI_TYPELIB_PATH): webbrowser hands a browser the process's own environment, so it opened its file dialogs
    without the portal the desktop asked for, wherever the window's links were opened (the cross-app standard,
    Nov 2026).

    It is started on its own (BROWSER's command, else xdg-open: _browsers), never waited for. webbrowser's first
    use asks `xdg-settings get default-web-browser` for the default browser with no time limit, and waits up to
    five seconds for some browsers to answer, on the thread that opened the link: the window's, which froze with
    it until Nov 2026. Only where neither is there is it webbrowser.open, the environment put back for the call
    alone, under a lock, and set again after (GTK reads GTK_USE_PORTAL once, when it first needs a dialog); there
    is no xdg-settings to wait on there either (it comes with xdg-open)."""
    if not str(url).startswith("-"):            # (never an option of the program's)
        for argv in _browsers(str(url)):
            if _launch(argv):
                return True
    import webbrowser

    real = webbrowser.open if webbrowser.open is not open_url else _REAL_OPEN
    with _BROWSER_LOCK:
        mine = {name: os.environ.get(name) for name in ORIGINAL}
        _set(ORIGINAL)
        try:
            return real(url, new, autoraise)
        finally:
            _set(mine)


def browsers_get_the_original_environment() -> None:
    """Every webbrowser.open of this process (and open_new, open_new_tab, which call it) through open_url: the
    window's own (pywebview opens a link the user clicks with it) as well as the app's."""
    global _REAL_OPEN
    import webbrowser

    if _REAL_OPEN is None and webbrowser.open is not open_url:
        _REAL_OPEN = webbrowser.open
        webbrowser.open = open_url


def _set_by_apprun(env) -> set[str]:
    """The variables AppRun set, which the user's environment did not have.

    AppRun sets SSL_CERT_FILE and REQUESTS_CA_BUNDLE so that DA Vibe Manager's own HTTP clients trust
    the host's CA store rather than the bundled one. Passed on, they changed what the user's programs
    trust: every command the assistant ran on this computer, and anything it started, got a CA setting
    the user never made, so a Python tool with certificates of its own (a cloud CLI, pip with a custom
    index) was pointed at the system bundle and behaved unlike the same tool outside DA Vibe Manager
    (DA Toolkit's 8dfbd35, 31ad3fe, cb0b524). DVM_TOR points into the AppImage's mount, which goes
    when DA Vibe Manager ends. AppRun only ever sets a variable that was unset or empty, so restoring
    the environment it found means leaving those out.

    An AppRun that says which it set (APPRUN_SET, the names separated by spaces) is taken at its word,
    however it was started: from the AppImage, or from an extracted one, where the runtime's own
    variables (APPDIR, APPIMAGE) aren't there to go by. One that doesn't (an older AppImage) is read by
    what it would have done: SSL_CERT_FILE naming one of the host bundles it picks from is its work, and
    REQUESTS_CA_BUNDLE equal to that too. A user who had set SSL_CERT_FILE to that very file loses
    nothing by its absence (it is the system's default), and one with a bundle of their own keeps both."""
    if APPRUN_SET in env:
        return set(env[APPRUN_SET].split()) & set(APPRUN_VARS)
    if not (env.get("APPDIR") or env.get("APPIMAGE")):
        return set()
    found = set()
    if env.get("SSL_CERT_FILE") in APPRUN_CA_BUNDLES:
        found.add("SSL_CERT_FILE")
        if env.get("REQUESTS_CA_BUNDLE") == env["SSL_CERT_FILE"]:
            found.add("REQUESTS_CA_BUNDLE")
    return found


def host_env(**extra: str) -> dict[str, str]:
    """The environment for a program that is part of the app's work (podman, tor, a helper, Claude Code, a command
    the user approved): the environment as it was, as no_telemetry.seal() left it (no switch for telemetry, every
    off switch set)."""
    return _as_it_was(os.environ, extra)


def user_env(**extra: str) -> dict[str, str]:
    """The environment for a program the app only opens for the user (their browser, a folder in their file manager,
    an app of theirs): theirs as it was before the app sealed its own (no_telemetry.user_environment), so the user's
    own settings, an OTEL_ one of theirs included, and their programs' updates stay theirs."""
    from . import no_telemetry
    return _as_it_was(no_telemetry.user_environment(), extra)


def _as_it_was(base, extra: dict[str, str]) -> dict[str, str]:
    dropped = set(APPIMAGE_VARS) | _set_by_apprun(base)
    env = {k: v for k, v in base.items() if k not in dropped}
    for name, value in ORIGINAL.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    env.update(extra)
    return env
