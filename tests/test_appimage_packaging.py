"""The AppImage's build: what it takes from the machine it runs on, and what it puts in the image. The build
itself (packaging/build-appimage.sh check) is the real test that it is reproducible; these catch a change that
would quietly break it, run the parts of the scripts that read the machine, and hold every download and every
install to what the locks pin. Ported from DA Assistant's tests/test_appimage_packaging.py and
test_build_scripts.py (Nov 2026)."""

import marshal
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging" / "appimage"
BUILD = (PACKAGING / "build.sh").read_text()
WRAPPER = (ROOT / "packaging" / "build-appimage.sh").read_text()
APPRUN = (PACKAGING / "AppRun").read_text()


def commands(text: str) -> list[str]:
    """A script's commands, one to a line: a command continued over several lines is joined into one."""
    return re.sub(r"\\\n\s*", " ", text).splitlines()


# --- downloads, and what is installed

def test_every_download_is_https_only():
    """A hash proves what arrived, not that nobody saw it asked for: no download may fall back to http,
    through a redirect either (the sandbox's image, built on every computer, included)."""
    files = sorted((ROOT / "packaging").rglob("*.sh")) + [PACKAGING / "Containerfile",
                                                          ROOT / "src/davibemanager/workspace/image/Containerfile"]
    curls = []
    for path in files:
        for line in commands(path.read_text()):
            if line.lstrip().startswith("#"):
                continue
            for found in re.finditer(r"\bcurl\s+-[^;&|]*", line):         # each curl of a command, on its own
                curls.append(path.name)
                assert "--proto '=https' --tlsv1.2" in found.group(0), f"{path}: {found.group(0).strip()}"
    assert curls.count("build.sh") == 2 and curls.count("Containerfile") == 2   # fetch and fetch_any
    # the source archives are fetched by Python, which follows a redirect to http by itself
    assert "class HttpsOnly(urllib.request.HTTPRedirectHandler)" in BUILD
    assert "urllib.request.urlopen(" not in BUILD


def test_every_package_installed_from_a_lock_is_hash_checked_and_nothing_else_is_installed():
    """The lock run once installed "pip==26.2.2" "pip-tools==7.6.1": versions, not files, and what they
    pulled in as it came on the day."""
    installs = 0
    for line in commands(BUILD):
        command = line.split(" #", 1)[0].strip()
        if command.startswith("#") or not re.search(r'pip"? install ', command):
            continue
        installs += 1
        if re.search(r' -r "[^"]+\.lock"', command):
            assert "--require-hashes" in command, command
        else:
            assert re.search(r'pip"? install( -[-\w]+)* "\$W/wheels"/\S+\.whl$', command), command
    assert installs >= 5
    assert '--require-hashes --no-deps -r "$P/lock-requirements.lock"' in BUILD
    assert '--require-hashes --only-binary :all: -r "$W/binary.lock"' in BUILD
    assert re.search(r"for name in [^;]*\block-requirements\b[^;]*; do", BUILD)


@pytest.mark.parametrize("name", ["requirements", "build-requirements", "sdists", "lock-requirements"])
def test_every_locked_package_carries_a_hash(name):
    entries = re.findall(r"^([\w.-]+)==([^\s]+)((?:\s*\\\s*--hash=sha256:\w+)*)", (PACKAGING / f"{name}.lock").read_text(), re.M)
    assert entries
    for package, version, hashes in entries:
        assert "--hash=sha256:" in hashes, f"{name}.lock: {package}=={version}"


@pytest.mark.parametrize("name", ["requirements", "build-requirements", "sdists", "lock-requirements",
                                  "test-requirements"])
def test_every_lock_says_the_command_that_wrote_it(name):
    """pip-tools 7.6.1 under click 8.5 wrote --no-index into every lock's command line, which build.sh never
    passes: a reader rerunning it would have resolved nothing. 7.6.2 writes what was run."""
    recorded = re.search(r"^#    (pip-compile .*)$", (PACKAGING / f"{name}.lock").read_text(), re.M)
    assert recorded, f"{name}.lock names no command"
    flags = set(re.findall(r"--[\w-]+", recorded.group(1))) - {"--output-file"}
    run = next(line for line in commands(BUILD) if "pip-compile" in line and
               ("requirements.lock" in line if name == "requirements" else '"$name.in"' in line))
    assert flags == set(re.findall(r"--[\w-]+", run)) - {"--output-file"}, recorded.group(1)
    assert "pip-tools==7.6.2" in (PACKAGING / "lock-requirements.in").read_text().splitlines()


def test_a_relock_keeps_what_is_pinned_unless_asked_to_upgrade():
    assert 'cp "$name.lock" "/out/$name.lock"' in BUILD and '"${UPGRADE:-0}" != 1' in BUILD
    assert '-e UPGRADE="${UPGRADE:-0}"' in WRAPPER


def test_the_lock_meets_every_floor_pyproject_sets():
    """A relock keeps what the lock already pins, so a floor added for an advisory (certifi's root, Brotli's
    decoder, pyasn1's, dnspython's and opentelemetry-api's denials of service) is only as good as the relock that
    followed it."""
    import tomllib

    def version(text):
        return tuple(int(part) for part in re.findall(r"\d+", text))
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    floors = [re.match(r"([A-Za-z0-9_.-]+)>=([0-9.]+)$", d).groups() for d in deps if re.match(r"[\w.-]+>=[\d.]+$", d)]
    assert ("pyasn1", "0.6.5") in floors and ("dnspython", "2.9.2") in floors and ("cryptography", "50.0.2") in floors
    assert ("opentelemetry-api", "1.45.2") in floors and ("starlette", "1.11.2") in floors
    assert ("httpx2", "2.18.0") in floors and ("platformdirs", "4.14.8") in floors
    pins = {re.sub(r"[-_.]+", "-", n).lower(): v for n, v in
            re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", (PACKAGING / "requirements.lock").read_text(), re.M)}
    for name, floor in floors:
        locked = pins[re.sub(r"[-_.]+", "-", name).lower()]
        assert version(locked) >= version(floor), f"{name}=={locked}"


def test_the_locked_opentelemetry_api_is_one_the_locked_fastapi_reads():
    """opentelemetry-api 1.46 moved its logs API to opentelemetry.logs: the old module warns when imported and
    lost the _internal module FastAPI looks for an unset logger provider in. FastAPI reads the new one from
    0.165.2, so a relock that moves opentelemetry-api past 1.45 takes FastAPI with it."""
    def version(text):
        return tuple(int(part) for part in re.findall(r"\d+", text))
    pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", (PACKAGING / "requirements.lock").read_text(), re.M))
    assert version(pins["opentelemetry-api"]) >= (1, 45, 2)
    if version(pins["opentelemetry-api"]) >= (1, 46):
        assert version(pins["fastapi"]) >= (0, 165, 2), f"fastapi=={pins['fastapi']}"


def test_the_base_image_and_downloads_are_pinned():
    pins = (PACKAGING / "pins.sh").read_text()
    assert re.search(r'BASE_IMAGE="[^"]+@sha256:[0-9a-f]{64}"', pins)
    assert re.search(r'APT_SNAPSHOT="\d{8}T\d{6}Z"', pins)
    for name in ("PBS", "RUNTIME", "TOR"):
        assert re.search(rf'{name}_SHA256="[0-9a-f]{{64}}"', pins)
    for name in ("PBS", "RUNTIME"):
        assert f'fetch "${name}_URL" "${name}_SHA256"' in BUILD
    assert 'fetch_any "/cache/$TOR_DEB" "$TOR_SHA256" "$TOR_URL" "$TOR_FALLBACK_URL"' in BUILD


def test_python_is_a_312_with_cpythons_latest_security_fixes():
    """The image's Python is laid out as 3.12 (usr/python/lib/python3.12, the bytecode's names, AppRun's -I),
    so a bump stays on that line. 3.12.16 (Oct 2026) refuses the compromised eMudhra intermediates in its ssl
    module and has Expat 2.9.0 and tarfile's link fixes; 3.12.15 has the ssl, tarfile, zipfile and urllib
    fixes of Sep 2026. The archive is python-build-standalone's own, from the release its name gives."""
    found = re.fullmatch(r"https://github\.com/astral-sh/python-build-standalone/releases/download/(\d{8})/"
                         r"cpython-3\.12\.(\d+)%2B(\d{8})-x86_64-unknown-linux-gnu-install_only_stripped\.tar\.gz",
                         re.search(r'^PBS_URL="([^"]*)"', (PACKAGING / "pins.sh").read_text(), re.M).group(1))
    assert found, "PBS_URL is not a python-build-standalone 3.12 for x86-64 Linux"
    release, patch, build = found.groups()
    assert release == build and int(patch) >= 16


# --- nothing of the build machine in the image

def test_nothing_of_the_build_machine_gets_in():
    for needed in ("-root-owned -no-xattrs", "--invalidation-mode unchecked-hash", "PYTHONHASHSEED=0",
                   '-ffile-prefix-map=$W/=', "direct_url.json -delete", 'grep -rlaF "$W/AppDir" "$W/AppDir"'):
        assert needed in BUILD, needed


def test_bytecode_names_its_source_as_it_is_inside_the_image(tmp_path):
    """compileall as build.sh runs it, on a folder laid out as the AppDir: each .pyc unchecked-hash, naming
    /usr/python/lib/..., not the folder the build ran in (every one of 4,938 named /work/AppDir/... in
    0.1.0b10)."""
    command = next(line for line in commands(BUILD) if "-m compileall" in line)
    # -B: its interpreter would otherwise write its own imports' bytecode first, dated, and compileall
    # would leave those as they are
    assert '"$PY" -B -m compileall' in command
    folder = tmp_path / "AppDir" / "usr" / "python" / "lib" / "python3.12"
    folder.mkdir(parents=True)
    (folder / "mod.py").write_text("def f():\n    return 1\n")
    subprocess.run(["bash", "-c", command], check=True,
                   env={"PATH": os.environ.get("PATH", ""), "PY": sys.executable, "W": str(tmp_path)})
    names = []
    for pyc in tmp_path.rglob("*.pyc"):
        data = pyc.read_bytes()
        assert int.from_bytes(data[4:8], "little") == 1, pyc          # unchecked-hash
        code = marshal.loads(data[16:])
        names += [code.co_filename, code.co_consts[0].co_filename]
    assert sorted(set(names)) == ["/usr/python/lib/python3.12/mod.py"]


def test_console_scripts_that_name_the_build_python_are_left_out(tmp_path):
    start = BUILD.index('for script in "$W"/AppDir/usr/python/bin/*; do')
    loop = BUILD[start:BUILD.index("\ndone\n", start) + 6]
    bin_dir = tmp_path / "AppDir" / "usr" / "python" / "bin"
    bin_dir.mkdir(parents=True)
    scripts = {"davibemanager": f"#!{tmp_path}/AppDir/usr/python/bin/python3\nfrom davibemanager.app import main\n",
               "pydoc3.12": "#!/bin/sh\n'''exec' \"$(dirname -- \"$0\")/python3.12\"\n",
               "python3.12": "\x7fELF\x02\x01\x01\0" + "\0" * 64}
    for name, text in scripts.items():
        (bin_dir / name).write_text(text, encoding="latin-1")
    (bin_dir / "python3").symlink_to("python3.12")
    subprocess.run(["bash", "-c", f"set -euo pipefail\n{loop}"], check=True,
                   env={"PATH": os.environ.get("PATH", ""), "W": str(tmp_path)})
    assert sorted(p.name for p in bin_dir.iterdir()) == ["pydoc3.12", "python3", "python3.12"]
    assert 'exec "$HERE/usr/python/bin/python3" -I -m davibemanager' in APPRUN    # not the script that went


# --- what the wrapper takes from the machine

def test_the_commit_is_built_as_committed_whatever_gits_settings(tmp_path):
    """A verifier's core.autocrlf, a smudge filter their attributes name: git archive hands each file through
    them, so the same commit made a different AppImage. The wrapper reads the files from git's objects
    instead, and sets their modes itself whatever the umask."""
    if not shutil.which("git"):
        pytest.skip("no git")
    assert 'EPOCH="$(git log -1 --format=%ct HEAD)"' in WRAPPER
    found = re.search(r"^export_head\(\) \{.*?^\}\n", WRAPPER, re.S | re.M)
    assert found, "export_head is not where this test looks for it"
    export = found.group(0)
    repo = tmp_path / "repo"
    (tmp_path / "attributes").write_text("*.txt filter=pear\n")
    (tmp_path / "gitconfig").write_text(f"[core]\n\tautocrlf = true\n\tattributesFile = {tmp_path}/attributes\n"
                                        "[filter \"pear\"]\n\tsmudge = sed s/apple/pear/\n\tclean = cat\n"
                                        "[user]\n\tname = T\n\temail = t@example.org\n")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": str(tmp_path / "gitconfig")}
    committed = {"notes.txt": b"apple\nbanana\n", "tools/run.sh": b"#!/bin/sh\necho a\n"}

    def git(*args, cwd=repo):
        return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True).stdout
    git("init", "-q", str(repo), cwd=tmp_path)
    for name, data in committed.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_bytes(data)
    (repo / "tools/run.sh").chmod(0o755)
    git("add", "-A")
    git("commit", "-q", "-m", "files")

    def unpack(tar: Path):
        out = tmp_path / f"out-{tar.parent.name}-{tar.name}"
        out.mkdir()
        subprocess.run(["tar", "-xf", str(tar), "-C", str(out)], check=True)
        return ({n: (out / n).read_bytes() for n in committed}, {n: (out / n).stat().st_mode & 0o777 for n in committed})

    (tmp_path / "archive.tar").write_bytes(git("archive", "--format=tar", "HEAD"))
    assert unpack(tmp_path / "archive.tar")[0] != committed        # what git archive would have built
    work = tmp_path / "work"
    work.mkdir()
    run_export = ["bash", "-c", f"set -euo pipefail\numask 077\nWORK={shlex.quote(str(work))}\n"
                                f'EPOCH="$(git log -1 --format=%ct HEAD)"\n{export}\nexport_head']
    subprocess.run(run_export, cwd=repo, env=env, check=True, capture_output=True)
    files, modes = unpack(work / "src.tar")
    assert files == committed and modes == {"notes.txt": 0o644, "tools/run.sh": 0o755}
    (repo / "link").symlink_to("notes.txt")
    git("add", "-A")
    git("commit", "-q", "-m", "a link")
    shutil.rmtree(work)
    work.mkdir()
    refused = subprocess.run(run_export, cwd=repo, env=env, capture_output=True, text=True)
    assert refused.returncode != 0 and "link is a blob of mode 120000" in refused.stderr


def test_the_builder_image_takes_no_mount_that_needs_relabelling():
    """:Z on the host's root-owned CA bundle: rootless Podman on an SELinux host (Fedora, RHEL) can't
    relabel it, so nobody there could rebuild a release."""
    assert not re.search(r"podman build[^\n]*-v ", WRAPPER)
    # 0644 whatever the umask: apt reads it as _apt, and COPY keeps the mode
    assert 'install -m 0644 "$ca" "$WORK/context/hostca.crt"' in WRAPPER
    containerfile = (PACKAGING / "Containerfile").read_text()
    assert "COPY hostca.crt /hostca.crt" in containerfile and re.search(r"rm [^\n]*/hostca\.crt", containerfile)


def test_the_results_go_where_dist_says():
    assert 'DIST="$(mkdir -p "${DIST:-dist}" && cd "${DIST:-dist}" && pwd)"' in WRAPPER
    assert 'run "$DIST" build' in WRAPPER and "$PWD/dist" not in WRAPPER


def _lookup(*candidates):
    """host_ca_bundle, as the wrapper defines it, given `candidates`."""
    found = re.search(r"^host_ca_bundle\(\) \{\n.*?^\}\n", WRAPPER, re.S | re.M)
    assert found, "the lookup is not where this test looks for it"
    return subprocess.run(["bash", "-c", found.group(0) + 'host_ca_bundle "$@"', "bash", *candidates],
                          capture_output=True, text=True, timeout=30)


def test_the_host_ca_bundle_is_looked_for_where_apprun_looks():
    listed = re.search(r"^CA_BUNDLES=\((.*?)\)", WRAPPER, re.S | re.M).group(1).split()
    apprun = [p for p in re.findall(r"(/etc/[\w./-]+)", APPRUN) if p.endswith((".crt", ".pem"))]
    assert listed == apprun and len(listed) == 5
    assert {"/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cert.pem"} <= set(listed)     # openSUSE, and RHEL's other


def test_the_first_bundle_there_is_used_and_none_is_said_plainly(tmp_path):
    bundle = tmp_path / "ca-bundle.pem"
    bundle.write_text("certificates")
    done = _lookup(str(tmp_path / "missing.crt"), str(bundle), str(tmp_path / "also-missing.pem"))
    assert (done.returncode, done.stdout) == (0, f"{bundle}\n")
    done = _lookup("/nonexistent/one.crt", "/nonexistent/two.pem")
    assert done.returncode == 1 and done.stdout == ""
    assert "No CA bundle on this machine" in done.stderr and "/nonexistent/one.crt /nonexistent/two.pem" in done.stderr
    assert "ca-certificates" in done.stderr


def test_the_bundle_is_looked_for_only_to_make_the_builder():
    made = WRAPPER.index('if ! podman image exists "$TAG"; then')
    assert WRAPPER.index('ca="$(host_ca_bundle "${CA_BUNDLES[@]}")"') > made
    assert not re.search(r"(?m)^for ca in ", WRAPPER)


def test_apprun_is_valid_shell_and_runs_the_bundled_python_isolated():
    assert subprocess.run(["sh", "-n", str(PACKAGING / "AppRun")]).returncode == 0
    assert re.search(r'exec "\$HERE/usr/python/bin/python3" -I ', APPRUN)


def test_apprun_takes_the_hosts_bundle_from_any_of_the_five(tmp_path):
    """AppRun up to its exec, as if the host had only one bundle (each of the others pointed elsewhere)."""
    head = APPRUN[:APPRUN.index('exec "$HERE/usr/python/bin/python3"')]
    paths = [p for p in re.findall(r"(/etc/[\w./-]+)", APPRUN) if p.endswith((".crt", ".pem"))]
    for keep in paths:
        bundle = tmp_path / keep.strip("/").replace("/", "_")
        bundle.write_text("certificates")
        text = head
        for path in paths:
            text = text.replace(path, str(bundle) if path == keep else "/nonexistent" + path)
        out = subprocess.run(["sh", "-c", text + 'echo "$SSL_CERT_FILE|$REQUESTS_CA_BUNDLE"\n', str(tmp_path / "AppRun")],
                             env={"PATH": os.environ.get("PATH", "")}, capture_output=True, text=True, check=True).stdout
        assert out.strip() == f"{bundle}|{bundle}", keep


# --- tor: the Tor Project's Ubuntu 22.04 package, and exactly the libraries it loads

def _pin(name: str) -> str:
    found = re.search(rf'^{name}="([^"]*)"', (PACKAGING / "pins.sh").read_text(), re.M)
    assert found, f"pins.sh sets no {name}"
    return found.group(1)


def _library_debs() -> list[tuple[str, str]]:
    block = re.search(r"^TOR_LIBRARY_DEBS=\(\n(.*?)^\)", (PACKAGING / "pins.sh").read_text(), re.M | re.S)
    assert block, "pins.sh sets no TOR_LIBRARY_DEBS"
    return [tuple(line.strip().strip('"').split()) for line in block.group(1).splitlines()]


def test_tor_and_its_libraries_are_pinned_over_https():
    """tor from the Tor Project's own repository, its libraries from Launchpad's file store (which keeps every
    version), each by its sha256, the archive key by its fingerprint: the same files SealedLore pins."""
    tor, deb = _pin("TOR_VERSION"), _pin("TOR_DEB")
    assert tor == "0.4.9.18"
    assert re.fullmatch(rf"tor_{re.escape(tor)}-1~jammy\+\d+_amd64\.deb", deb), deb
    assert _pin("TOR_URL").replace("$TOR_DEB", deb) == f"https://deb.torproject.org/torproject.org/pool/main/t/tor/{deb}"
    assert re.fullmatch(r"[0-9a-f]{64}", _pin("TOR_SHA256"))
    assert _pin("TOR_ARCHIVE_KEY") == "A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89"
    assert _pin("UBUNTU_FILES") == "https://launchpad.net/ubuntu/+archive/primary/+files"
    debs = _library_debs()
    assert len(debs) == 11
    for file, sum_ in debs:
        assert re.fullmatch(r"[a-z0-9.+-]+_[A-Za-z0-9.+~:-]+_amd64\.deb", file), file
        assert re.fullmatch(r"[0-9a-f]{64}", sum_), file
    assert 'fetch "$UBUNTU_FILES/${file//\\~/%7E}" "$sum" "/cache/debs/$file"' in BUILD


def test_tors_libraries_carry_ubuntus_security_fixes():
    """tor 0.4.9.18 (Dec 2 2026) with the OpenSSL and libevent it loads as Ubuntu fixed them in Nov 2026: OpenSSL
    3.0.2-0ubuntu1.31 (CVE-2026-107493, -107496, -121482, -84786) and libevent 2.1.12-stable-1ubuntu0.3
    (CVE-2026-63379, HTTP request smuggling), as SealedLore 3.6.0b1 brings. An older pin is a step back."""
    def revision(version, prefix):
        assert version.startswith(prefix), version
        return tuple(int(part) for part in version[len(prefix):].split("."))
    versions = {file.split("_")[0]: file.split("_")[1] for file, _sum in _library_debs()}
    assert revision(versions["libssl3"], "3.0.2-0ubuntu") >= (1, 31)
    assert revision(versions["libevent-2.1-7"], "2.1.12-stable-1ubuntu") >= (0, 3)
    assert tuple(int(part) for part in _pin("TOR_VERSION").split(".")) >= (0, 4, 9, 18)


def test_the_build_takes_tor_and_exactly_the_libraries_it_loads_and_checks_them():
    """The build stops unless tor is the version pinned, the --enable-gpl build, has the onion services' proof-of-work
    defence, loads every library but glibc's from its own folder and exactly BUNDLED_LIBRARIES, and needs no glibc
    past 2.34."""
    from davibemanager.sync.tor import BUNDLED_LIBRARIES
    assert len(BUNDLED_LIBRARIES) == 12 and len(set(BUNDLED_LIBRARIES)) == 12
    assert 'install -m 755 "$W/tor-x/usr/bin/tor" "$TORDIR/tor"' in BUILD
    assert "from davibemanager.sync.tor import BUNDLED_LIBRARIES" in BUILD
    for check in ("if loaded != set(BUNDLED_LIBRARIES):", '"pow: yes" not in modules.splitlines()',
                  '"GNU General Public License" not in said', "if newest > (2, 34):"):
        assert check in BUILD, check
    assert 'export DVM_TOR="$HERE/usr/lib/tor/tor"' in APPRUN


def test_the_notice_names_what_is_bundled_and_where_its_source_is():
    notice = BUILD.split('cat > "$LICENCES/NOTICE.txt" <<NOTICE\n', 1)[1].split("\nNOTICE\n", 1)[0]
    assert "tor $TOR_VERSION" in notice and "tor $TOR_PACKAGE" in notice
    assert "--enable-gpl" in notice and "texts/GPL-3.0.txt" in notice
    assert "https://archive.torproject.org/tor-package-archive/tor-$TOR_VERSION.tar.gz" in notice
    assert "tor_$TOR_PACKAGE.dsc" in notice and "tor_$TOR_VERSION.orig.tar.gz" in notice
    # The source files that vanish from deb.torproject.org are attached to the release, named and summed so.
    for name in ("tor_$TOR_ASSET.dsc", "tor_$TOR_ASSET.diff.gz", "tor_${TOR_ASSET}_amd64.deb", "$TOR_SOURCE_SHA256",
                 "$TOR_DSC_SHA256", "$TOR_DIFF_SHA256", "releases/tag/$TOR_RELEASE"):
        assert name in notice, name
    for name in ("TOR_SOURCE_SHA256", "TOR_DSC_SHA256", "TOR_DIFF_SHA256"):
        assert re.fullmatch(r"[0-9a-f]{64}", _pin(name)), name
    assert 'TOR_ASSET="${TOR_PACKAGE//\\~/.}" && TOR_ASSET="${TOR_ASSET//+/.}"' in BUILD
    assert "debian-tor-$TOR_VERSION-1" in notice
    assert "A3C4 F0F9 79CA A22C\nDBA8 F512 EE8C BC9E 886D DD89" in notice
    from davibemanager.sync.tor import BUNDLED_LIBRARIES
    for library in BUNDLED_LIBRARIES:
        assert library in notice, library
    for file, _sum in _library_debs():
        name, version = file.split("_")[:2]
        assert f" {name} (" in notice, name
        assert version in notice, file


def test_the_licence_texts_the_notice_names_are_committed_and_installed():
    """The texts the libraries' copyright files name from /usr/share/common-licenses, Debian's, committed: the
    notice doesn't depend on the builder's base-files."""
    notice = BUILD.split('cat > "$LICENCES/NOTICE.txt" <<NOTICE\n', 1)[1].split("\nNOTICE\n", 1)[0]
    named = set(re.findall(r"\b([A-Za-z][A-Za-z0-9]*-[0-9.]+)\.txt\b", notice))
    committed = {path.stem for path in (PACKAGING / "licenses" / "tor").glob("*.txt")}
    assert named == committed == {"Apache-2.0", "Artistic-1.0", "CC0-1.0", "GPL-1.0", "GPL-2.0", "GPL-3.0",
                                  "LGPL-2.0", "LGPL-2.1"}
    assert 'install -m 644 "$P"/licenses/tor/*.txt "$LICENCES/texts/"' in BUILD
    assert "/usr/share/common-licenses/$" not in BUILD


FAKE_CURL = """#!/bin/sh
# curl as fetch_any calls it: the URL is the last argument, -o names the file.
out=""; prev=""
for arg in "$@"; do [ "$prev" = "-o" ] && out="$arg"; prev="$arg"; url="$arg"; done
echo "$url" >> "$FAKE_LOG"
case "$url" in
  *gone*) exit 22 ;;
  *wrong*) printf 'not the package' > "$out" ;;
  *) printf 'the tor package' > "$out" ;;
esac
"""


def _fetch_any(tmp_path, *urls):
    """build.sh's fetch_any, on its own, with a stand-in curl: (the run, the file, the addresses asked)."""
    function = re.search(r"^fetch_any\(\) \{.*?^\}\n", BUILD, re.M | re.S)
    assert function, "build.sh has no fetch_any"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    curl = bin_dir / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o755)
    log = tmp_path / "asked.log"
    log.write_text("")
    target = tmp_path / "cache" / "debs" / "tor.deb"
    target.unlink(missing_ok=True)
    import hashlib
    pinned = hashlib.sha256(b"the tor package").hexdigest()
    done = subprocess.run(["bash", "-c", function.group(0) + 'fetch_any "$@"', "fetch_any", str(target), pinned, *urls],
                          env={"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_LOG": str(log)},
                          capture_output=True, text=True, timeout=60)
    return done, target, log.read_text().split()


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("sha256sum"), reason="bash and sha256sum")
def test_tor_comes_from_its_fallback_when_the_primary_is_gone_its_sum_still_held(tmp_path):
    """deb.torproject.org keeps only the current tor: once it has gone, the copy on DA Vibe Manager's own release
    is fetched, and only a file with the pinned sum is used."""
    done, target, asked = _fetch_any(tmp_path, "https://primary/gone.deb", "https://release/tor.deb")
    assert done.returncode == 0, done.stderr
    assert target.read_bytes() == b"the tor package"
    assert asked == ["https://primary/gone.deb", "https://release/tor.deb"]
    assert "couldn't be fetched; trying the next address" in done.stderr
    # A primary that gives another file: refused, and the fallback's taken.
    done, target, asked = _fetch_any(tmp_path, "https://primary/wrong.deb", "https://release/tor.deb")
    assert done.returncode == 0 and target.read_bytes() == b"the tor package"
    assert "isn't the one pinned" in done.stderr
    # Neither has it: the build stops, and nothing is left to be taken for it.
    done, target, _asked = _fetch_any(tmp_path, "https://primary/gone.deb", "https://release/wrong.deb")
    assert done.returncode == 1 and not target.exists()
    assert "no address gave tor.deb with its pinned sum" in done.stderr
    # The primary has it: the fallback is never asked.
    done, target, asked = _fetch_any(tmp_path, "https://primary/tor.deb", "https://release/tor.deb")
    assert done.returncode == 0 and asked == ["https://primary/tor.deb"]


def test_the_fallback_is_this_projects_own_release_asset_named_as_github_keeps_it():
    fallback, deb = _pin("TOR_FALLBACK_URL"), _pin("TOR_DEB")
    assert fallback.startswith("https://github.com/DigitalArchon/DAVibeManager/releases/download/v")
    asset = fallback.rsplit("/", 1)[1]
    assert asset == deb.replace("~", ".").replace("+", "."), asset
    assert "~" not in asset and "+" not in asset


def test_the_checker_reads_the_pins_it_checks():
    check = (PACKAGING / "check-tor-debs.sh").read_text()
    assert 'source "$HERE/pins.sh"' in check
    for name in ("TOR_ARCHIVE_KEY", "TOR_DEB", "TOR_SHA256", "TOR_LIBRARY_DEBS", "TOR_DSC_SHA256", "TOR_DIFF_SHA256",
                 "TOR_SOURCE_SHA256"):
        assert f"${name}" in check or f"${{{name}" in check, name
    assert "gpgv --keyring" in check
    # the source files the notice names, against the Sources index the signed InRelease gives
    assert 'index "$WORK/tor.InRelease" main/source/Sources.gz' in check
    for name in ("tor_$TOR_PACKAGE.dsc", "tor_$TOR_PACKAGE.diff.gz", "tor_$TOR_VERSION.orig.tar.gz"):
        assert name in check, name


def test_the_v3_verifier_ships_in_a_folder_of_its_own(tmp_path):
    """tinfoil 0.16.1 alone, by hash, in usr/lib/tinfoil-v3 (it can't share a process with the relay's 0.15.0); its
    requirements the app's own; checked in the build on the recorded document, by the AppImage's own Python as the app
    runs it; compiled and its RECORD kept true with the rest; and always the AppImage's own, whatever the environment
    says, which is kept from the programs DA Vibe Manager starts (hostenv) and given to test-locked.sh's run. (DA
    Toolkit's ccf2f9a, SealedLore's 34e1e97.)"""
    from davibemanager import hostenv
    locked = (ROOT / "packaging" / "test-locked.sh").read_text()
    assert 'TINFOIL_V3="$W/AppDir/usr/lib/tinfoil-v3"' in BUILD
    assert ('"$PY" -m pip install -q --no-compile --no-deps --require-hashes --only-binary :all: --target '
            '"$TINFOIL_V3" \\\n    -r "$P/tinfoil-v3.lock"') in BUILD
    alone = BUILD[BUILD.index("<<'TINFOIL_V3'\n"):BUILD.index("\nTINFOIL_V3\n")]
    assert '["tinfoil", "tinfoil-0.16.1.dist-info"]' in alone and "wanted.specifier.contains" in alone
    check = BUILD[BUILD.index("<<'V3CHECK'\n"):BUILD.index("\nV3CHECK\n")]
    assert "tinfoil_v3.verify(" in check and "sealing_key(facts)" in check
    assert 'md.version("tinfoil") != "0.15.0"' in check and '"$PY" -I -B - "$TINFOIL_V3"' in BUILD
    # checked before the bytecode is cleared away, and compiled and recorded with the rest after
    assert BUILD.index("<<'V3CHECK'") < BUILD.index("-name __pycache__ -type d -prune -exec rm -rf")
    assert '"$W/AppDir/usr/python/lib" "$TINFOIL_V3" >/dev/null' in BUILD
    assert 'site-packages "$TINFOIL_V3"\n' in BUILD
    assert 'export DAVIBEMANAGER_TINFOIL_V3="$HERE/usr/lib/tinfoil-v3"\n' in APPRUN
    script = APPRUN.replace('exec "$HERE/usr/python/bin/python3"', ': #') + '\necho "$DVM_APPRUN_SET"\n'
    run = tmp_path / "AppRun"
    run.write_text(script)
    said = subprocess.run(["sh", str(run)], env={"PATH": os.environ.get("PATH", ""),
                                                 "DAVIBEMANAGER_TINFOIL_V3": "/somewhere/else"},
                          capture_output=True, text=True).stdout.split()
    assert "DAVIBEMANAGER_TINFOIL_V3" in said and "DAVIBEMANAGER_TINFOIL_V3" in hostenv.APPRUN_VARS
    assert 'export DAVIBEMANAGER_TINFOIL_V3="$WORK/squashfs-root/usr/lib/tinfoil-v3"' in locked
