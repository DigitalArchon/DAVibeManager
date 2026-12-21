# Everything the AppImage build downloads, pinned. Change these deliberately: a new value means
# a different AppImage. (Sourced by build-appimage.sh on the host and build.sh in the container.)

# Ubuntu 24.04 base image, by digest; GLib 2.80 here is the oldest GLib the AppImage runs on
BASE_IMAGE="docker.io/library/ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3"
# build tools come from the Ubuntu archive as it was at this moment (snapshot.ubuntu.com)
APT_SNAPSHOT="20261022T000000Z"

# Python, from python-build-standalone (relocatable, built for old glibc); the sum is the one the
# release's SHA256SUMS gives. Bump it for CPython's security releases.
PBS_URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
PBS_SHA256="482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad"

# AppImage type 2 runtime, static (no libfuse2 needed on the host)
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64"
RUNTIME_SHA256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"

# Tor, for syncing the user's apps between their computers (sync/tor.py): the Tor Project's own
# package of tor for Ubuntu 22.04 (jammy), from deb.torproject.org, and the Ubuntu 22.04 packages of
# exactly the libraries it loads (BUNDLED_LIBRARIES in sync/tor.py), which build.sh puts beside it.
# The same files SealedLore pins, checked against the signed indexes (check-tor-debs.sh redoes it):
# the repository's InRelease signed by Tor's archive key (fingerprint TOR_ARCHIVE_KEY, the
# deb.torproject.org archive signing key, fetched over https from deb.torproject.org), Ubuntu's
# InRelease files by Ubuntu's archive key (Ubuntu Archive Automatic Signing Key (2018), F6EC B376
# 2474 EDA9 D21B 7022 8719 20D1 991B C93C), and each .deb's sum here the one its Packages index
# gives. Ubuntu's packages come from Launchpad's file store, which keeps every version (tor's own
# repository doesn't: TOR_FALLBACK_URL). Built with --enable-gpl (the onion services' proof-of-work
# defence), so that tor is GPL-3: the notice build.sh writes names its source. Bump it for tor's
# fixes.
TOR_VERSION="0.4.9.18"
TOR_DEB="tor_0.4.9.18-1~jammy+1_amd64.deb"
TOR_URL="https://deb.torproject.org/torproject.org/pool/main/t/tor/$TOR_DEB"
TOR_SHA256="190b8bfba80c31c0aa49aa7c8cfa2c59bf34373fe9b87e4a3168108ca99f3d54"
# deb.torproject.org keeps only the current tor: the same file, under a name GitHub keeps as it is
# (no "~" or "+"), is an asset of the DA Vibe Manager release that first carried it, tried when
# deb.torproject.org fails or no longer has it, so any tag can be rebuilt. Its sum is the same pin.
# A tor bump points this at the release it comes with, and that release uploads the file (and the
# Debian source's .dsc and .diff.gz the notice names: packaging/README.md).
TOR_FALLBACK_URL="https://github.com/DigitalArchon/DAVibeManager/releases/download/v0.1.0b22/tor_0.4.9.18-1.jammy.1_amd64.deb"
# The source the notice names (tor is GPL-3 here): Tor's tarball, and the Debian source package's
# .dsc and .diff.gz, by the sums the Sources index under the signed InRelease gives (the tarball
# is the Debian source's orig.tar.gz); the release above carries those two files too.
TOR_SOURCE_SHA256="d40321e3b9fadd8783e2c9d1606586592f2c65184b1c6e81d1fbe3fd586cdc59"
TOR_DSC_SHA256="405ece453e67ae42354b46300f2e13ce031937b1874e8b8a9214710cae4f1cb2"
TOR_DIFF_SHA256="ff51bf760a551436e5573f0acc68e362b3d9330072d592c0b59a13396f2dcbcb"
TOR_ARCHIVE_KEY="A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89"
UBUNTU_FILES="https://launchpad.net/ubuntu/+archive/primary/+files"
# The Ubuntu 22.04 packages of tor's libraries: file and sha256 (jammy, and jammy-updates where it
# has a newer one, as of Dec 19 2026: libevent's and OpenSSL's November security updates).
TOR_LIBRARY_DEBS=(
    "zlib1g_1.2.11.dfsg-2ubuntu9.2_amd64.deb 9dc17e51a1be2d9ed63b7b84ef0e4e29c5abe6f1bc62cb03e7181483cce8a2f2"
    "libevent-2.1-7_2.1.12-stable-1ubuntu0.3_amd64.deb 9caf67cf671fe535d3a708c50c4db6bdf701daae2973ed793a1f7c4f5d4cb5c5"
    "libssl3_3.0.2-0ubuntu1.31_amd64.deb b8ace115e360edf9e1da646a5a3c8f5fa8f721b9db613081a81634039b7a868e"
    "libsystemd0_249.11-0ubuntu3.23_amd64.deb ff02a85ba73f850cf7958d2867b34947c67a1072e2b2d1c108a8c6e23715624d"
    "liblzma5_5.2.5-2ubuntu1.2_amd64.deb a88fca7506963c443c42a578db6c35424336ae28abcdaa60c89f06d30aeb625b"
    "libzstd1_1.4.8+dfsg-3build1_amd64.deb ae7db00ce8b093e50c994518b90203544e063b4bc574836a048bb142b950b2c9"
    "libseccomp2_2.5.3-2ubuntu3~22.04.1_amd64.deb 25c63fd46d24f518f362c47c429b6918182875b0c58f7e2742aaa2d1e545bbac"
    "libcap2_2.44-1ubuntu0.22.04.3_amd64.deb c497efb7fa3cd19a7ff297d95c7c5d678063c80c9fc230c9d034a8ee02ca8446"
    "libgcrypt20_1.9.4-3ubuntu3.3_amd64.deb 8f16329a0aabf4900271a3687890721bbef307e60983acae5b92eeff12e799b3"
    "liblz4-1_1.9.3-2build2_amd64.deb ac9b54d0feb840345060c74fb687675c5e1eb2b195effafae38c5f9991041e98"
    "libgpg-error0_1.43-3_amd64.deb 1fbacdf9bd1e431cee874a697b339f6f925182bc79bba5a112b53669b33265c5"
)
