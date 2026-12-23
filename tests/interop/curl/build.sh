#!/usr/bin/env bash
# Builds the curl that tests/interop/curl/interop_test.py drives: curl with its
# experimental HTTP/3 proxy support, on ngtcp2 and nghttp3, statically linked
# into <prefix>/bin/curl.
#
# The feature is a build-time option that is off by default
# (`USE_PROXY_HTTP3`, curl's docs/EXPERIMENTAL.md), and it needs ngtcp2 with
# OpenSSL's QUIC API, which is in OpenSSL 3.5 and newer. All four pieces are
# built here from pinned sources, so the build is the same on the runner and
# on a development host and asks neither which OpenSSL it has or where. The
# runner image of 2026-11 carries OpenSSL 3.5.5, so building OpenSSL is a
# choice for that sameness and not a need of the runner:
#
#   OpenSSL  a release tarball, checked against the SHA-256 below
#   nghttp3  a release tarball, checked against the SHA-256 below
#   ngtcp2   a release tarball, checked against the SHA-256 below
#   curl     a release tarball, checked against the SHA-256 below
#
# curl is 8.24.0 or newer because 8.23.0 cannot open a CONNECT-UDP tunnel
# through a proxy that asks for credentials: it writes `:protocol` after
# `proxy-authorization`, and RFC 9114 section 4.3 has "All pseudo-header fields
# MUST appear in the header section before regular header fields", so volto
# resets the stream. 8.24.0 carries curl's fix of that order, commit
# 155f6f76c7.
#
# Usage: build.sh <prefix>
#
# A finished build leaves <prefix>/.stamp holding the SHA-256 of this script.
# A run that finds the stamp of the same script and a curl that reports the
# feature does nothing, so the CI cache and a second local run cost no build.
# A cold build takes several minutes. It needs a C compiler, make, perl, cmake,
# curl and shasum, which the runner and a development host have.
set -euo pipefail

OPENSSL_VERSION=4.1.1
OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
NGHTTP3_VERSION=1.20.0
NGHTTP3_SHA256=f1a1e398cf4351e9f9949165cb8e5051888762e1c69dc0b0d47deb348d1d7864
NGTCP2_VERSION=1.27.0
NGTCP2_SHA256=47a45831928b84f6829834326820b25ecc5728a4971dd1b0cbd7dd4aed99c4d7
CURL_VERSION=8.24.0
CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174

if [ $# -ne 1 ]; then
    echo "usage: $0 <prefix>" >&2
    exit 2
fi
mkdir -p "$1"
PREFIX="$(cd "$1" && pwd)"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
STAMP="$PREFIX/.stamp"
WANT="$(shasum -a 256 "$SELF" | cut -d' ' -f1)"

# The feature line is asked of the binary itself, so a stamp beside a curl
# that no longer runs (a removed system library, a restored cache from another
# image) is not believed.
version="$("$PREFIX/bin/curl" --version 2>/dev/null || true)"
if [ "$(cat "$STAMP" 2>/dev/null)" = "$WANT" ] \
    && grep -q 'proxy-HTTP3' <<< "$version"; then
    echo "curl with HTTP/3 proxy support is already built in $PREFIX"
    exit 0
fi

JOBS="${CURL_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN)}"
BUILD="$PREFIX.build"
rm -rf "$BUILD" "$PREFIX"
mkdir -p "$BUILD" "$PREFIX"

# Each step's output goes to a log of its own, printed only when the step
# fails: a green build is four lines, and a red one shows the step that broke.
step() {
    local name="$1"
    shift
    echo "build.sh: $name"
    if ! "$@" > "$BUILD/$name.log" 2>&1; then
        echo "build.sh: $name failed" >&2
        tail -n 60 "$BUILD/$name.log" >&2
        exit 1
    fi
}

# Downloads <url> and unpacks it into $BUILD/<name>, after its SHA-256 matched.
fetch() {
    local name="$1" url="$2" sha256="$3"
    local archive="$BUILD/$name.tar"
    curl -fsSL --retry 3 -o "$archive" "$url"
    echo "$sha256  $archive" | shasum -a 256 -c - > /dev/null
    mkdir -p "$BUILD/$name"
    tar -xf "$archive" -C "$BUILD/$name" --strip-components=1
}

fetch openssl \
    "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
    "$OPENSSL_SHA256"
fetch nghttp3 \
    "https://github.com/ngtcp2/nghttp3/releases/download/v$NGHTTP3_VERSION/nghttp3-$NGHTTP3_VERSION.tar.xz" \
    "$NGHTTP3_SHA256"
fetch ngtcp2 \
    "https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.xz" \
    "$NGTCP2_SHA256"
fetch curl \
    "https://github.com/curl/curl/releases/download/curl-${CURL_VERSION//./_}/curl-$CURL_VERSION.tar.xz" \
    "$CURL_SHA256"

# OpenSSL: the libraries and headers only. `--libdir=lib` because the default
# on a 64-bit Linux is lib64, where the builds below would not look.
(
    cd "$BUILD/openssl"
    step openssl-configure ./Configure --prefix="$PREFIX" --libdir=lib \
        no-shared no-tests no-docs
    step openssl-build make -j"$JOBS" build_libs
    step openssl-install make install_dev
)

# The three CMake builds find OpenSSL, and curl finds the other two, in the
# prefix and nowhere else.
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
COMMON=(
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_INSTALL_PREFIX="$PREFIX"
    -DCMAKE_INSTALL_LIBDIR=lib
    -DCMAKE_PREFIX_PATH="$PREFIX"
    -DOPENSSL_ROOT_DIR="$PREFIX"
    -DOPENSSL_USE_STATIC_LIBS=ON
    -DBUILD_TESTING=OFF
)

step nghttp3-configure cmake -S "$BUILD/nghttp3" -B "$BUILD/nghttp3/out" "${COMMON[@]}" \
    -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON
step nghttp3-build cmake --build "$BUILD/nghttp3/out" --parallel "$JOBS" --target install

step ngtcp2-configure cmake -S "$BUILD/ngtcp2" -B "$BUILD/ngtcp2/out" "${COMMON[@]}" \
    -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
    -DENABLE_OPENSSL=ON
step ngtcp2-build cmake --build "$BUILD/ngtcp2/out" --parallel "$JOBS" --target install

# curl: HTTP and HTTPS over the three libraries above, and nothing the suite
# does not use, so the build asks the host for no other library.
step curl-configure cmake -S "$BUILD/curl" -B "$BUILD/curl/out" "${COMMON[@]}" \
    -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
    -DCURL_USE_OPENSSL=ON -DUSE_NGTCP2=ON -DUSE_PROXY_HTTP3=ON \
    -DUSE_NGHTTP2=OFF -DUSE_LIBIDN2=OFF -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF \
    -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF -DCURL_DISABLE_LDAP=ON \
    -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF -DENABLE_CURL_MANUAL=OFF \
    -DBUILD_EXAMPLES=OFF
step curl-build cmake --build "$BUILD/curl/out" --parallel "$JOBS" --target install

version="$("$PREFIX/bin/curl" --version)"
if ! grep -q 'proxy-HTTP3' <<< "$version"; then
    echo "build.sh: the curl that was built does not report proxy-HTTP3" >&2
    printf '%s\n' "$version" >&2
    exit 1
fi
printf '%s\n' "${version%%$'\n'*}"

rm -rf "$BUILD"
echo "$WANT" > "$STAMP"
