#!/bin/sh
# Execute Grace-built binaries on real target environments and verify exit status.
#
# Covers the targets that can be executed without dedicated device runners:
#   - macos-arm64  : native execution on an Apple Silicon Mac
#   - macos-x64    : Rosetta 2 on an Apple Silicon Mac
#   - linux-x64 / linux-arm64 : Docker with --platform (static ELF, alpine base)
#   - android-arm64: Docker --platform linux/arm64 (static PIE ELF)
#   - ios-sim      : xcrun simctl spawn on a booted iOS Simulator (macOS only)
#   - windows-x64 / windows-arm64 : native PE execution on a Windows host
# Missing runtimes are reported as `skipped` rather than failing the script.
# Physical iOS arm64 still requires a dedicated device runner.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
GRACE="${GRACE:-$ROOT/build/grace}"
if [ ! -x "$GRACE" ]; then
    echo "error: $GRACE not found; run 'sh bootstrap/build.sh' first" >&2
    exit 1
fi

OUT="$(mktemp -d)"
booted_udid=""
cleanup() {
    rm -rf "$OUT"
    if [ -n "$booted_udid" ]; then
        xcrun simctl shutdown "$booted_udid" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

SRC="$OUT/probe.grace"
cat > "$SRC" <<'EOF'
fn main() -> i64 { 42 }
EOF

check_exit() {
    label="$1"
    shift
    set +e
    "$@" >/dev/null 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 42 ]; then
        echo "FAIL: $label exited $rc (expected 42)" >&2
        return 1
    fi
    echo "ok: $label -> exit 42"
}

build_target() {
    target="$1"
    out="$OUT/probe-$target"
    case "$target" in windows-*) out="$out.exe" ;; esac
    "$GRACE" build "$SRC" --target "$target" -o "$out" >/dev/null
    printf '%s' "$out"
}

echo "==> Target-side execution checks"

host_os="$(uname -s)"
host_arch="$(uname -m)"
if [ "$host_os" = Darwin ] && [ "$host_arch" = arm64 ]; then
    bin="$(build_target macos-arm64)"
    check_exit "macos-arm64 (native)" "$bin"
    bin="$(build_target macos-x64)"
    check_exit "macos-x64 (rosetta)" "$bin"
else
    echo "skipped: macos-arm64 / macos-x64 (requires Apple Silicon host)"
fi

# Docker Linux targets are covered on Linux/macOS hosts with a Linux container engine.
# On Windows hosts, Git Bash /tmp paths cannot be bind-mounted verbatim and Docker
# Desktop may run in Windows-container mode.
case "$host_os" in
    MINGW*|MSYS*|CYGWIN*) docker_host_ok=0 ;;
    *) docker_host_ok=1 ;;
esac
if [ "$docker_host_ok" = 1 ] && command -v docker >/dev/null 2>&1 &&
   [ "$(docker info --format '{{.OSType}}' 2>/dev/null || true)" = "linux" ]; then
    for spec in "linux-x64:linux/amd64" "linux-arm64:linux/arm64" "android-arm64:linux/arm64"; do
        target="${spec%%:*}"
        platform="${spec##*:}"
        bin="$(build_target "$target")"
        check_exit "$target (docker $platform)" \
            docker run --rm --platform "$platform" -v "$bin:/app/bin:ro" alpine /app/bin
    done
else
    echo "skipped: linux-x64 / linux-arm64 / android-arm64 (requires Linux Docker engine on non-Windows host)"
fi

if [ "$host_os" = Darwin ] && command -v xcrun >/dev/null 2>&1; then
    udid="$(xcrun simctl list devices | grep '(Booted)' | grep -m1 -oE '\([0-9A-Fa-f-]{36}\)' | tr -d '()' || true)"
    if [ -z "$udid" ]; then
        udid="$(xcrun simctl list devices available | grep -m1 -oE '\([0-9A-Fa-f-]{36}\)' | tr -d '()' || true)"
        if [ -n "$udid" ]; then
            xcrun simctl boot "$udid" >/dev/null 2>&1 || true
            booted_udid="$udid"
        fi
    fi
    if [ -n "$udid" ] && xcrun simctl list devices | grep -q "$udid) (Booted)"; then
        bin="$(build_target ios-sim)"
        check_exit "ios-sim (simctl $udid)" xcrun simctl spawn "$udid" "$bin"
    else
        echo "skipped: ios-sim (no bootable iPhone simulator)"
    fi
else
    echo "skipped: ios-sim (requires macOS + Xcode simctl)"
fi

case "$host_os" in
    MINGW*|MSYS*|CYGWIN*)
        if [ "$host_arch" = x86_64 ] || [ "$host_arch" = amd64 ]; then
            bin="$(build_target windows-x64)"
            check_exit "windows-x64 (native)" "$bin"
        else
            bin="$(build_target windows-arm64)"
            check_exit "windows-arm64 (native)" "$bin"
        fi
        ;;
    *)
        echo "skipped: windows-x64 / windows-arm64 (requires Windows host)"
        ;;
esac

echo "==> All available target-side executions passed (physical ios-arm64 not covered)"
