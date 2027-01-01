# Releasing Grace

Grace releases are built **locally** and published directly to [GitHub Releases](https://github.com/egoist/grace/releases) using the GitHub CLI (`gh`).

Because the self-hosted Grace compiler emits x86-64 and ARM64 machine code and writes ELF, Mach-O (including ad-hoc `LC_CODE_SIGNATURE`), and PE executables directly without an external C compiler or linker, a single local machine can build and package all release binaries and bootstrap seeds in one pass.

## Prerequisites

- Clean `master` checkout with up-to-date commits
- POSIX shell utilities: `tar`, `gzip`, `zip`, `sha256sum` (or `shasum`), `file`
- Authenticated GitHub CLI (`gh auth status`) with write access to `egoist/grace`

## Release Checklist

Set the target release version once:

```sh
VERSION="0.5.3"
TAG="v${VERSION}"
```

### 1. Bump Version & Sync Documentation

Update the version string across the repository:

- `package.grace` (`version: "<VERSION>"`)
- `compiler/embedded.grace` (`pub const GRACE_VERSION: str = "<VERSION>"`)
- `std/sse.grace` (`User-Agent: Grace/<VERSION>`)
- `site/components.grace` (footer string `Grace <VERSION>`)
- `GRACE.md` (status version annotations)
- `DESIGN.md` (status version annotations and release highlights under §6)

### 2. Build & Refresh Bootstrap Seeds

Build the updated compiler on the host, then cross-compile all 6 host bootstrap seeds and regenerate `bootstrap/SHA256SUMS`:

```sh
sh bootstrap/build.sh
./build/grace --version   # verify it prints the new version

for pair in \
  "linux-x64:x86_64-unknown-linux-gnu" \
  "linux-arm64:aarch64-unknown-linux-gnu" \
  "macos-x64:x86_64-apple-darwin" \
  "macos-arm64:aarch64-apple-darwin" \
  "windows-x64:x86_64-pc-windows-gnu" \
  "windows-arm64:aarch64-pc-windows-gnu"
do
  host="${pair%%:*}"
  triple="${pair#*:}"
  out="build/seed-${host}"
  case "$host" in windows-*) out="${out}.exe" ;; esac
  GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target "$triple" -o "$out"
  gzip -9 -n -c "$out" > "bootstrap/grace_stage0.${host}.gz"
  rm -f "$out"
done

(cd bootstrap && sha256sum grace_stage0.*.gz | sort -k2 > SHA256SUMS)
```

### 3. Verify Locally

Run the full self-compilation fixed-point verification, website doc check, quality gate, and cross-target format check against the refreshed seeds:

```sh
sh bootstrap/build.sh --verify
./build/grace check site/app.grace
sh tools/ci_check.sh
sh tools/verify_cross.sh
```

Ensure every check passes with zero failures.

### 4. Commit, Tag, and Push

Commit the version bump, docs sync, and refreshed bootstrap seeds, create an annotated tag, and push both `master` and the tag:

```sh
git add -A
git commit -m "Release ${TAG}: <short summary>"
git tag -a "${TAG}" -m "Grace ${TAG}"
git push origin master "${TAG}"
```

### 5. Build Release Archives & Checksums

Cross-compile all 8 release targets from the verified `./build/grace` compiler, inspect each binary with `file`, package `.tar.gz` / `.zip` archives, and generate `SHA256SUMS.txt`:

```sh
REL_DIR="$PWD/build/release/${TAG}"
STAGE_DIR="${REL_DIR}/stage"
DIST_DIR="${REL_DIR}/dist"
rm -rf "${REL_DIR}"
mkdir -p "${STAGE_DIR}" "${DIST_DIR}"

for target in \
  x86_64-unknown-linux-gnu \
  x86_64-unknown-linux-musl \
  aarch64-unknown-linux-gnu \
  aarch64-unknown-linux-musl \
  x86_64-apple-darwin \
  aarch64-apple-darwin \
  x86_64-pc-windows-gnu \
  aarch64-pc-windows-gnu
do
  case "$target" in
    *-windows-*) bin_name="grace.exe" ;;
    *)           bin_name="grace" ;;
  esac

  target_stage="${STAGE_DIR}/${target}"
  mkdir -p "${target_stage}"
  GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target "$target" -o "${target_stage}/${bin_name}"
  chmod +x "${target_stage}/${bin_name}"
  file "${target_stage}/${bin_name}"

  if [ "$bin_name" = "grace.exe" ]; then
    (cd "${target_stage}" && zip -q "${DIST_DIR}/grace-${TAG}-${target}.zip" "${bin_name}")
  else
    tar -czf "${DIST_DIR}/grace-${TAG}-${target}.tar.gz" -C "${target_stage}" "${bin_name}"
  fi
done

# Generate SHA256SUMS.txt, SPDX 2.3 SBOM, and PROVENANCE.json attestation.
# Signing is explicit: pass --sign-cmd (and --require-signature for release gating).
# SHA256SUMS.txt.sig is a detached signature over SHA256SUMS.txt (all archive digests).
python3 tools/release_attest.py generate --dist "${DIST_DIR}" --version "${TAG}" \
  --require-signature \
  --sign-cmd "gpg --detach-sign --armor --batch --yes --local-user ${SIGNING_KEY_ID} --output {file}.sig {file}"
cat "${DIST_DIR}/SHA256SUMS.txt"
python3 tools/release_attest.py verify --dist "${DIST_DIR}" --require-signature \
  --verify-cmd "gpg --verify {sig} {file}"
```

Verify the native host binary prints the expected version:

```sh
# Example on Linux x86-64:
"${STAGE_DIR}/x86_64-unknown-linux-gnu/grace" --version
```

### 6. Publish Directly to GitHub Releases

Upload all archives and `SHA256SUMS.txt` directly to GitHub Releases:

```sh
gh release create "${TAG}" "${DIST_DIR}"/* \
  --title "Grace ${TAG}" \
  --generate-notes
```

For pre-releases (tags containing `-`, e.g. `v0.6.0-rc.1`), pass `--prerelease`. To replace assets on an existing release, use:

```sh
gh release upload "${TAG}" "${DIST_DIR}"/* --clobber
```

Verify the published release and assets:

```sh
gh release view "${TAG}"
```

If no signing key is configured, omit `--sign-cmd` and `--require-signature`; `PROVENANCE.json` then records `"signature": null` and the release is explicitly unsigned. Never claim a signature that was not produced. `SHA256SUMS.txt.sig` cryptographically covers `SHA256SUMS.txt` (all release archive digests); `PROVENANCE.json` and `sbom.spdx.json` are cross-checked for consistency against `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` by `release_attest.py verify` (they are not separately signed). Consumers can verify any release with `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "gpg --verify {sig} {file}"`.

## Release Asset Naming

| Target | Archive | Binary Inside |
| --- | --- | --- |
| Linux x86-64 (glibc) | `grace-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | `grace` |
| Linux x86-64 (musl) | `grace-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz` | `grace` |
| Linux ARM64 (glibc) | `grace-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` | `grace` |
| Linux ARM64 (musl) | `grace-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz` | `grace` |
| macOS x86-64 | `grace-vX.Y.Z-x86_64-apple-darwin.tar.gz` | `grace` |
| macOS ARM64 | `grace-vX.Y.Z-aarch64-apple-darwin.tar.gz` | `grace` |
| Windows x86-64 | `grace-vX.Y.Z-x86_64-pc-windows-gnu.zip` | `grace.exe` |
| Windows ARM64 | `grace-vX.Y.Z-aarch64-pc-windows-gnu.zip` | `grace.exe` |
| Checksums | `SHA256SUMS.txt` | SHA-256 digests for all 8 archives |
| SBOM | `sbom.spdx.json` | SPDX 2.3 JSON bill of materials |
| Provenance | `PROVENANCE.json` | Git commit, SBOM/checksum digests, signature record and reproducible build method |
| Detached signature | `SHA256SUMS.txt.sig` | Optional explicit signature over `SHA256SUMS.txt` |
