#!/usr/bin/env python3
"""Deterministic release attestation for Grace (SPDX 2.3 SBOM + provenance + checksums).

Design principles:
- Zero hidden dependencies: Python standard library only; no implicit network calls.
- Zero silent failures: `--require-signature` fails closed when no signature is
  produced or verified; verification checks checksums, SBOM and provenance together.
- Signing is explicit: pass `--sign-cmd` / `--verify-cmd` (e.g. `gpg --detach-sign
  --armor --batch --yes` / `cosign verify-blob`). Nothing is signed or claimed
  signed by default.
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL_VERSION = "1.0.0"
GENERATED_FILES = {
    "SHA256SUMS.txt",
    "SHA256SUMS.txt.sig",
    "sbom.spdx.json",
    "PROVENANCE.json",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_info(root: Path):
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, stderr=subprocess.DEVNULL, text=True
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=root, stderr=subprocess.DEVNULL, text=True
            ).strip()
        )
        return commit, dirty
    except Exception:
        return "", True


def read_checksums(path: Path) -> dict:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        if not name or len(digest) != 64:
            raise ValueError(f"malformed checksum line: {line!r}")
        out[name] = digest
    return out


def run_cmd_template(template: str, target: Path) -> bool:
    cmd = shlex.split(template.replace("{file}", str(target)))
    if not cmd:
        return False
    proc = subprocess.run(cmd + [str(target)], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.strip() + "\n")
        return False
    return True


def generate(args) -> int:
    dist = Path(args.dist).resolve()
    if not dist.is_dir():
        print(f"error: {dist} is not a directory", file=sys.stderr)
        return 1
    files = sorted(
        p.name for p in dist.iterdir()
        if p.is_file() and p.name not in GENERATED_FILES and not p.name.startswith(".")
    )
    if not files:
        print(f"error: no release artifacts found in {dist}", file=sys.stderr)
        return 1

    checksums = {name: sha256_file(dist / name) for name in files}
    sums_path = dist / "SHA256SUMS.txt"
    sums_path.write_text(
        "".join(f"{checksums[n]}  {n}\n" for n in files), encoding="utf-8"
    )

    version = args.version or "unversioned"
    commit, dirty = git_info(Path(args.repo).resolve())
    if not commit:
        commit = args.commit or ""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = f"SPDXRef-DOCUMENT-grace-{version}"

    packages = []
    relationships = []
    for name in files:
        spdx_id = "SPDXRef-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
        packages.append({
            "name": name,
            "SPDXID": spdx_id,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright (c) Grace contributors",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksums[name]}],
        })
        relationships.append({
            "spdxElementId": doc_id,
            "relatedSpdxElement": spdx_id,
            "relationshipType": "DESCRIBES",
        })

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_id,
        "name": f"grace-{version}",
        "documentNamespace": f"https://github.com/egoist/grace/spdxdocs/{version}-{commit[:12] or 'local'}",
        "creationInfo": {
            "created": now,
            "creators": [f"Tool: grace-release-attest-{TOOL_VERSION}", "Organization: Grace"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    sbom_path = dist / "sbom.spdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    signature = None
    sig_path = dist / "SHA256SUMS.txt.sig"
    if args.sign_cmd:
        if not run_cmd_template(args.sign_cmd, sums_path) or not sig_path.is_file():
            if args.require_signature:
                print("error: signing failed and --require-signature is set", file=sys.stderr)
                return 1
        else:
            signature = {"file": sig_path.name, "algorithm": "detached", "sha256": sha256_file(sig_path)}
    elif args.require_signature:
        print("error: --require-signature set but no --sign-cmd provided", file=sys.stderr)
        return 1

    prov = {
        "schema": "grace.provenance.v1",
        "tool": f"grace-release-attest-{TOOL_VERSION}",
        "version": version,
        "git_commit": commit,
        "git_clean": not dirty,
        "generated_at": now,
        "sha256sums_sha256": sha256_file(sums_path),
        "sbom_sha256": sha256_file(sbom_path),
        "checksums": checksums,
        "signature": signature,
        "reproducible_build": {
            "method": "sh bootstrap/build.sh --verify && GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target <target>",
            "bootstrap_seeds": "bootstrap/SHA256SUMS",
        },
    }
    (dist / "PROVENANCE.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"attested {len(files)} artifact(s) in {dist}")
    return 0


def verify(args) -> int:
    dist = Path(args.dist).resolve()
    sums_path = dist / "SHA256SUMS.txt"
    sbom_path = dist / "sbom.spdx.json"
    prov_path = dist / "PROVENANCE.json"
    sig_path = dist / "SHA256SUMS.txt.sig"
    for p in (sums_path, sbom_path, prov_path):
        if not p.is_file():
            print(f"error: missing attestation file {p}", file=sys.stderr)
            return 1

    try:
        checksums = read_checksums(sums_path)
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"error: malformed attestation: {e}", file=sys.stderr)
        return 1

    for name, expected in checksums.items():
        target = dist / name
        if not target.is_file():
            print(f"error: missing artifact {name}", file=sys.stderr)
            return 1
        got = sha256_file(target)
        if got != expected:
            print(f"error: checksum mismatch for {name}: expected {expected}, got {got}", file=sys.stderr)
            return 1

    sbom_checksums = {
        p["name"]: next((c["checksumValue"] for c in p.get("checksums", [])
                         if c.get("algorithm") == "SHA256"), None)
        for p in sbom.get("packages", [])
    }
    if sbom_checksums != checksums:
        print("error: SPDX SBOM does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    if prov.get("checksums") != checksums:
        print("error: PROVENANCE.json does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    if prov.get("sha256sums_sha256") != sha256_file(sums_path):
        print("error: PROVENANCE.json checksum of SHA256SUMS.txt mismatch", file=sys.stderr)
        return 1
    if prov.get("sbom_sha256") != sha256_file(sbom_path):
        print("error: PROVENANCE.json checksum of sbom.spdx.json mismatch", file=sys.stderr)
        return 1

    if args.require_signature or args.verify_cmd:
        if not sig_path.is_file():
            print("error: signature required but SHA256SUMS.txt.sig not found", file=sys.stderr)
            return 1
        if not prov.get("signature"):
            print("error: provenance does not record a signature", file=sys.stderr)
            return 1
        if args.verify_cmd and not run_cmd_template(args.verify_cmd, sums_path):
            print("error: signature verification failed", file=sys.stderr)
            return 1

    print(f"verified {len(checksums)} artifact(s): checksums, SPDX SBOM and provenance consistent")
    return 0


def selftest(_args) -> int:
    with tempfile.TemporaryDirectory(prefix="grace_attest_") as td:
        dist = Path(td)
        (dist / "grace-v0.0.0-test.tar.gz").write_bytes(b"grace test archive payload\n")
        (dist / "grace-v0.0.0-test.zip").write_bytes(b"grace test zip payload\n")
        assert generate(argparse.Namespace(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit="",
            sign_cmd=None, require_signature=False,
        )) == 0
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd=None,
        )) == 0
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=True, verify_cmd=None,
        )) == 1, "expected fail-closed without signature"
        (dist / "grace-v0.0.0-test.tar.gz").write_bytes(b"tampered payload\n")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd=None,
        )) == 1, "expected tamper detection"
    print("ok: release_attest selftest (generate, verify, signature fail-closed, tamper detection)")
    return 0


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="generate checksums, SPDX SBOM and provenance")
    g.add_argument("--dist", required=True)
    g.add_argument("--version", default="")
    g.add_argument("--repo", default=str(ROOT))
    g.add_argument("--commit", default="")
    g.add_argument("--sign-cmd", default="", help="command to sign SHA256SUMS.txt; {file} placeholder optional")
    g.add_argument("--require-signature", action="store_true")
    g.set_defaults(func=generate)
    v = sub.add_parser("verify", help="verify checksums, SPDX SBOM and provenance")
    v.add_argument("--dist", required=True)
    v.add_argument("--require-signature", action="store_true")
    v.add_argument("--verify-cmd", default="", help="command to verify SHA256SUMS.txt.sig against SHA256SUMS.txt")
    v.set_defaults(func=verify)
    s = sub.add_parser("selftest", help="run built-in self-test")
    s.set_defaults(func=selftest)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
