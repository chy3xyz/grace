#!/usr/bin/env python3
"""Deterministic release attestation for Grace (SPDX 2.3 SBOM + provenance + checksums).

Design principles:
- Zero hidden dependencies: Python standard library only; no implicit network calls.
- Zero silent failures: `--sign-cmd` always fails closed when signing fails or produces
  no signature; `--require-signature` fails closed when no signature is produced or
  verified; verification checks checksums, SBOM, provenance and signature consistency.
- Signing is explicit: pass `--sign-cmd` / `--verify-cmd` (e.g.
  `gpg --detach-sign --armor --batch --yes --output {file}.sig {file}` /
  `gpg --verify {sig} {file}`). Nothing is signed or claimed signed by default.
"""

from __future__ import annotations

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
HEX_CHARS = set("0123456789abcdefABCDEF")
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


def validate_artifact_name(name: str, dist: Path | None = None) -> Path | None:
    if not name or name in (".", ".."):
        raise ValueError(f"invalid artifact filename: {name!r}")
    if "/" in name or "\\" in name or Path(name).is_absolute():
        raise ValueError(f"path traversal or separator in artifact filename: {name!r}")
    if len(name) >= 2 and name[1] == ":":
        raise ValueError(f"drive-prefixed artifact filename not allowed: {name!r}")
    if ".." in Path(name).parts:
        raise ValueError(f"path traversal in artifact filename: {name!r}")
    if dist is not None:
        dist_resolved = dist.resolve()
        target = (dist_resolved / name).resolve()
        try:
            rel = target.relative_to(dist_resolved)
        except ValueError:
            raise ValueError(f"artifact path escapes dist directory: {name!r}")
        if target == dist_resolved or len(rel.parts) != 1:
            raise ValueError(f"artifact path must be a direct file in dist: {name!r}")
        return target
    return None


def read_checksums(path: Path, dist: Path | None = None) -> dict:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        if not sep or not name or len(digest) != 64 or any(c not in HEX_CHARS for c in digest):
            raise ValueError(f"malformed checksum line: {line!r}")
        validate_artifact_name(name, dist)
        if name in out:
            raise ValueError(f"duplicate checksum entry: {name!r}")
        out[name] = digest
    if not out:
        raise ValueError("SHA256SUMS.txt contains no artifact entries")
    return out


def run_cmd_template(template: str, target: Path, sig_path: Path | None = None) -> bool:
    try:
        raw_tokens = shlex.split(template, posix=(os.name != "nt"))
    except ValueError as e:
        print(f"error: invalid command template: {e}", file=sys.stderr)
        return False
    if not raw_tokens:
        return False
    if sig_path is None:
        sig_path = Path(f"{target}.sig")
    has_file_placeholder = False
    cmd = []
    for tok in raw_tokens:
        if os.name == "nt" and len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            tok = tok[1:-1]
        if "{file}" in tok:
            has_file_placeholder = True
            tok = tok.replace("{file}", str(target))
        if "{sig}" in tok:
            tok = tok.replace("{sig}", str(sig_path))
        cmd.append(tok)
    if not has_file_placeholder:
        cmd.append(str(target))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        print(f"error: failed to execute command {cmd[0]!r}: {e}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        if proc.stderr.strip():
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
    if args.commit:
        commit = args.commit
        _, dirty = git_info(Path(args.repo).resolve())
    else:
        commit, dirty = git_info(Path(args.repo).resolve())
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = "SPDXRef-DOCUMENT"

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
        if sig_path.exists():
            sig_path.unlink()
        if not run_cmd_template(args.sign_cmd, sums_path, sig_path):
            print("error: signing command failed", file=sys.stderr)
            return 1
        if not sig_path.is_file():
            print(f"error: signing command did not produce {sig_path.name}", file=sys.stderr)
            return 1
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
        checksums = read_checksums(sums_path, dist)
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"error: malformed attestation: {e}", file=sys.stderr)
        return 1

    if not isinstance(sbom, dict):
        print("error: malformed sbom.spdx.json: root must be a JSON object", file=sys.stderr)
        return 1
    if not isinstance(prov, dict):
        print("error: malformed PROVENANCE.json: root must be a JSON object", file=sys.stderr)
        return 1

    for name, expected in checksums.items():
        try:
            target = validate_artifact_name(name, dist)
        except ValueError as e:
            print(f"error: invalid artifact path in SHA256SUMS.txt: {e}", file=sys.stderr)
            return 1
        if target is None or not target.is_file():
            print(f"error: missing artifact {name}", file=sys.stderr)
            return 1
        got = sha256_file(target)
        if got != expected:
            print(f"error: checksum mismatch for {name}: expected {expected}, got {got}", file=sys.stderr)
            return 1

    try:
        if sbom.get("spdxVersion") != "SPDX-2.3" or sbom.get("SPDXID") != "SPDXRef-DOCUMENT":
            raise ValueError("invalid spdxVersion or document SPDXID (expected SPDX-2.3 / SPDXRef-DOCUMENT)")
        pkgs = sbom.get("packages")
        if not isinstance(pkgs, list):
            raise ValueError("packages must be a JSON list")
        sbom_checksums = {}
        for p in pkgs:
            if not isinstance(p, dict):
                raise ValueError("each package entry must be a JSON object")
            pname = p.get("name")
            if not isinstance(pname, str) or not pname:
                raise ValueError("package entry missing non-empty string name")
            if pname in sbom_checksums:
                raise ValueError(f"duplicate package entry {pname!r}")
            cs_list = p.get("checksums")
            if not isinstance(cs_list, list):
                raise ValueError(f"package {pname!r} checksums must be a JSON list")
            val = None
            for c in cs_list:
                if not isinstance(c, dict):
                    raise ValueError(f"package {pname!r} checksum entry must be a JSON object")
                if c.get("algorithm") == "SHA256":
                    cval = c.get("checksumValue")
                    if not isinstance(cval, str):
                        raise ValueError(f"package {pname!r} checksumValue must be a string")
                    val = cval
                    break
            sbom_checksums[pname] = val
    except Exception as e:
        print(f"error: malformed sbom.spdx.json: {e}", file=sys.stderr)
        return 1

    if sbom_checksums != checksums:
        print("error: SPDX SBOM does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    prov_checksums = prov.get("checksums")
    if not isinstance(prov_checksums, dict) or prov_checksums != checksums:
        print("error: PROVENANCE.json does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    if prov.get("sha256sums_sha256") != sha256_file(sums_path):
        print("error: PROVENANCE.json checksum of SHA256SUMS.txt mismatch", file=sys.stderr)
        return 1
    if prov.get("sbom_sha256") != sha256_file(sbom_path):
        print("error: PROVENANCE.json checksum of sbom.spdx.json mismatch", file=sys.stderr)
        return 1

    prov_sig = prov.get("signature")
    if args.require_signature or args.verify_cmd or prov_sig is not None:
        if not sig_path.is_file():
            print("error: signature required or recorded in provenance but SHA256SUMS.txt.sig not found", file=sys.stderr)
            return 1
        if not isinstance(prov_sig, dict):
            print("error: provenance does not record a valid signature", file=sys.stderr)
            return 1
        if prov_sig.get("file") != sig_path.name:
            print(f"error: provenance signature file mismatch: {prov_sig.get('file')!r}", file=sys.stderr)
            return 1
        actual_sig_sha = sha256_file(sig_path)
        if prov_sig.get("sha256") != actual_sig_sha:
            print(
                f"error: provenance signature sha256 mismatch: expected {prov_sig.get('sha256')}, got {actual_sig_sha}",
                file=sys.stderr,
            )
            return 1
        if args.verify_cmd and not run_cmd_template(args.verify_cmd, sums_path, sig_path):
            print("error: signature verification failed", file=sys.stderr)
            return 1

    print(f"verified {len(checksums)} artifact(s): checksums, SPDX SBOM and provenance consistent")
    return 0


def selftest(_args) -> int:
    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="grace attest ") as td:
        dist = Path(td)
        (dist / "grace-v0.0.0-test.tar.gz").write_bytes(b"grace test archive payload\n")
        (dist / "grace-v0.0.0-test.zip").write_bytes(b"grace test zip payload\n")

        # 1. Baseline generate + SPDXRef-DOCUMENT + --commit override + verify.
        explicit_commit = "0123456789abcdef0123456789abcdef01234567"
        assert generate(argparse.Namespace(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit=explicit_commit,
            sign_cmd="", require_signature=False,
        )) == 0
        sbom = json.loads((dist / "sbom.spdx.json").read_text(encoding="utf-8"))
        assert sbom["SPDXID"] == "SPDXRef-DOCUMENT", f"unexpected SPDXID: {sbom['SPDXID']}"
        assert all(r["spdxElementId"] == "SPDXRef-DOCUMENT" for r in sbom["relationships"])
        prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        assert prov["git_commit"] == explicit_commit, f"--commit did not override: {prov['git_commit']}"
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 0
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=True, verify_cmd="",
        )) == 1, "expected fail-closed without signature"

        # 2. --sign-cmd fails closed even WITHOUT --require-signature (exit != 0 or no .sig).
        fail_cmd = f'"{py}" -c "import sys; sys.exit(2)" {{file}}'
        assert generate(argparse.Namespace(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit=explicit_commit,
            sign_cmd=fail_cmd, require_signature=False,
        )) == 1, "expected failing --sign-cmd to exit 1"
        noop_cmd = f'"{py}" -c "pass" {{file}}'
        assert generate(argparse.Namespace(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit=explicit_commit,
            sign_cmd=noop_cmd, require_signature=False,
        )) == 1, "expected --sign-cmd producing no .sig to exit 1"

        # 3. Working --sign-cmd with {file} placeholder (on a dist path containing spaces!) + --verify-cmd.
        sign_cmd = (
            f'"{py}" -c "import hashlib,pathlib,sys; '
            'p=pathlib.Path(sys.argv[1]); '
            'pathlib.Path(sys.argv[2]).write_text(hashlib.sha256(p.read_bytes()).hexdigest())" '
            '{file} {file}.sig'
        )
        verify_cmd = (
            f'"{py}" -c "import hashlib,pathlib,sys; '
            'sig=pathlib.Path(sys.argv[1]).read_text().strip(); '
            'got=hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest(); '
            'sys.exit(0 if sig == got else 1)" '
            '{sig} {file}'
        )
        assert generate(argparse.Namespace(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit=explicit_commit,
            sign_cmd=sign_cmd, require_signature=True,
        )) == 0, "expected signed generate to succeed"
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=True, verify_cmd=verify_cmd,
        )) == 0, "expected signed verify with --verify-cmd to succeed"

        # 4. Tampered .sig must fail even when --require-signature is False.
        orig_sig = (dist / "SHA256SUMS.txt.sig").read_bytes()
        (dist / "SHA256SUMS.txt.sig").write_bytes(b"tampered-signature\n")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected tampered .sig rejection"
        (dist / "SHA256SUMS.txt.sig").write_bytes(orig_sig)
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=True, verify_cmd=verify_cmd,
        )) == 0

        # 5. Tampered artifact detection.
        orig_tar = (dist / "grace-v0.0.0-test.tar.gz").read_bytes()
        (dist / "grace-v0.0.0-test.tar.gz").write_bytes(b"tampered payload\n")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected tamper detection"
        (dist / "grace-v0.0.0-test.tar.gz").write_bytes(orig_tar)

        # 6. Path traversal rejection in SHA256SUMS.txt.
        orig_sums = (dist / "SHA256SUMS.txt").read_text(encoding="utf-8")
        (dist / "SHA256SUMS.txt").write_text(f"{'a' * 64}  ../escape.txt\n", encoding="utf-8")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected path traversal rejection"

        # 7. Empty SHA256SUMS.txt rejection.
        (dist / "SHA256SUMS.txt").write_text("\n", encoding="utf-8")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected empty SHA256SUMS.txt rejection"

        # 8. Duplicate checksum entry rejection.
        first_line = orig_sums.splitlines()[0]
        (dist / "SHA256SUMS.txt").write_text(f"{first_line}\n{first_line}\n", encoding="utf-8")
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected duplicate checksum entry rejection"
        (dist / "SHA256SUMS.txt").write_text(orig_sums, encoding="utf-8")

        # 9. Malformed SBOM structure rejection (clean return 1, no unhandled traceback).
        orig_sbom = (dist / "sbom.spdx.json").read_text(encoding="utf-8")
        (dist / "sbom.spdx.json").write_text(
            json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [123]}),
            encoding="utf-8",
        )
        assert verify(argparse.Namespace(
            dist=str(dist), require_signature=False, verify_cmd="",
        )) == 1, "expected malformed SBOM rejection"
        (dist / "sbom.spdx.json").write_text(orig_sbom, encoding="utf-8")

    print("ok: release_attest selftest (generate, verify, SPDXRef-DOCUMENT, --commit, sign/verify-cmd, tamper, traversal, empty/dup sums, malformed SBOM)")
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
    g.add_argument("--sign-cmd", default="", help="command to sign SHA256SUMS.txt; {file}/{sig} placeholders optional")
    g.add_argument("--require-signature", action="store_true")
    g.set_defaults(func=generate)
    v = sub.add_parser("verify", help="verify checksums, SPDX SBOM and provenance")
    v.add_argument("--dist", required=True)
    v.add_argument("--require-signature", action="store_true")
    v.add_argument("--verify-cmd", default="", help="command to verify SHA256SUMS.txt.sig against SHA256SUMS.txt ({sig}/{file} placeholders optional)")
    v.set_defaults(func=verify)
    s = sub.add_parser("selftest", help="run built-in self-test")
    s.set_defaults(func=selftest)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
