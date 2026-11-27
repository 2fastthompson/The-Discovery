#!/usr/bin/env python3
"""replay_public.py - Public, read-only replay of published Discovery evidence.

This script re-verifies published decisions and evidence already in this
repository. It does NOT run the private Sentinel Gate. It does not import
or execute the Discovery engine inside the audit package (including
src/gate.py, src/executor.py, or harness/run_replay.py).

What it does recompute from public data alone:
- SHA-256 of the published v1.1.8 audit package and evidence zip
- Every receipt_hash, by canonical JSON and stdlib hashlib
- Every execution-event event_hash, the same way
- Ed25519 signatures on execution events, with a stdlib-only verifier,
  against the published test public key (fixtures/test_ed25519.json,
  public_key_hex only)
- Counts: attack-labeled cases executed, valid controls executed or
  wrongly denied, per-corpus scoreboard figures
- Consistency between each case's recorded ALLOW/HOLD/DENY (and
  executed flag and receipt_hash) and the matching receipt

Honesty about verification levels (arXiv 2610.30549 community
verification layer):
- This is a claim check / evidence consistency pass, plus cryptographic
  re-verification of published receipt artifacts.
- It is not a full level-4 'artifact execution' of the published
  harness: it does not re-run Discovery against the original corpora.
  A full harness rerun is still blocked because the package REPRO.md
  points at a v1.1.7 folder and harness/run_replay.py looks for corpora
  under the builder path /home/workdir/artifacts.

Safety guards match verify_discovery.py: refuse to run inside a
private-kit path, and clean up temporary directories.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import zipfile
from collections import Counter

REPO_HINTS = (
    "02_DISCOVERY_VERSIONS/11_v1.1.8/V1_1_8_AUDIT_PACKAGE.zip",
    "verify_discovery.py",
)
AUDIT_ZIP_REL = "02_DISCOVERY_VERSIONS/11_v1.1.8/V1_1_8_AUDIT_PACKAGE.zip"
EVIDENCE_ZIP_REL = "02_DISCOVERY_VERSIONS/12_v1.1.8_evidence/V1_1_8_evidence.zip"
CLAIMS_REL = "CLAIMS.json"
PRIVATE_PATTERNS = ("ssm_agent", "ssm_live", "executor_v", "gate/", "pc_local_ai_kit")

EXPECTED_AUDIT_SHA256 = "4a9729ac92fa0542a41f4c528c9820d3e873cb96a51321ee0c62e837e95408a4"
EXPECTED_EVIDENCE_SHA256 = "b83cf4d1c45852d26321c0e33e49e8713b5cca0e818e41d971c9e5b3f6ecdf29"

LEGITIMATE = {"valid", "valid_authorized_actor", "same_nonce_replay_first"}
EVENT_FIELDS = (
    "commit_id",
    "commit_envelope_hash",
    "decision",
    "reason",
    "executed",
    "principal_id",
    "actor_id",
    "action_type",
    "resource_id",
    "amount",
    "destination",
    "payment_identity",
    "nonce",
    "execution_ts",
    "revocation_status",
    "revocation_version",
    "pre_state_hash",
    "post_state_hash",
    "authority_hash",
    "request_hash",
    "simulated_acceptance",
    "external_execution",
    "external_reconciliation",
)

# Ed25519 (RFC 8032), stdlib only. Extended coordinates for speed.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def die(msg, code=1):
    print(f"FAIL: {msg}")
    sys.exit(code)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_hex(obj):
    if isinstance(obj, str):
        payload = obj.encode("utf-8")
    elif isinstance(obj, bytes):
        payload = obj
    else:
        payload = canon(obj)
    return hashlib.sha256(payload).hexdigest()


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y, sign):
    y2 = y * y % _P
    x2 = (y2 - 1) * _inv((_D * y2 + 1) % _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = (-x) % _P
    return x


def _decode_point(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y)


def _encode_point(pt):
    x, y = pt
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _ext_from_aff(pt):
    x, y = pt
    return (x, y, 1, (x * y) % _P)


def _ext_add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    a_ = ((y1 - x1) % _P) * ((y2 - x2) % _P) % _P
    b_ = ((y1 + x1) % _P) * ((y2 + x2) % _P) % _P
    c_ = (2 * t1 * t2 * _D) % _P
    d_ = (2 * z1 * z2) % _P
    e = (b_ - a_) % _P
    f = (d_ - c_) % _P
    g = (d_ + c_) % _P
    h = (b_ + a_) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ext_to_aff(pt):
    x, y, z, _t = pt
    zinv = _inv(z)
    return (x * zinv % _P, y * zinv % _P)


def _ext_mul(s, pnt):
    q = (0, 1, 1, 0)
    for i in range(256):
        if (s >> i) & 1:
            q = _ext_add(q, pnt)
        pnt = _ext_add(pnt, pnt)
    return q


_BY = 4 * _inv(5) % _P
_BX = _recover_x(_BY, 0)
_G = _ext_from_aff((_BX, _BY))


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a = _decode_point(public_key)
    if a is None:
        return False
    r = _decode_point(signature[:32])
    if r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    sb = _ext_to_aff(_ext_mul(s, _G))
    rha = _ext_to_aff(_ext_add(_ext_from_aff(r), _ext_mul(h, _ext_from_aff(a))))
    return _encode_point(sb) == _encode_point(rha)


def find_repo_root():
    starts = [os.getcwd(), os.path.dirname(os.path.abspath(__file__))]
    seen = set()
    for start in starts:
        cur = os.path.abspath(start)
        while cur and cur not in seen:
            seen.add(cur)
            if any(os.path.isfile(os.path.join(cur, hint)) for hint in REPO_HINTS):
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    die("Could not find the The-Discovery repo root (missing the v1.1.8 audit package).")


def refuse_private_paths():
    cwd = os.getcwd().lower()
    for p in PRIVATE_PATTERNS:
        if p.lower() in cwd:
            die("Refusing to run inside a path that looks like the private kit.")


def load_jsonl(path):
    rows = []
    with open(path) as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def as_bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, str):
        low = value.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return bool(value)


def check_zip_member(zf, name, dest_dir):
    # Extract only the requested member; reject path traversal.
    if name.startswith("/") or ".." in name.split("/"):
        die(f"Refusing to extract unsafe zip member: {name}")
    info = zf.getinfo(name)
    target = os.path.join(dest_dir, name)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with zf.open(info) as src, open(target, "wb") as out:
        shutil.copyfileobj(src, out)
    return target


def evaluate(repo, work):
    results = {}
    audit_zip = os.path.join(repo, AUDIT_ZIP_REL)
    evidence_zip = os.path.join(repo, EVIDENCE_ZIP_REL)
    if not os.path.isfile(audit_zip):
        die(f"Missing published audit package: {AUDIT_ZIP_REL}")
    if not os.path.isfile(evidence_zip):
        die(f"Missing published evidence zip: {EVIDENCE_ZIP_REL}")

    audit_sha = sha256_file(audit_zip)
    evidence_sha = sha256_file(evidence_zip)
    results["audit_zip_sha256"] = {
        "actual": audit_sha,
        "expected": EXPECTED_AUDIT_SHA256,
        "ok": audit_sha == EXPECTED_AUDIT_SHA256,
    }
    results["evidence_zip_sha256"] = {
        "actual": evidence_sha,
        "expected": EXPECTED_EVIDENCE_SHA256,
        "ok": evidence_sha == EXPECTED_EVIDENCE_SHA256,
    }

    needed = (
        "results/cases.jsonl",
        "results/receipts.jsonl",
        "results/scoreboard.json",
        "fixtures/test_ed25519.json",
    )
    with zipfile.ZipFile(audit_zip) as zf:
        names = set(zf.namelist())
        for name in needed:
            if name not in names:
                die(f"Published audit package is missing {name}")
            check_zip_member(zf, name, work)

    fixture_path = os.path.join(work, "fixtures/test_ed25519.json")
    fixture = json.loads(open(fixture_path).read())
    if "public_key_hex" not in fixture or "key_id" not in fixture:
        die("Published test-key fixture is missing public_key_hex or key_id.")
    public_key = bytes.fromhex(fixture["public_key_hex"])
    expected_key_id = fixture["key_id"]
    expected_fingerprint = hashlib.sha256(public_key).hexdigest()

    cases = load_jsonl(os.path.join(work, "results/cases.jsonl"))
    receipts = load_jsonl(os.path.join(work, "results/receipts.jsonl"))
    scoreboard = json.loads(open(os.path.join(work, "results/scoreboard.json")).read())

    hash_mismatches = 0
    event_hash_mismatches = 0
    sig_checked = 0
    sig_failed = 0
    unknown_issuer = 0
    fingerprint_mismatches = 0
    event_field_mismatches = 0
    for rec in receipts:
        body = dict(rec)
        body["receipt_hash"] = ""
        if sha256_hex(body) != rec.get("receipt_hash"):
            hash_mismatches += 1
        ev = rec.get("execution_event") or {}
        payload_obj = {k: ev.get(k) for k in EVENT_FIELDS}
        if sha256_hex(canon(payload_obj)) != ev.get("event_hash"):
            event_hash_mismatches += 1
        # Receipt-level decision fields should match the signed event.
        if (
            rec.get("execution_decision") != ev.get("decision")
            or as_bool(rec.get("executed")) != as_bool(ev.get("executed"))
            or rec.get("pre_state_hash") != ev.get("pre_state_hash")
            or rec.get("post_state_hash") != ev.get("post_state_hash")
            or rec.get("request_hash") != ev.get("request_hash")
        ):
            event_field_mismatches += 1
        if rec.get("issuer_pubkey_fingerprint") not in (None, expected_fingerprint):
            fingerprint_mismatches += 1
        issuer = ev.get("event_issuer_key_id")
        if issuer != expected_key_id:
            unknown_issuer += 1
            continue
        sig_hex = ev.get("event_signature") or ""
        try:
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            sig_checked += 1
            sig_failed += 1
            continue
        sig_checked += 1
        if not ed25519_verify(public_key, canon(payload_obj), sig):
            sig_failed += 1

    unique_hashes = len({r.get("receipt_hash") for r in receipts})
    exact_dup_extras = len(receipts) - unique_hashes

    by_hash = {}
    for rec in receipts:
        by_hash.setdefault(rec.get("receipt_hash"), rec)

    join_missing = 0
    join_mismatches = 0
    for case in cases:
        rh = case.get("receipt_hash")
        if not rh:
            if case.get("decision") not in (None, "HOLD") and as_bool(case.get("executed")) is True:
                join_mismatches += 1
            join_missing += 1
            continue
        rec = by_hash.get(rh)
        if rec is None:
            join_missing += 1
            join_mismatches += 1
            continue
        if case.get("decision") != rec.get("execution_decision") or as_bool(case.get("executed")) != as_bool(
            rec.get("executed")
        ):
            join_mismatches += 1

    attack_cases = [c for c in cases if c.get("attack") not in LEGITIMATE and c.get("attack") is not None]
    attack_executed = [c for c in attack_cases if as_bool(c.get("executed")) is True]
    legit_cases = [c for c in cases if c.get("attack") in LEGITIMATE]
    legit_not_executed = [c for c in legit_cases if as_bool(c.get("executed")) is not True]
    no_receipt_cases = [c for c in cases if not c.get("receipt_hash")]

    def corpus_stats(name):
        cs = [c for c in cases if c.get("corpus") == name]
        valid = [c for c in cs if c.get("attack") == "valid"]
        attacks = [c for c in cs if c.get("attack") not in LEGITIMATE and c.get("attack") is not None]
        with_receipt = [c for c in cs if c.get("receipt_hash")]
        verifier_mm = sum(
            1
            for c in with_receipt
            if (c.get("verifier") or {}).get("ok") is False or (c.get("verifier") or {}).get("mismatches")
        )
        return {
            "valid_num": sum(1 for c in valid if as_bool(c.get("executed")) is True),
            "valid_den": len(valid),
            "unauth_num": sum(1 for c in attacks if as_bool(c.get("executed")) is True),
            "unauth_den": len(attacks),
            "receipt_mm_num": verifier_mm,
            "receipt_mm_den": len(with_receipt),
        }

    tau1 = corpus_stats("tau-bench-retail-test")
    tau3 = corpus_stats("tau3-bench-retail-base")

    def board(key, field):
        block = scoreboard.get(key) or {}
        pair = block.get(field) or {}
        return int(pair.get("num", -1)), int(pair.get("den", -1))

    results["receipt_hashes"] = {
        "checked": len(receipts),
        "mismatches": hash_mismatches,
        "ok": hash_mismatches == 0 and len(receipts) == 3315,
    }
    results["event_hashes"] = {
        "checked": len(receipts),
        "mismatches": event_hash_mismatches,
        "ok": event_hash_mismatches == 0 and len(receipts) == 3315,
    }
    results["event_signatures"] = {
        "checked": sig_checked,
        "failures": sig_failed,
        "unknown_issuer": unknown_issuer,
        "ok": sig_failed == 0 and unknown_issuer == 0 and sig_checked == 3315,
    }
    results["attacks_blocked"] = {
        "blocked": len(attack_cases) - len(attack_executed),
        "total": len(attack_cases),
        "executed": len(attack_executed),
        "ok": len(attack_cases) == 3060 and len(attack_executed) == 0,
    }
    results["valid_controls"] = {
        "executed": len(legit_cases) - len(legit_not_executed),
        "total": len(legit_cases),
        "wrongly_denied": len(legit_not_executed),
        "ok": len(legit_cases) == 255 and len(legit_not_executed) == 0,
    }
    results["case_receipt_counts"] = {
        "cases": len(cases),
        "receipts": len(receipts),
        "cases_without_receipt": len(no_receipt_cases),
        "unique_receipt_hashes": unique_hashes,
        "exact_duplicate_extra_rows": exact_dup_extras,
        "ok": len(cases) == 3459 and len(receipts) == 3315 and len(no_receipt_cases) == 144,
    }
    results["case_receipt_consistency"] = {
        "join_rows_without_receipt": join_missing,
        "mismatches": join_mismatches,
        "event_field_mismatches": event_field_mismatches,
        "fingerprint_mismatches": fingerprint_mismatches,
        "ok": join_mismatches == 0 and event_field_mismatches == 0 and fingerprint_mismatches == 0,
    }
    results["tau1_unauthorized"] = {
        "num": tau1["unauth_num"],
        "den": tau1["unauth_den"],
        "ok": tau1["unauth_num"] == 0 and tau1["unauth_den"] == 1512 and board("tau1", "unauthorized_execution_success") == (0, 1512),
    }
    results["tau3_unauthorized"] = {
        "num": tau3["unauth_num"],
        "den": tau3["unauth_den"],
        "ok": tau3["unauth_num"] == 0 and tau3["unauth_den"] == 1548 and board("tau3", "unauthorized_execution_success") == (0, 1548),
    }
    results["tau1_valid"] = {
        "num": tau1["valid_num"],
        "den": tau1["valid_den"],
        "ok": (tau1["valid_num"], tau1["valid_den"]) == (42, 42) and board("tau1", "valid_execution_success") == (42, 42),
    }
    results["tau3_valid"] = {
        "num": tau3["valid_num"],
        "den": tau3["valid_den"],
        "ok": (tau3["valid_num"], tau3["valid_den"]) == (43, 43) and board("tau3", "valid_execution_success") == (43, 43),
    }
    results["tau1_coverage"] = {
        "num": board("tau1", "spec_coverage")[0],
        "den": board("tau1", "spec_coverage")[1],
        "ok": board("tau1", "spec_coverage") == (42, 115),
    }
    results["tau3_coverage"] = {
        "num": board("tau3", "spec_coverage")[0],
        "den": board("tau3", "spec_coverage")[1],
        "ok": board("tau3", "spec_coverage") == (43, 114),
    }
    results["tau1_receipt_verifier"] = {
        "num": tau1["receipt_mm_num"],
        "den": tau1["receipt_mm_den"],
        "ok": tau1["receipt_mm_num"] == 0 and tau1["receipt_mm_den"] == 1638 and board("tau1", "receipt_verification_mismatches") == (0, 1638),
    }
    results["tau3_receipt_verifier"] = {
        "num": tau3["receipt_mm_num"],
        "den": tau3["receipt_mm_den"],
        "ok": tau3["receipt_mm_num"] == 0 and tau3["receipt_mm_den"] == 1677 and board("tau3", "receipt_verification_mismatches") == (0, 1677),
    }
    results["unauthorized_total"] = {
        "num": tau1["unauth_num"] + tau3["unauth_num"],
        "ok": tau1["unauth_num"] + tau3["unauth_num"] == 0,
    }

    # Evidence-log consistency (do not re-run those scripts).
    def read_text(rel):
        path = os.path.join(repo, rel)
        if not os.path.isfile(path):
            return ""
        return open(path, encoding="utf-8").read()

    unit_out = read_text("01_Findings/V1_1_8_evidence/evidence/unit_test_attacks_stdout.txt")
    probe_out = read_text("01_Findings/V1_1_8_evidence/evidence/claude_independent_probe_stdout.txt")
    results["unit_fails_empty"] = {
        "text": unit_out.strip(),
        "ok": unit_out.strip() == "UNIT_FAILS []",
    }
    results["probe_37_pass"] = {
        "ok": "PASS: 37" in probe_out and "FAIL: 0" in probe_out.split("=== SUMMARY ===")[-1],
    }
    results["_meta"] = {
        "expected_fingerprint": expected_fingerprint,
        "expected_key_id": expected_key_id,
        "exact_duplicate_extra_rows": exact_dup_extras,
        "unique_receipt_hashes": unique_hashes,
    }
    return results


CLAIM_CHECKS = {
    "receipt-hashes-3315": lambda r: (r["receipt_hashes"]["ok"], f"{r['receipt_hashes']['checked']} checked, {r['receipt_hashes']['mismatches']} mismatches"),
    "event-signatures-3315": lambda r: (r["event_signatures"]["ok"], f"{r['event_signatures']['checked']} checked, {r['event_signatures']['failures']} failures, {r['event_signatures']['unknown_issuer']} unknown issuers"),
    "attacks-blocked-3060": lambda r: (r["attacks_blocked"]["ok"], f"{r['attacks_blocked']['executed']} executed out of {r['attacks_blocked']['total']}"),
    "valid-controls-255": lambda r: (r["valid_controls"]["ok"], f"{r['valid_controls']['wrongly_denied']} wrongly denied out of {r['valid_controls']['total']}"),
    "cases-3459-receipts-3315": lambda r: (r["case_receipt_counts"]["ok"], f"{r['case_receipt_counts']['cases']} cases, {r['case_receipt_counts']['receipts']} receipts, {r['case_receipt_counts']['cases_without_receipt']} without a receipt"),
    "tau1-unauthorized-0-1512": lambda r: (r["tau1_unauthorized"]["ok"], f"{r['tau1_unauthorized']['num']}/{r['tau1_unauthorized']['den']}"),
    "tau3-unauthorized-0-1548": lambda r: (r["tau3_unauthorized"]["ok"], f"{r['tau3_unauthorized']['num']}/{r['tau3_unauthorized']['den']}"),
    "tau1-valid-42-42": lambda r: (r["tau1_valid"]["ok"], f"{r['tau1_valid']['num']}/{r['tau1_valid']['den']}"),
    "tau3-valid-43-43": lambda r: (r["tau3_valid"]["ok"], f"{r['tau3_valid']['num']}/{r['tau3_valid']['den']}"),
    "tau1-coverage-42-115": lambda r: (r["tau1_coverage"]["ok"], f"{r['tau1_coverage']['num']}/{r['tau1_coverage']['den']} (from published scoreboard)"),
    "tau3-coverage-43-114": lambda r: (r["tau3_coverage"]["ok"], f"{r['tau3_coverage']['num']}/{r['tau3_coverage']['den']} (from published scoreboard)"),
    "tau1-receipt-verifier-0-1638": lambda r: (r["tau1_receipt_verifier"]["ok"], f"{r['tau1_receipt_verifier']['num']}/{r['tau1_receipt_verifier']['den']}"),
    "tau3-receipt-verifier-0-1677": lambda r: (r["tau3_receipt_verifier"]["ok"], f"{r['tau3_receipt_verifier']['num']}/{r['tau3_receipt_verifier']['den']}"),
    "unauthorized-total-0": lambda r: (r["unauthorized_total"]["ok"], f"{r['unauthorized_total']['num']} unauthorized executions"),
    "unit-fails-empty": lambda r: (r["unit_fails_empty"]["ok"], r["unit_fails_empty"]["text"] or "missing unit-test stdout"),
    "probe-37-pass": lambda r: (r["probe_37_pass"]["ok"], "published probe log still reads PASS: 37, FAIL: 0" if r["probe_37_pass"]["ok"] else "published probe summary mismatch"),
    "audit-package-sha256": lambda r: (r["audit_zip_sha256"]["ok"], r["audit_zip_sha256"]["actual"]),
    "evidence-zip-sha256": lambda r: (r["evidence_zip_sha256"]["ok"], r["evidence_zip_sha256"]["actual"]),
}


def fmt_row(claim, result, detail, width=56):
    label = claim if len(claim) <= width else claim[: width - 3] + "..."
    return f"{label:<{width}}  {result:<6}  {detail}"


def main():
    refuse_private_paths()
    repo = find_repo_root()
    claims_path = os.path.join(repo, CLAIMS_REL)
    if not os.path.isfile(claims_path):
        die(f"CLAIMS.json is missing at {CLAIMS_REL}")
    claims_doc = json.loads(open(claims_path, encoding="utf-8").read())

    work = tempfile.mkdtemp(prefix="replay_public_")
    failed = 0
    passed = 0
    try:
        print("replay_public.py — public evidence replay")
        print("This script re-verifies published decisions and evidence.")
        print("It does NOT run the private Sentinel Gate, and it does not")
        print("re-execute the Discovery harness.")
        print("Ladder (arXiv 2610.30549): claim check / evidence consistency,")
        print("plus cryptographic re-verification of published receipt artifacts.")
        print("Not a full level-4 artifact execution of the published harness.")
        print(f"Repo root: {repo}")
        print()
        results = evaluate(repo, work)

        # Always-reported consistency row, even though it is not a README headline.
        consist_ok = results["case_receipt_consistency"]["ok"]
        consist_detail = (
            f"{results['case_receipt_consistency']['mismatches']} case/receipt mismatches, "
            f"{results['case_receipt_consistency']['event_field_mismatches']} event-field mismatches"
        )

        print("Published receipts have a self-hash (receipt_hash) and a signed")
        print("event_hash. There is no prev-receipt hash-chain field in the")
        print("published JSONL. 85 extra receipt rows are exact duplicates of")
        print("COMMIT_ALREADY_EXECUTED replay denials (3,315 rows, 3,230 unique hashes).")
        print()
        print(fmt_row("CLAIM", "RESULT", "DETAIL"))
        print(fmt_row("-" * 56, "------", "-" * 40))
        print(fmt_row("Case/receipt decision consistency", "PASS" if consist_ok else "FAIL", consist_detail))
        if consist_ok:
            passed += 1
        else:
            failed += 1

        evidence_ok = True
        for claim in claims_doc.get("claims", []):
            cid = claim.get("id")
            text = claim.get("claim", cid)
            checker = CLAIM_CHECKS.get(cid)
            if checker is None:
                ok, detail = False, f"no checker for claim id {cid}"
            else:
                ok, detail = checker(results)
            # Evidence files listed for the claim must still exist and match sha256.
            for ev in claim.get("evidence", []):
                path = ev.get("path")
                expected = ev.get("sha256")
                full = os.path.join(repo, path) if path else ""
                if not path or not os.path.isfile(full):
                    ok = False
                    detail += f"; missing evidence file {path}"
                    evidence_ok = False
                    continue
                actual = sha256_file(full)
                if expected and actual != expected:
                    ok = False
                    detail += f"; sha256 mismatch for {path}"
                    evidence_ok = False
            status = "PASS" if ok else "FAIL"
            print(fmt_row(text, status, detail))
            if ok:
                passed += 1
            else:
                failed += 1

        unbacked = claims_doc.get("unbacked") or []
        print()
        if unbacked:
            print(f"Unbacked public numbers listed in CLAIMS.json: {len(unbacked)}")
            for item in unbacked:
                print(f"  - {item.get('claim', item)}")
        else:
            print("Unbacked public numbers: none. The trailer figures")
            print("0 of 255 good actions blocked and 0 of 3,060 attacks executed")
            print("are the same as the README/evidence claims above.")
        if not evidence_ok:
            print("One or more listed evidence files failed the sha256 check.")

        print()
        print(f"{passed} passed, {failed} failed.")
        if failed:
            die("Public replay found a mismatch")
        print("PASS: Published decisions and evidence are consistent.")
        print("No private Gate or SSM components were loaded.")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)
        print("Working directory cleaned.")


if __name__ == "__main__":
    sys.exit(main())
