# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
RegistrySigAnchor — anchors a package release on-chain only if the registry's own
ECDSA signature over it verifies against a key pinned in this contract.

WHAT THIS DEMONSTRATES
----------------------
Authenticated evidence over an untrusted transport, with no LLM in the loop:
  1. The fetch target is derived from a sanitized name and version (never a
     caller URL) and the returned record must echo that exact name and version.
  2. The record carries dist.integrity and dist.signatures. The npm registry signs
     the string "<name>@<version>:<integrity>" with ECDSA P-256 / SHA-256. The
     contract verifies that signature itself with integer-only elliptic-curve
     arithmetic (Jacobian coordinates, Shamir's trick) against public keys pinned
     in the source. Transport trust is not needed: a forged or altered response
     fails verification, so validators agreeing on "valid" is a statement about
     cryptography, not about who they asked.
  3. Validators re-fetch and require exact equality of the normalized result
     (name, version, integrity, sorted list of valid pinned key ids).
  4. Anchors are append-only. If the registry later serves a DIFFERENT integrity
     for an anchored version that is again validly signed, that contradiction is
     stored permanently as a conflict. Anyone may also submit a signed statement
     directly with report_conflict, which is purely deterministic: the proof is the
     signature, so no fetch and no trust in the submitter is needed.
Reusable primitive: `verify_statement` (a pure view) checks any npm-style signed
statement against the pinned keys.

VERDICT / STATUS VALUES AND THE BRANCH THAT PRODUCES EACH
---------------------------------------------------------
Consensus statuses from leader_fn: ok, fetch_failed, bad_json, identity_mismatch,
no_integrity, no_valid_signature. Only `ok` writes state. Outcomes of anchor():
anchored (new), unchanged (same integrity again), conflict (different integrity,
validly signed). report_conflict() outcomes: conflict_recorded (or revert).

DELIBERATE GAPS
---------------
  * Pinned keys can only be rotated by redeploying. The first pinned key expired
    2025-01-29; a signature does not carry its signing time, so it is accepted
    whenever it verifies against a pinned key.
  * Integrity is verified as SIGNED, not re-derived from tarball bytes.
  * Lowercase package names only (legacy uppercase names are rejected).
  * Pure-Python ECDSA is slower than native; it is used once per signature.
"""

from genlayer import *
import base64
import hashlib
import json
import re


# ---------------------------------------------------------------------------
# P-256 / ECDSA, integer arithmetic only
# ---------------------------------------------------------------------------

_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_INF = (0, 1, 0)
_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

# Public keys published at registry.npmjs.org/-/npm/v1/keys: (registry keyid label, SPKI DER base64).
# The label is only a lookup name; trust rests on the key bytes pinned here.
_PINNED_KEYS = (
    (
        "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1Olb3zMAFFxXKHiIkQO5cJ3Yhl5i6UPp+IhuteBJbuHcA5UogKo0EWtlWwW6KSaKoTNEYL7JlCQiVnkhBktUgg==",
    ),
    (
        "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g==",
    ),
)


def _point_from_spki(spki: bytes):
    if len(spki) != 91 or spki[:26] != _SPKI_PREFIX or spki[26] != 4:
        return None
    x = int.from_bytes(spki[27:59], "big")
    y = int.from_bytes(spki[59:91], "big")
    if x >= _P or y >= _P or (y * y - (x * x * x - 3 * x + _B)) % _P != 0:
        return None
    return (x, y)


def _build_pinned():
    out = {}
    for keyid, b64 in _PINNED_KEYS:
        pt = _point_from_spki(base64.b64decode(b64))
        if pt is not None:
            out[keyid] = pt
    return out


_PINNED = _build_pinned()  # keyid -> (x, y); tests may replace entries


def _jdouble(pt):
    x, y, z = pt
    if z == 0 or y == 0:
        return _INF
    zz = z * z % _P
    s = 4 * x * y * y % _P
    m = 3 * (x - zz) * (x + zz) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * pow(y, 4, _P)) % _P
    z3 = 2 * y * z % _P
    return (x3, y3, z3)


def _jadd(p1, p2):
    if p1[2] == 0:
        return p2
    if p2[2] == 0:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1 = z1 * z1 % _P
    z2z2 = z2 * z2 % _P
    u1 = x1 * z2z2 % _P
    u2 = x2 * z1z1 % _P
    s1 = y1 * z2 * z2z2 % _P
    s2 = y2 * z1 * z1z1 % _P
    if u1 == u2:
        if s1 != s2:
            return _INF
        return _jdouble(p1)
    h = (u2 - u1) % _P
    r = (s2 - s1) % _P
    h2 = h * h % _P
    h3 = h * h2 % _P
    v = u1 * h2 % _P
    x3 = (r * r - h3 - 2 * v) % _P
    y3 = (r * (v - x3) - s1 * h3) % _P
    z3 = h * z1 * z2 % _P
    return (x3, y3, z3)


def _der_ecdsa(sig: bytes):
    """Strict DER ECDSA-Sig-Value -> (r, s) or None."""
    try:
        if len(sig) < 8 or sig[0] != 0x30:
            return None
        i = 1
        if sig[i] & 0x80:
            if sig[i] != 0x81:
                return None
            total = sig[i + 1]
            i += 2
        else:
            total = sig[i]
            i += 1
        if total != len(sig) - i:
            return None
        vals = []
        for _ in range(2):
            if sig[i] != 0x02:
                return None
            ln = sig[i + 1]
            if ln == 0 or ln & 0x80:
                return None
            raw = sig[i + 2:i + 2 + ln]
            if len(raw) != ln or raw[0] & 0x80:
                return None
            if ln > 1 and raw[0] == 0 and not (raw[1] & 0x80):
                return None
            vals.append(int.from_bytes(raw, "big"))
            i += 2 + ln
        if i != len(sig):
            return None
        return vals[0], vals[1]
    except Exception:
        return None


def _ecdsa_verify(pub, msg: bytes, sig_der: bytes) -> bool:
    rs = _der_ecdsa(sig_der)
    if rs is None:
        return False
    r, s = rs
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, _N - 2, _N)
    u1 = z * w % _N
    u2 = r * w % _N
    g = (_GX, _GY, 1)
    q = (pub[0], pub[1], 1)
    gq = _jadd(g, q)
    acc = _INF
    for bit in range(255, -1, -1):
        acc = _jdouble(acc)
        b1 = (u1 >> bit) & 1
        b2 = (u2 >> bit) & 1
        if b1 and b2:
            acc = _jadd(acc, gq)
        elif b1:
            acc = _jadd(acc, g)
        elif b2:
            acc = _jadd(acc, q)
    if acc[2] == 0:
        return False
    zinv = pow(acc[2], _P - 2, _P)
    x = acc[0] * zinv * zinv % _P
    return x % _N == r


# ---------------------------------------------------------------------------
# Validation and evidence helpers
# ---------------------------------------------------------------------------

_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]{1,60})?$")
_INTEGRITY_RE = re.compile(r"^sha(1|256|384|512)-[A-Za-z0-9+/]{20,120}={0,2}$")
_MAX_FETCH_LEN = 400000


def _valid_name(name) -> bool:
    return isinstance(name, str) and 0 < len(name) <= 214 and _NAME_RE.match(name) is not None


def _valid_version(v) -> bool:
    return isinstance(v, str) and len(v) <= 80 and _VERSION_RE.match(v) is not None


def _statement(name, version, integrity) -> bytes:
    return (name + "@" + version + ":" + integrity).encode("utf-8")


def _verify_with(keyid, name, version, integrity, sig_b64) -> bool:
    pub = _PINNED.get(keyid)
    if pub is None or not isinstance(sig_b64, str) or len(sig_b64) > 200:
        return False
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    return _ecdsa_verify(pub, _statement(name, version, integrity), sig)


def _packument_url(name, version) -> str:
    return "https://registry.npmjs.org/" + name.replace("/", "%2f") + "/" + version


def _fetch_text(url) -> str:
    try:
        response = gl.nondet.web.get(url)
        status = getattr(response, "status", None)
        if status is not None and status >= 400:
            return "[fetch failed: HTTP " + str(status) + "]"
        body = getattr(response, "body", None)
        if body is None:
            return "[fetch failed: empty response]"
        if isinstance(body, bytes):
            text = body.decode("utf-8", errors="replace")
        elif isinstance(body, str):
            text = body
        else:
            return "[fetch failed: unrecognized response format]"
        if len(text) > _MAX_FETCH_LEN:
            return "[fetch failed: response too large]"
        return text
    except Exception:
        return "[fetch failed: unreachable or errored]"


def _evaluate_document(text, name, version) -> dict:
    """Pure: raw response text -> stable, normalized result. Used by leader and validator alike."""
    base = {"status": "", "name": name, "version": version, "integrity": "", "keyids": []}
    if text.startswith("[fetch failed"):
        base["status"] = "fetch_failed"
        return base
    try:
        doc = json.loads(text)
    except Exception:
        base["status"] = "bad_json"
        return base
    if not isinstance(doc, dict) or doc.get("name") != name or doc.get("version") != version:
        base["status"] = "identity_mismatch"  # Rule 0.8: the record must be OF the requested release
        return base
    dist = doc.get("dist")
    integrity = dist.get("integrity") if isinstance(dist, dict) else None
    if not isinstance(integrity, str) or _INTEGRITY_RE.match(integrity) is None:
        base["status"] = "no_integrity"
        return base
    base["integrity"] = integrity
    sigs = dist.get("signatures")
    good = []
    if isinstance(sigs, list):
        for entry in sigs:
            if isinstance(entry, dict) and isinstance(entry.get("keyid"), str):
                if _verify_with(entry["keyid"], name, version, integrity, entry.get("sig")):
                    if entry["keyid"] not in good:
                        good.append(entry["keyid"])
    if len(good) == 0:
        base["status"] = "no_valid_signature"
        return base
    good.sort()
    base["keyids"] = good
    base["status"] = "ok"
    return base


def _require(cond, msg):
    if not cond:
        raise gl.vm.UserError("[EXPECTED] " + msg)


# ---------------------------------------------------------------------------
# Contract
# ---------------------------------------------------------------------------

class RegistrySigAnchor(gl.Contract):
    anchors: TreeMap[str, str]    # "<name>@<version>" -> JSON {seq, integrity, keyids}
    conflicts: TreeMap[str, str]  # same key -> JSON of the first validly signed contradiction
    seq: u256

    def __init__(self):
        self.seq = u256(0)

    @gl.public.write
    def anchor(self, name: str, version: str) -> str:
        _require(_valid_name(name), "invalid package name")
        _require(_valid_version(version), "invalid version")
        key = name + "@" + version
        url = _packument_url(name, version)

        def leader_fn():
            return _evaluate_document(_fetch_text(url), name, version)

        def validator_fn(leaders_res) -> bool:
            if not isinstance(leaders_res, gl.vm.Return):
                return False
            leader_data = leaders_res.calldata
            if not isinstance(leader_data, dict):
                return False
            try:
                mine = leader_fn()
            except Exception:
                return False
            return leader_data == mine  # exact: signature validity is arithmetic, not opinion

        res = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)

        _require(res["status"] == "ok", res["status"])
        existing = self.anchors.get(key)
        if existing is None:
            n = int(self.seq) + 1
            self.seq = u256(n)
            self.anchors[key] = json.dumps({"seq": n, "integrity": res["integrity"], "keyids": res["keyids"]}, sort_keys=True)
            return json.dumps({"key": key, "outcome": "anchored", "seq": n})
        prior = json.loads(existing)
        if prior["integrity"] == res["integrity"]:
            return json.dumps({"key": key, "outcome": "unchanged", "seq": prior["seq"]})
        if key not in self.conflicts:
            self.conflicts[key] = json.dumps(
                {"integrity": res["integrity"], "keyids": res["keyids"], "via": "fetch"}, sort_keys=True
            )
        return json.dumps({"key": key, "outcome": "conflict", "seq": prior["seq"]})

    @gl.public.write
    def report_conflict(self, name: str, version: str, integrity: str, keyid: str, sig_b64: str) -> str:
        _require(_valid_name(name) and _valid_version(version), "invalid release")
        key = name + "@" + version
        _require(key in self.anchors, "not anchored")
        _require(isinstance(integrity, str) and _INTEGRITY_RE.match(integrity) is not None, "invalid integrity")
        prior = json.loads(self.anchors[key])
        _require(integrity != prior["integrity"], "integrity matches the anchor")
        _require(_verify_with(keyid, name, version, integrity, sig_b64), "signature does not verify")
        _require(key not in self.conflicts, "conflict already recorded")
        self.conflicts[key] = json.dumps({"integrity": integrity, "keyids": [keyid], "via": "proof"}, sort_keys=True)
        return json.dumps({"key": key, "outcome": "conflict_recorded"})

    @gl.public.view
    def verify_statement(self, name: str, version: str, integrity: str, keyid: str, sig_b64: str) -> str:
        ok = _valid_name(name) and _valid_version(version) and isinstance(integrity, str) and _INTEGRITY_RE.match(integrity) is not None
        ok = ok and _verify_with(keyid, name, version, integrity, sig_b64)
        return json.dumps({"valid": bool(ok)})

    @gl.public.view
    def get_anchor(self, name: str, version: str) -> str:
        key = name + "@" + version
        _require(key in self.anchors, "not found")
        return self.anchors[key]

    @gl.public.view
    def get_conflict(self, name: str, version: str) -> str:
        key = name + "@" + version
        _require(key in self.conflicts, "not found")
        return self.conflicts[key]

    @gl.public.view
    def pinned_keys(self) -> str:
        return json.dumps(sorted(_PINNED.keys()))

    @gl.public.view
    def get_anchor_count(self) -> str:
        return json.dumps({"anchor_count": int(self.seq)})
