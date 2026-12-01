# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
CvssMargin — exact CVSS v3 recomputation with a counterfactual severity margin,
fed by two independent advisory databases and settled by exact-equality consensus.

WHAT THIS DEMONSTRATES
----------------------
A deterministic-verification technique with no LLM in the loop:
  1. Evidence comes from two independent hosts (GitHub Advisory API and OSV),
     both addressed by a sanitized GHSA identifier, never by a caller URL.
     Each response must echo the requested identifier before it is used.
  2. The two hosts must carry the identical CVSS v3 vector string. If they do
     not, that disagreement is itself recorded as the outcome.
  3. The base score is recomputed in the contract with integer-only arithmetic
     (no float, no fractions module) following the FIRST CVSS 3.0/3.1
     specification, including the 3.1 Roundup rule. The result is compared with
     the score the advisory database published.
  4. A counterfactual margin is derived from the vector: which single metric
     changes would lower or raise the severity band, how many tenths of a point
     separate the score from the band edges, and the minimum number of metric
     changes (searched up to two) that drops the band.
     (min_changes_to_drop is 1 or 2 when found, 0 when the score is already none
     or no drop exists within two changes.)
  5. Validators re-fetch both sources and require EXACT equality of the
     normalized evidence. There is no tolerance band because nothing here is a
     judgment: the verdict is arithmetic on authenticated-by-agreement data.
The reusable primitive is `score_vector` (a pure view): any other contract or
app can ask for an exact CVSS score and margin for a vector string.

VERDICT VALUES AND THE leader_fn BRANCH THAT PRODUCES EACH
----------------------------------------------------------
  verified            both sources agree on the vector; recomputed == published
  score_mismatch      both sources agree on the vector; recomputed != published
  sources_disagree    GitHub and OSV carry different v3 vectors (or OSV has none)
Non-verdict statuses (revert, nothing stored): fetch_failed, bad_json,
identity_mismatch, no_v3_vector, second_source_unavailable, unsupported_vector.

DELIBERATE GAPS
---------------
  * Base metrics only. Vectors with temporal or environmental metrics are
    rejected as unsupported_vector rather than partially scored.
  * CVSS v4 and v2 are not handled; v4-only advisories revert with no_v3_vector.
  * GitHub's unauthenticated API is rate limited per IP; a limited fetch reverts
    as fetch_failed and can simply be retried.
  * The OSV response shape is parsed per the published OSV schema; the shipped
    tests mock it, only the GitHub shape and the arithmetic were checked
    against live data.
"""

from genlayer import *
import hashlib
import json
import re


# ---------------------------------------------------------------------------
# Constants and pure helpers (module level, never class-body attributes)
# ---------------------------------------------------------------------------

_MAX_FETCH_LEN = 600000
_GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")

_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_VALUES = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
# weights in hundredths
_W_AV = {"N": 85, "A": 62, "L": 55, "P": 20}
_W_AC = {"L": 77, "H": 44}
_W_UI = {"N": 85, "R": 62}
_W_CIA = {"H": 56, "L": 22, "N": 0}
_W_PR_U = {"N": 85, "L": 62, "H": 27}
_W_PR_C = {"N": 85, "L": 68, "H": 50}

_SCALE = 10 ** 92  # common denominator for the scope-changed impact term


def _severity(tenths) -> str:
    if tenths <= 0:
        return "none"
    if tenths <= 39:
        return "low"
    if tenths <= 69:
        return "medium"
    if tenths <= 89:
        return "high"
    return "critical"


def _band_floor(sev) -> int:
    if sev == "low":
        return 1
    if sev == "medium":
        return 40
    if sev == "high":
        return 70
    if sev == "critical":
        return 90
    return 0


_BAND_ORDER = ("none", "low", "medium", "high", "critical")


def _tenths_text(t) -> str:
    return str(t // 10) + "." + str(t % 10)


def _parse_vector(vector):
    """Return (version, {metric: value}) or None. Base metrics only, each exactly once."""
    if not isinstance(vector, str) or len(vector) > 80:
        return None
    parts = vector.split("/")
    if len(parts) != 9:
        return None
    if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics = {}
    for part in parts[1:]:
        kv = part.split(":")
        if len(kv) != 2:
            return None
        k, v = kv[0], kv[1]
        if k not in _VALUES or k in metrics or v not in _VALUES[k]:
            return None
        metrics[k] = v
    if len(metrics) != 8:
        return None
    return parts[0][5:], metrics


def _base_tenths(version, m) -> int:
    """Exact CVSS v3 base score in tenths, integer arithmetic only."""
    changed = m["S"] == "C"
    c = _W_CIA[m["C"]]
    i = _W_CIA[m["I"]]
    a = _W_CIA[m["A"]]
    iss_n = 10 ** 6 - (100 - c) * (100 - i) * (100 - a)  # ISS * 10^6
    if changed:
        imp_n = 752 * (iss_n - 29000) * 10 ** 84 - 325 * (iss_n - 20000) ** 15  # over 10^92
    else:
        imp_n = 642 * iss_n * 10 ** 84  # over 10^92
    pr = (_W_PR_C if changed else _W_PR_U)[m["PR"]]
    ex_n = 822 * _W_AV[m["AV"]] * _W_AC[m["AC"]] * pr * _W_UI[m["UI"]]  # over 10^10
    if imp_n <= 0:
        return 0
    total_n = imp_n + ex_n * 10 ** 82  # over 10^92
    denom = _SCALE
    if changed:
        total_n = total_n * 108
        denom = _SCALE * 100
    cap = 10 * denom
    if total_n > cap:
        total_n = cap
    if version == "3.1":
        int_input = (total_n * 200000 + denom) // (2 * denom)  # round-half-up(x * 100000)
        if int_input % 10000 == 0:
            return int_input // 10000
        return int_input // 10000 + 1
    # 3.0: plain smallest one-decimal value >= x
    return -((-total_n * 10) // denom)


def _alt_scores(version, m):
    """Every single-metric alternative: list of (metric, from, to, tenths)."""
    out = []
    for k in _METRICS:
        for v in _VALUES[k]:
            if v == m[k]:
                continue
            n = dict(m)
            n[k] = v
            out.append((k, m[k], v, _base_tenths(version, n)))
    return out


def _analyze_vector(vector):
    parsed = _parse_vector(vector)
    if parsed is None:
        return None
    version, m = parsed
    score = _base_tenths(version, m)
    sev = _severity(score)
    idx = _BAND_ORDER.index(sev)
    alts = _alt_scores(version, m)
    down = []
    up = []
    for k, f, t, s in alts:
        bi = _BAND_ORDER.index(_severity(s))
        entry = {"metric": k, "from": f, "to": t, "score": s, "severity": _severity(s)}
        if bi < idx:
            down.append(entry)
        elif bi > idx:
            up.append(entry)
    min_drop = 0
    if idx > 0:
        if len(down) > 0:
            min_drop = 1
        else:
            found = False
            for a in range(len(alts)):
                ka, _, ta, _ = alts[a]
                for b in range(a + 1, len(alts)):
                    kb, _, tb, _ = alts[b]
                    if ka == kb:
                        continue
                    n = dict(m)
                    n[ka] = ta
                    n[kb] = tb
                    if _BAND_ORDER.index(_severity(_base_tenths(version, n))) < idx:
                        found = True
                        break
                if found:
                    break
            if found:
                min_drop = 2
    to_floor = score - _band_floor(sev) if idx > 0 else 0
    to_next = 0
    if idx < len(_BAND_ORDER) - 1:
        to_next = _band_floor(_BAND_ORDER[idx + 1]) - score
    return {
        "version": version,
        "score": score,
        "score_text": _tenths_text(score),
        "severity": sev,
        "to_band_floor": to_floor,
        "to_next_band": to_next,
        "levers_down": down,
        "levers_up": up,
        "min_changes_to_drop": min_drop,
    }


def _tenths_from_number(v):
    """JSON number like 9.8 -> 98, without calling float(). None if not exactly one decimal."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v * 10 if 0 <= v <= 10 else None
    if isinstance(v, float):
        s = repr(v)
        mt = re.match(r"^(\d{1,2})(\.(\d))?$", s)
        if mt is None:
            return None
        t = int(mt.group(1)) * 10 + (int(mt.group(3)) if mt.group(3) else 0)
        return t if 0 <= t <= 100 else None
    return None


def _norm_ghsa(raw):
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if len(s) != 19 or s[:4].upper() != "GHSA":
        return ""
    s = "GHSA" + s[4:].lower()
    return s if _GHSA_RE.match(s) else ""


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


def _github_view(text, ghsa):
    """-> (status, vector, published_tenths). Rule 0.8: the record must echo the id."""
    if text.startswith("[fetch failed"):
        return "fetch_failed", "", 0
    try:
        doc = json.loads(text)
    except Exception:
        return "bad_json", "", 0
    if not isinstance(doc, dict) or _norm_ghsa(doc.get("ghsa_id")) != ghsa:
        return "identity_mismatch", "", 0
    sev = doc.get("cvss_severities")
    block = sev.get("cvss_v3") if isinstance(sev, dict) else None
    if not isinstance(block, dict) or not isinstance(block.get("vector_string"), str):
        block = doc.get("cvss")
    if not isinstance(block, dict):
        return "no_v3_vector", "", 0
    vec = block.get("vector_string")
    if not isinstance(vec, str) or not vec.startswith("CVSS:3"):
        return "no_v3_vector", "", 0
    pub = _tenths_from_number(block.get("score"))
    if pub is None:
        return "bad_json", "", 0
    return "ok", vec, pub


def _osv_view(text, ghsa):
    """-> (status, vector). status 'ok' also covers 'record exists but carries no v3 vector' (vector '')."""
    if text.startswith("[fetch failed"):
        return "second_source_unavailable", ""
    try:
        doc = json.loads(text)
    except Exception:
        return "bad_json", ""
    if not isinstance(doc, dict) or _norm_ghsa(doc.get("id")) != ghsa:
        return "identity_mismatch", ""
    sev = doc.get("severity")
    if isinstance(sev, list):
        for entry in sev:
            if isinstance(entry, dict) and entry.get("type") == "CVSS_V3" and isinstance(entry.get("score"), str):
                return "ok", entry["score"]
    return "ok", ""


def _require(cond, msg):
    if not cond:
        raise gl.vm.UserError("[EXPECTED] " + msg)


# ---------------------------------------------------------------------------
# Contract
# ---------------------------------------------------------------------------

class CvssMargin(gl.Contract):
    reports: TreeMap[str, str]  # "<ghsa>#<vector hash>" -> canonical report JSON
    latest: TreeMap[str, str]   # ghsa -> latest report key
    report_count: u256

    def __init__(self):
        self.report_count = u256(0)

    @gl.public.write
    def analyze(self, ghsa_id: str) -> str:
        ghsa = _norm_ghsa(ghsa_id)
        _require(ghsa != "", "ghsa_id must look like GHSA-xxxx-xxxx-xxxx")
        gh_url = "https://api.github.com/advisories/" + ghsa
        osv_url = "https://api.osv.dev/v1/vulns/" + ghsa.upper()

        def leader_fn():
            status, vec, pub = _github_view(_fetch_text(gh_url), ghsa)
            if status != "ok":
                return {"status": status, "ghsa": ghsa, "vector": "", "published": 0, "osv_vector": ""}
            ostatus, ovec = _osv_view(_fetch_text(osv_url), ghsa)
            if ostatus != "ok":
                return {"status": ostatus, "ghsa": ghsa, "vector": vec, "published": pub, "osv_vector": ""}
            return {
                "status": "sources_agree" if ovec == vec else "sources_disagree",
                "ghsa": ghsa,
                "vector": vec,
                "published": pub,
                "osv_vector": ovec,
            }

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
            return leader_data == mine  # zero tolerance: every field is data, none is judgment

        ev = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)

        status = ev["status"]
        _require(status in ("sources_agree", "sources_disagree"), status)
        vec = ev["vector"]
        key = ghsa + "#" + hashlib.sha256(vec.encode("utf-8")).hexdigest()[:12]
        _require(key not in self.reports, "already analyzed for this vector")

        report = {"ghsa": ghsa, "vector": vec, "published": ev["published"], "osv_vector": ev["osv_vector"]}
        if status == "sources_disagree":
            report["verdict"] = "sources_disagree"
        else:
            analysis = _analyze_vector(vec)
            _require(analysis is not None, "unsupported_vector")
            report["analysis"] = analysis
            report["verdict"] = "verified" if analysis["score"] == ev["published"] else "score_mismatch"
        body = json.dumps(report, sort_keys=True)
        self.reports[key] = body
        self.latest[ghsa] = key
        self.report_count = u256(int(self.report_count) + 1)
        return json.dumps({"key": key, "verdict": report["verdict"], "report_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()})

    @gl.public.view
    def score_vector(self, vector: str) -> str:
        analysis = _analyze_vector(vector)
        _require(analysis is not None, "unsupported_vector")
        return json.dumps(analysis, sort_keys=True)

    @gl.public.view
    def get_report(self, key: str) -> str:
        _require(key in self.reports, "not found")
        return self.reports[key]

    @gl.public.view
    def get_latest(self, ghsa_id: str) -> str:
        ghsa = _norm_ghsa(ghsa_id)
        _require(ghsa != "" and ghsa in self.latest, "not found")
        return json.dumps({"key": self.latest[ghsa], "report": json.loads(self.reports[self.latest[ghsa]])}, sort_keys=True)

    @gl.public.view
    def get_report_count(self) -> str:
        return json.dumps({"report_count": int(self.report_count)})
