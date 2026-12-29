"""Transparent, configurable matching between expected and predicted findings.

Design goals (research integrity):
  * Matching rules are explicit and documented (see evaluation/README.md).
  * Issue-type matching is the primary signal; severity and line are secondary and
    NEVER loosen a match on their own.
  * Nothing is marked correct just because it "sounds plausible": a predicted finding
    only matches an expected issue if its CWE id is in the expected type's CWE set OR a
    documented keyword for that type appears in the finding title/detail.

A predicted finding is represented as a plain dict with keys:
    cwe_id, severity, title, detail, start_line, category
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Canonical issue-type -> (CWE ids, keywords). Keep in sync with
# evaluation/ground_truth/GROUND_TRUTH_FORMAT.md.
# ---------------------------------------------------------------------------
ISSUE_TYPE_MAP: dict[str, dict[str, object]] = {
    "sql_injection": {"cwe": {"CWE-89"}, "keywords": ["sql injection", "sqli", "parameterized query"]},
    "code_injection": {"cwe": {"CWE-94", "CWE-95"}, "keywords": ["eval", "exec", "code injection", "dynamic execution", "arbitrary code"]},
    "hardcoded_secret": {"cwe": {"CWE-798"}, "keywords": ["hardcoded", "hard-coded", "credential", "secret", "api key", "apikey"]},
    "division_by_zero": {"cwe": {"CWE-369"}, "keywords": ["division by zero", "divide by zero", "modulo by zero", "zerodivision", "% 0", "/ 0"]},
    "bare_except": {"cwe": set(), "keywords": ["bare except", "broad except", "except:", "catch-all except", "swallow"]},
    "command_injection": {"cwe": {"CWE-78"}, "keywords": ["command injection", "os command", "os.system", "shell injection", "subprocess"]},
    "weak_hash": {"cwe": {"CWE-327", "CWE-328"}, "keywords": ["md5", "sha1", "weak hash", "insecure hash", "weak cryptograph", "broken hash"]},
    "missing_input_validation": {"cwe": {"CWE-20"}, "keywords": ["input validation", "unvalidated", "int(input", "type conversion", "type mismatch", "compare a string"]},
    "improper_var_usage": {"cwe": set(), "keywords": ["var", "let", "const", "function scope", "hoist"]},
    "path_traversal": {"cwe": {"CWE-22"}, "keywords": ["path traversal", "directory traversal", "../"]},
    "insecure_deserialization": {"cwe": {"CWE-502"}, "keywords": ["deserialization", "yaml.load", "pickle", "unsafe load"]},
    # --- New verified types introduced in test_013-test_030. Aliases are lowercase;
    #     type_matches_finding lowercases the finding text, so matching stays
    #     case-insensitive. Each keyword is a multi-word phrase or a specific token
    #     (no bare generic words like "error", "unsafe", "input", "file", "mode").
    "unsafe_deserialization": {
        "cwe": {"CWE-502"},
        "keywords": [
            "unsafe deserialization", "insecure deserialization",
            "unsecure deserialization", "pickle deserialization",
            "pickle.loads", "deserializing untrusted", "deserialization of untrusted",
        ],
    },
    "ssrf": {
        "cwe": {"CWE-918"},
        "keywords": ["ssrf", "server-side request forgery", "server side request forgery"],
    },
    "xss": {
        "cwe": {"CWE-79"},
        "keywords": [
            "xss", "cross-site scripting", "cross site scripting",
            "reflected xss", "stored xss", "html injection",
        ],
    },
    "insecure_randomness": {
        "cwe": {"CWE-330", "CWE-338"},
        "keywords": [
            "insecure randomness", "insecure random number generation",
            "insecure random", "non-cryptographic random", "non cryptographic random",
            "cryptographically weak", "predictable token", "mersenne twister",
        ],
    },
    "off_by_one": {
        "cwe": {"CWE-193"},
        "keywords": ["off-by-one", "off by one", "one past the end"],
    },
    "incorrect_conditional_logic": {
        "cwe": {"CWE-480", "CWE-697"},
        "keywords": [
            "incorrect conditional logic", "incorrect conditional", "wrong operator",
            "impossible condition", "condition is always", "always false", "always true",
            "should be 'or'", "should be or",
        ],
    },
    "none_dereference": {
        "cwe": {"CWE-476"},
        "keywords": [
            "none dereference", "null dereference", "nonetype",
            "missing none check", "none check", "null handling",
            "dereference of none", "attribute of none",
        ],
    },
    "resource_leak": {
        "cwe": {"CWE-772"},
        "keywords": [
            "resource leak", "file handle leak", "file descriptor leak",
            "unclosed file", "never closed", "not closed", "without closing",
            "missing close",
        ],
    },
    "incorrect_exception_handling": {
        "cwe": {"CWE-703", "CWE-755"},
        "keywords": [
            "incorrect exception handling", "wrong exception type", "wrong exception",
            "catches the wrong exception", "does not catch", "exception is not caught",
        ],
    },
    "incorrect_api_usage": {
        "cwe": set(),
        "keywords": [
            "incorrect api usage", "api misuse", "incorrect file mode",
            "wrong file mode", "read-only file", "opened in read mode", "mode 'r'",
        ],
    },
    "mutable_default_argument": {
        "cwe": set(),
        "keywords": [
            "mutable default argument", "mutable default", "shared mutable default",
            "default mutable", "default=[]", "default = []",
        ],
    },
    "unused_variable": {
        "cwe": {"CWE-563"},
        "keywords": [
            "unused variable", "assigned but never used", "assigned to but never used",
            "never used", "dead store", "unused local",
        ],
    },
    "duplicated_logic": {
        "cwe": {"CWE-1041"},
        "keywords": [
            "duplicated logic", "duplicate logic", "duplicated code", "duplicate code",
            "identical branches", "both branches", "redundant conditional", "redundant branch",
        ],
    },
    "wildcard_import": {
        "cwe": set(),
        "keywords": ["wildcard import", "star import", "import *", "from os import *", "namespace pollution"],
    },
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class MatchConfig:
    """All knobs that control matching. Recorded verbatim into the results."""

    severity_required: bool = False          # if True, severity must match for a TP
    line_required: bool = False              # if True, line must be within tolerance for a TP
    line_tolerance: int = 2                  # +/- lines still considered "same location"
    fp_min_severity: str = "low"             # predicted findings below this are ignored (not FP)
    unknown_type_matches_any_cwe: bool = False  # keep False to avoid loose matching

    def as_dict(self) -> dict:
        return {
            "severity_required": self.severity_required,
            "line_required": self.line_required,
            "line_tolerance": self.line_tolerance,
            "fp_min_severity": self.fp_min_severity,
            "unknown_type_matches_any_cwe": self.unknown_type_matches_any_cwe,
        }


def _norm(s: object) -> str:
    return str(s or "").strip().lower()


def _sev_rank(sev: object) -> int:
    return SEVERITY_ORDER.get(_norm(sev), 0)


def is_actionable(finding: dict, config: MatchConfig) -> bool:
    return _sev_rank(finding.get("severity")) >= _sev_rank(config.fp_min_severity)


def type_matches_finding(issue_type: str, finding: dict, config: MatchConfig) -> bool:
    """Primary matching rule: CWE membership OR documented keyword presence."""
    spec = ISSUE_TYPE_MAP.get(issue_type)
    cwe = _norm(finding.get("cwe_id")).upper()
    blob = f"{_norm(finding.get('title'))} {_norm(finding.get('detail'))}"

    if spec is None:
        # Unknown type: fall back to matching the raw type token as a keyword only.
        token = issue_type.replace("_", " ")
        return token in blob

    cwe_set = {c.upper() for c in spec["cwe"]}  # type: ignore[union-attr]
    if cwe and cwe in cwe_set:
        return True
    keywords = spec["keywords"]  # type: ignore[assignment]
    return any(k in blob for k in keywords)  # type: ignore[operator]


def _line_ok(expected_line: int | None, finding: dict, config: MatchConfig) -> bool | None:
    """Return True/False if comparable, None if line info missing on either side."""
    pred_line = finding.get("start_line")
    if expected_line is None or pred_line is None:
        return None
    return abs(int(pred_line) - int(expected_line)) <= config.line_tolerance


def _severity_ok(expected_sev: str | None, finding: dict) -> bool | None:
    if not expected_sev:
        return None
    return _norm(expected_sev) == _norm(finding.get("severity"))


def match_case(
    expected_issues: list[dict],
    predicted_findings: list[dict],
    config: MatchConfig,
) -> dict:
    """Greedy one-to-one matching for a single test case.

    Returns a dict with tp/fp/fn counts and detailed match records. Each predicted
    finding and each expected issue is used at most once.
    """
    used_pred: set[int] = set()
    matches: list[dict] = []
    fn_list: list[dict] = []

    for exp in expected_issues:
        etype = _norm(exp.get("type"))
        found_idx = None
        for i, pred in enumerate(predicted_findings):
            if i in used_pred:
                continue
            if not type_matches_finding(etype, pred, config):
                continue
            line_ok = _line_ok(exp.get("line"), pred, config)
            sev_ok = _severity_ok(exp.get("severity"), pred)
            if config.line_required and line_ok is False:
                continue
            if config.severity_required and sev_ok is False:
                continue
            found_idx = i
            matches.append(
                {
                    "expected": exp,
                    "predicted_index": i,
                    "predicted": pred,
                    "severity_match": sev_ok,   # True/False/None
                    "line_within_tolerance": line_ok,  # True/False/None
                }
            )
            break
        if found_idx is None:
            fn_list.append(exp)
        else:
            used_pred.add(found_idx)

    # Remaining actionable predicted findings are false positives.
    fp_list: list[dict] = []
    ignored_low: list[dict] = []
    for i, pred in enumerate(predicted_findings):
        if i in used_pred:
            continue
        if is_actionable(pred, config):
            fp_list.append(pred)
        else:
            ignored_low.append(pred)

    return {
        "tp": len(matches),
        "fp": len(fp_list),
        "fn": len(fn_list),
        "matches": matches,
        "false_positives": fp_list,
        "false_negatives": fn_list,
        "ignored_below_floor": ignored_low,
    }
