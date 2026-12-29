import { useEffect, useMemo, useRef, useState } from "react";
import { Home } from "./Home";

type Finding = {
  id: string;
  category: string;
  severity: string;
  confidence: number;
  title: string;
  detail: string;
  path?: string | null;
  start_line?: number | null;
  end_line?: number | null;
  suggested_fix?: string | null;
};

type ReviewResult = {
  review_id: string;
  model: string;
  findings: Finding[];
  latency_ms?: number | null;
  llm_warning?: string | null;
};

type Metrics = {
  reviews_last_7d: number;
  p95_latency_ms: number | null;
  avg_findings_per_review: number | null;
  by_category: Record<string, number>;
};

type Sample = {
  id: string;
  label: string;
  language: string;
  path: string;
  code: string;
};

type OpenFile = {
  id: string;
  path: string;
  language: string;
  code: string;
};

type HistoryItem = {
  id: string;
  createdAt: string;
  language: string;
  path: string;
  code: string;
  result: ReviewResult;
};

type CategoryFilter = "all" | "bug" | "security" | "quality";

const SAMPLES: Sample[] = [
  {
    id: "sqli",
    label: "SQL injection",
    language: "python",
    path: "users.py",
    code: `import sqlite3

def get_user(conn, user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return conn.execute(query).fetchone()
`,
  },
  {
    id: "cmd",
    label: "Command injection",
    language: "python",
    path: "backup_service.py",
    code: `import argparse
import logging
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("backup")

BACKUP_ROOT = Path("/var/backups/app")
KEEP_ARCHIVES = 7


def ensure_backup_dir() -> Path:
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    return BACKUP_ROOT


def archive_name(label: str) -> str:
    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    safe_label = "".join(ch for ch in label if ch.isalnum() or ch in ("-", "_"))
    return f"{safe_label or 'backup'}-{stamp}.tgz"


def list_existing_archives() -> list[Path]:
    if not BACKUP_ROOT.exists():
        return []
    return sorted(BACKUP_ROOT.glob("*.tgz"), key=lambda item: item.stat().st_mtime)


def prune_old_archives() -> None:
    archives = list_existing_archives()
    extra = archives[:-KEEP_ARCHIVES] if len(archives) > KEEP_ARCHIVES else []
    for archive in extra:
        logger.info("removing old archive %s", archive)
        archive.unlink(missing_ok=True)


def disk_free_mb(path: Path) -> int:
    usage = shutil.disk_usage(path)
    return int(usage.free / (1024 * 1024))


def run_backup(user_path: str, label: str = "nightly") -> Path:
    ensure_backup_dir()
    if disk_free_mb(BACKUP_ROOT) < 256:
        raise RuntimeError("not enough disk space for backup")

    destination = BACKUP_ROOT / archive_name(label)
    logger.info("creating archive %s from %s", destination, user_path)

    # user_path comes from CLI input and is concatenated into a shell command
    os.system("tar -czf " + str(destination) + " " + user_path)

    if not destination.exists():
        raise RuntimeError("backup archive was not created")
    prune_old_archives()
    return destination


def restore_backup(archive: str, target_dir: str) -> None:
    Path(target_dir).mkdir(parents=True, exist_ok=True)
    command = "tar -xzf " + archive + " -C " + target_dir
    logger.info("restoring with: %s", command)
    subprocess.call(command, shell=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create and restore application backups")
    parser.add_argument("action", choices=["backup", "restore", "list"])
    parser.add_argument("--path", default=".", help="directory or file to archive")
    parser.add_argument("--label", default="nightly")
    parser.add_argument("--archive", help="archive to restore")
    parser.add_argument("--target", default="./restore")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.action == "list":
        for archive in list_existing_archives():
            print(archive)
        return
    if args.action == "restore":
        if not args.archive:
            raise SystemExit("--archive is required for restore")
        restore_backup(args.archive, args.target)
        return
    created = run_backup(args.path, args.label)
    print(f"wrote {created}")


if __name__ == "__main__":
    main()
`,
  },
  {
    id: "secret",
    label: "Hardcoded secret",
    language: "python",
    path: "payments_client.py",
    code: `import json
import logging
import time
from typing import Any
from urllib import error, request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("payments")

API_BASE = "https://api.payments.example.com/v1"
API_KEY = "sk-live-9f3a2c1b8e7d4a11"
WEBHOOK_SECRET = "whsec_live_51N8demoSecretValue"
TIMEOUT_SECONDS = 12
MAX_RETRIES = 3


class PaymentError(RuntimeError):
    pass


def auth_headers() -> dict[str, str]:
    return {
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json",
        "X-Webhook-Secret": WEBHOOK_SECRET,
    }


def build_url(path: str) -> str:
    return API_BASE.rstrip("/") + "/" + path.lstrip("/")


def parse_response(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise PaymentError("unexpected response payload")
    return payload


def send_request(method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = request.Request(build_url(path), data=data, method=method, headers=auth_headers())
    last_error: Exception | None = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with request.urlopen(req, timeout=TIMEOUT_SECONDS) as response:
                return parse_response(response.read())
        except error.HTTPError as http_exc:
            last_error = http_exc
            logger.warning("payments API HTTP %s on attempt %s", http_exc.code, attempt)
            if http_exc.code < 500:
                raise PaymentError(f"payments API rejected request: {http_exc.code}") from http_exc
        except error.URLError as url_exc:
            last_error = url_exc
            logger.warning("payments API network error on attempt %s: %s", attempt, url_exc)
        time.sleep(0.4 * attempt)

    raise PaymentError(f"payments API unavailable: {last_error}")


def create_customer(email: str, name: str) -> dict[str, Any]:
    logger.info("creating customer %s", email)
    return send_request("POST", "/customers", {"email": email, "name": name})


def charge_card(customer_id: str, amount_cents: int, currency: str = "usd") -> dict[str, Any]:
    if amount_cents <= 0:
        raise ValueError("amount_cents must be positive")
    logger.info("charging %s %s for customer %s", amount_cents, currency, customer_id)
    return send_request(
        "POST",
        "/charges",
        {
            "customer_id": customer_id,
            "amount_cents": amount_cents,
            "currency": currency,
            "api_key": API_KEY,
        },
    )


def refund_charge(charge_id: str, reason: str = "requested_by_customer") -> dict[str, Any]:
    return send_request("POST", f"/charges/{charge_id}/refunds", {"reason": reason})


def verify_webhook(signature: str, payload: str) -> bool:
    expected = WEBHOOK_SECRET + ":" + payload
    return signature == expected


def main() -> None:
    customer = create_customer("demo@example.com", "Demo User")
    charge = charge_card(customer.get("id", "cus_demo"), 2500)
    print(json.dumps({"customer": customer, "charge": charge}, indent=2))


if __name__ == "__main__":
    main()
`,
  },
  {
    id: "quality",
    label: "Quality issues",
    language: "python",
    path: "stats.py",
    code: `def average(values):
    total = 0
    unused = 42
    for i in range(len(values) + 1):
        total += values[i]
    return total / len(values)
`,
  },
  {
    id: "clean",
    label: "Clean SQL",
    language: "python",
    path: "users_safe.py",
    code: `def get_user(conn, user_id):
    query = "SELECT * FROM users WHERE id = ?"
    return conn.execute(query, (user_id,)).fetchone()
`,
  },
];

const TOKEN_KEY = "codereview_token";
const HISTORY_KEY = "codereview_history";
const THEME_KEY = "codereview_theme";
const FILES_KEY = "codereview_files";
const ACTIVE_FILE_KEY = "codereview_active_file";

type Theme = "dark" | "light";

function loadTheme(): Theme {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

function canApplyFix(finding: Finding) {
  return (
    finding.title === "Duplicate assignment" ||
    Boolean(finding.suggested_fix && looksLikeCodeFix(finding.suggested_fix))
  );
}

function resolveFixIndex(lines: string[], finding: Finding): number {
  const reported = Math.max((finding.start_line ?? 1) - 1, 0);
  const text = `${finding.title} ${finding.detail}`.toLowerCase();
  const windowStart = Math.max(0, reported - 4);
  const windowEnd = Math.min(lines.length, reported + 6);
  const nearby = lines.slice(windowStart, windowEnd);

  const findNearby = (predicate: (line: string) => boolean) => {
    const local = nearby.findIndex(predicate);
    if (local >= 0) return windowStart + local;
    return lines.findIndex(predicate);
  };

  if (text.includes("os.system") || text.includes("command injection")) {
    const idx = findNearby((line) => /os\.system\(|subprocess\.(call|run|Popen)\(/.test(line));
    if (idx >= 0) return idx;
  }
  if (text.includes("hardcoded") || text.includes("secret") || text.includes("credential")) {
    const idx = findNearby((line) =>
      /(password|token|secret|api[_-]?key)\s*=\s*['"][^'"]+['"]/i.test(line),
    );
    if (idx >= 0) return idx;
  }
  if (text.includes("sql")) {
    const idx = findNearby((line) => /select |insert |update |delete |execute\(/i.test(line));
    if (idx >= 0) return idx;
  }
  return reported;
}

function shiftFindingLines(finding: Finding, changedThrough: number, delta: number): Finding {
  if (!delta) return finding;
  const start = finding.start_line;
  const end = finding.end_line;
  return {
    ...finding,
    start_line: start != null && start > changedThrough ? start + delta : start,
    end_line: end != null && end > changedThrough ? end + delta : end,
  };
}

function categoryBucket(category: string): CategoryFilter {
  if (category === "security") return "security";
  if (category === "bug" || category === "performance") return "bug";
  return "quality";
}

function lineNumbers(text: string, highlightLine: number | null = null): string {
  const count = Math.max(text.split("\n").length, 1);
  return Array.from({ length: count }, (_, idx) => {
    const n = idx + 1;
    return n === highlightLine ? `>${n}` : ` ${n}`;
  }).join("\n");
}

function loadHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? (JSON.parse(raw) as HistoryItem[]) : [];
  } catch {
    return [];
  }
}

function defaultFiles(): OpenFile[] {
  return [
    {
      id: "file-default",
      path: SAMPLES[0].path,
      language: SAMPLES[0].language,
      code: SAMPLES[0].code,
    },
  ];
}

function loadFiles(): OpenFile[] {
  try {
    const raw = localStorage.getItem(FILES_KEY);
    const parsed = raw ? (JSON.parse(raw) as OpenFile[]) : [];
    return parsed.length > 0 ? parsed : defaultFiles();
  } catch {
    return defaultFiles();
  }
}

function languageFromPath(path: string, fallback: string) {
  const lower = path.toLowerCase();
  if (lower.endsWith(".js")) return "javascript";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx")) return "typescript";
  if (lower.endsWith(".py")) return "python";
  return fallback;
}

function looksLikeCodeFix(fix: string) {
  const text = fix.trim();
  if (!text) return false;
  if (/^(replace|read|catch|prefer|use |move |wrap |extract )/i.test(text) && !/[=(){}[\];]/.test(text)) {
    return false;
  }
  return /[=(){}[\];]|^\s*(import|from|def|return|if |for |const |let |var |raise )/m.test(text);
}

function readView(): "home" | "app" {
  return window.location.hash === "#app" ? "app" : "home";
}

export function App() {
  const [view, setView] = useState<"home" | "app">(() => readView());
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) || "devkey");
  const [apiUp, setApiUp] = useState<boolean | null>(null);
  const [files, setFiles] = useState<OpenFile[]>(() => loadFiles());
  const [activeFileId, setActiveFileId] = useState(() => {
    const saved = localStorage.getItem(ACTIVE_FILE_KEY);
    const loaded = loadFiles();
    return loaded.some((file) => file.id === saved) ? saved! : loaded[0].id;
  });
  const [sampleId, setSampleId] = useState(SAMPLES[0].id);
  const [language, setLanguage] = useState(() => {
    const loaded = loadFiles();
    const saved = localStorage.getItem(ACTIVE_FILE_KEY);
    return (loaded.find((file) => file.id === saved) ?? loaded[0]).language;
  });
  const [path, setPath] = useState(() => {
    const loaded = loadFiles();
    const saved = localStorage.getItem(ACTIVE_FILE_KEY);
    return (loaded.find((file) => file.id === saved) ?? loaded[0]).path;
  });
  const [code, setCode] = useState(() => {
    const loaded = loadFiles();
    const saved = localStorage.getItem(ACTIVE_FILE_KEY);
    return (loaded.find((file) => file.id === saved) ?? loaded[0]).code;
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ReviewResult | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>(() => loadHistory());
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);
  const [filter, setFilter] = useState<CategoryFilter>("all");
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteDraft, setPasteDraft] = useState("");
  const [newFileOpen, setNewFileOpen] = useState(false);
  const [newFileName, setNewFileName] = useState("untitled.py");
  const [newFileLanguage, setNewFileLanguage] = useState("python");
  const [savedMark, setSavedMark] = useState(() => `${path}\n${language}\n${code}`);
  const dirty = `${path}\n${language}\n${code}` !== savedMark;
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [theme, setTheme] = useState<Theme>(() => loadTheme());
  const [terminal, setTerminal] = useState<string[]>([
    "CodeReview ready.",
    "Paste code into the editor, then click Run review.",
  ]);
  const editorRef = useRef<HTMLTextAreaElement | null>(null);
  const gutterRef = useRef<HTMLPreElement | null>(null);
  const pasteRef = useRef<HTMLTextAreaElement | null>(null);
  const terminalRef = useRef<HTMLPreElement | null>(null);

  const reviewFindings = useMemo(() => {
    return (result?.findings ?? []).filter(
      (item) => item.title !== "Model returned unstructured review text",
    );
  }, [result]);

  const visibleFindings = useMemo(() => {
    if (filter === "all") return reviewFindings;
    return reviewFindings.filter((item) => categoryBucket(item.category) === filter);
  }, [reviewFindings, filter]);

  const counts = useMemo(() => {
    return {
      bug: reviewFindings.filter((item) => categoryBucket(item.category) === "bug").length,
      security: reviewFindings.filter((item) => categoryBucket(item.category) === "security").length,
      quality: reviewFindings.filter((item) => categoryBucket(item.category) === "quality").length,
    };
  }, [reviewFindings]);

  useEffect(() => {
    localStorage.setItem(TOKEN_KEY, token);
  }, [token]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    const onHash = () => setView(readView());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const openWorkspace = () => {
    window.location.hash = "app";
    setView("app");
  };

  const openHome = () => {
    window.location.hash = "";
    setView("home");
  };

  useEffect(() => {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, 20)));
  }, [history]);

  useEffect(() => {
    localStorage.setItem(FILES_KEY, JSON.stringify(files));
    localStorage.setItem(ACTIVE_FILE_KEY, activeFileId);
  }, [files, activeFileId]);

  useEffect(() => {
    setFiles((prev) =>
      prev.map((file) =>
        file.id === activeFileId ? { ...file, path, language, code } : file,
      ),
    );
  }, [activeFileId, path, language, code]);

  useEffect(() => {
    if (pasteOpen) pasteRef.current?.focus();
  }, [pasteOpen]);

  useEffect(() => {
    terminalRef.current?.scrollTo({ top: terminalRef.current.scrollHeight });
  }, [terminal, result, busy, error]);

  const appendTerminal = (lines: string[]) => {
    setTerminal((prev) => [...prev, ...lines]);
  };

  const refreshMeta = async () => {
    try {
      const health = await fetch("/health");
      setApiUp(health.ok);
    } catch {
      setApiUp(false);
    }
    try {
      const res = await fetch("/v1/metrics/summary", {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        setMetrics(await res.json());
      }
    } catch {
      /* metrics stay at last known value */
    }
  };

  useEffect(() => {
    void refreshMeta();
  }, [token]);

  const openFile = (file: OpenFile) => {
    setActiveFileId(file.id);
    setSampleId("");
    setLanguage(file.language);
    setPath(file.path);
    setCode(file.code);
    setResult(null);
    setError(null);
    setActiveHistoryId(null);
    setFilter("all");
    setHighlightLine(null);
    setSavedMark(`${file.path}\n${file.language}\n${file.code}`);
    appendTerminal([`$ open ${file.path}`, "switched to this file"]);
  };

  const saveFile = () => {
    const nextPath = path.trim() || "untitled.py";
    const nextFiles = files.map((file) =>
      file.id === activeFileId ? { ...file, path: nextPath, language, code } : file,
    );
    setPath(nextPath);
    setFiles(nextFiles);
    localStorage.setItem(FILES_KEY, JSON.stringify(nextFiles));
    localStorage.setItem(ACTIVE_FILE_KEY, activeFileId);
    setSavedMark(`${nextPath}\n${language}\n${code}`);

    const blob = new Blob([code], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = nextPath;
    link.click();
    URL.revokeObjectURL(url);
    appendTerminal([`$ save ${nextPath}`, "file saved"]);
  };

  const createFile = () => {
    const nextPath = newFileName.trim() || "untitled.py";
    const nextLanguage = languageFromPath(nextPath, newFileLanguage);
    const file: OpenFile = {
      id: `file-${Date.now()}`,
      path: nextPath,
      language: nextLanguage,
      code: "",
    };
    setFiles((prev) => [...prev, file]);
    setSampleId("");
    setNewFileOpen(false);
    setNewFileName("untitled.py");
    setNewFileLanguage("python");
    openFile(file);
    appendTerminal([`$ new ${nextPath}`, "created empty file"]);
  };

  const closeFile = (fileId: string) => {
    if (files.length === 1) return;
    const remaining = files.filter((file) => file.id !== fileId);
    setFiles(remaining);
    if (fileId === activeFileId) {
      openFile(remaining[0]);
    }
  };

  const loadSample = (next: Sample) => {
    setSampleId(next.id);
    setLanguage(next.language);
    setPath(next.path);
    setCode(next.code);
    setResult(null);
    setError(null);
    setActiveHistoryId(null);
    setFilter("all");
    setHighlightLine(null);
    setSavedMark(`${next.path}\n${next.language}\n${next.code}`);
    appendTerminal([`$ load ${next.path}`, `loaded sample: ${next.label}`]);
  };

  const confirmPaste = () => {
    const text = pasteDraft.replace(/\r\n/g, "\n");
    if (!text.trim()) {
      appendTerminal(["paste failed: clipboard box is empty"]);
      return;
    }
    setCode(text);
    setResult(null);
    setHighlightLine(null);
    setPasteOpen(false);
    setPasteDraft("");
    appendTerminal([`$ paste`, `editor updated (${text.split("\n").length} lines)`]);
  };

  const applyFixToCode = (source: string, finding: Finding) => {
    const lines = source.split("\n");
    const start = resolveFixIndex(lines, finding);
    if (finding.title === "Duplicate assignment") {
      if (start < 0 || start >= lines.length) return null;
      const removed = lines[start];
      lines.splice(start, 1);
      return {
        code: lines.join("\n"),
        before: [removed],
        after: [] as string[],
        changedThrough: finding.start_line ?? start + 1,
        delta: -1,
      };
    }
    if (!finding.suggested_fix || !looksLikeCodeFix(finding.suggested_fix)) {
      return null;
    }
    const end = Math.max((finding.end_line ?? finding.start_line ?? 1) - 1, start);
    let fixText = finding.suggested_fix.replace(/\n$/, "");
    if (!fixText.includes("\n") && /\bimport\s+\w+\s+[A-Za-z_]/.test(fixText)) {
      fixText = fixText.replace(/\b(import\s+\w+)\s+/, "$1\n");
    }
    const replacement = fixText.split("\n");
    const target = lines[start] ?? "";
    const indent = target.match(/^\s*/)?.[0] ?? "";
    const indented = replacement.map((line, idx) =>
      idx === 0 || line.startsWith(indent) || !line.trim() ? line : `${indent}${line.trimStart()}`
    );
    const before = lines.slice(start, end + 1);
    const replacedCount = Math.max(end - start + 1, 1);
    lines.splice(start, replacedCount, ...indented);
    return {
      code: lines.join("\n"),
      before,
      after: indented,
      changedThrough: end + 1,
      delta: indented.length - replacedCount,
    };
  };

  const keepRemainingFindings = (applied: Finding, changedThrough: number, delta: number) => {
    setResult((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings
          .filter((item) => item.id !== applied.id)
          .map((item) => shiftFindingLines(item, changedThrough, delta)),
      };
    });
  };

  const applyFix = (finding: Finding) => {
    if (!canApplyFix(finding)) {
      setHighlightLine(finding.start_line ?? null);
      appendTerminal([
        `$ fix line ${finding.start_line ?? "?"}`,
        "no automatic code replacement for this comment",
      ]);
      return;
    }
    const applied = applyFixToCode(code, finding);
    if (!applied) return;
    setCode(applied.code);
    keepRemainingFindings(finding, applied.changedThrough, applied.delta);
    setHighlightLine(finding.start_line ?? null);
    appendTerminal([
      `$ fix line ${finding.start_line ?? "?"}`,
      ...applied.before.map((line) => `- ${line}`),
      ...applied.after.map((line) => `+ ${line}`),
      "current file updated. Remaining findings are still listed.",
    ]);
  };

  const applyAllFixes = () => {
    const pending = [...reviewFindings]
      .filter(canApplyFix)
      .sort((a, b) => (b.start_line ?? 0) - (a.start_line ?? 0));
    if (pending.length === 0) {
      appendTerminal(["$ fix all", "no automatic fixes available"]);
      return;
    }
    let nextCode = code;
    let remaining = result?.findings ?? [];
    const log: string[] = ["$ fix all"];
    for (const finding of pending) {
      const current = remaining.find((item) => item.id === finding.id) ?? finding;
      const applied = applyFixToCode(nextCode, current);
      if (!applied) continue;
      nextCode = applied.code;
      remaining = remaining
        .filter((item) => item.id !== current.id)
        .map((item) => shiftFindingLines(item, applied.changedThrough, applied.delta));
      log.push(`fixed line ${current.start_line ?? "?"}: ${current.title}`);
    }
    setCode(nextCode);
    setResult((prev) => (prev ? { ...prev, findings: remaining } : prev));
    appendTerminal([...log, "remaining comments are still listed. Run review again to confirm."]);
  };

  const restoreHistory = (item: HistoryItem) => {
    setActiveHistoryId(item.id);
    setLanguage(item.language);
    setPath(item.path);
    setCode(item.code);
    setResult(item.result);
    setError(null);
    setFilter("all");
    setSavedMark(`${item.path}\n${item.language}\n${item.code}`);
    const restoredCount = item.result.findings.filter(
      (finding) => finding.title !== "Model returned unstructured review text",
    ).length;
    appendTerminal([`$ history ${item.path}`, `restored ${restoredCount} comments`]);
  };

  const runReview = async () => {
    setBusy(true);
    setError(null);
    appendTerminal([`$ review ${path}`, "analyzing current editor contents..."]);
    try {
      const res = await fetch("/v1/reviews/realtime", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          language,
          path,
          content: code,
          enable_memory: false,
        }),
      });
      if (!res.ok) {
        throw new Error(await res.text());
      }
      const payload = (await res.json()) as ReviewResult;
      const findings = payload.findings.filter(
        (finding) => finding.title !== "Model returned unstructured review text",
      );
      const cleaned = { ...payload, findings };
      setResult(cleaned);
      const item: HistoryItem = {
        id: payload.review_id,
        createdAt: new Date().toISOString(),
        language,
        path,
        code,
        result: cleaned,
      };
      setHistory((prev) => [item, ...prev.filter((entry) => entry.id !== item.id)].slice(0, 20));
      setActiveHistoryId(item.id);
      setFilter("all");
      appendTerminal([
        `model ${payload.model} · ${payload.latency_ms ?? "?"} ms`,
        ...(payload.llm_warning ? [payload.llm_warning] : []),
        findings.length === 0
          ? "no issues found in the current file"
          : `found ${findings.length} issue(s)`,
        ...findings.map(
          (finding) =>
            `[${finding.category}] line ${finding.start_line ?? "?"}  ${finding.title}`
        ),
      ]);
      await refreshMeta();
    } catch (e) {
      setError(String(e));
      appendTerminal([`review failed: ${String(e)}`]);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (view !== "app") return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "s") {
        event.preventDefault();
        saveFile();
        return;
      }
      if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
        event.preventDefault();
        if (!busy && code.trim()) void runReview();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [view, busy, code, language, path, token, files, activeFileId]);

  if (view === "home") {
    return (
      <Home
        theme={theme}
        onToggleTheme={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
        onOpenWorkspace={openWorkspace}
      />
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button type="button" className="sidebar-brand home-link" onClick={openHome}>
          <div className="logo">CR</div>
          <div>
            <strong>CodeReview</strong>
            <span>Back to home</span>
          </div>
        </button>

        <div className="sidebar-section">
          <div className="sidebar-label-row">
            <div className="sidebar-label">Files</div>
            <button
              type="button"
              className="ghost sidebar-add"
              onClick={() => {
                setNewFileName("untitled.py");
                setNewFileLanguage(language);
                setNewFileOpen(true);
              }}
            >
              New file
            </button>
          </div>
          <div className="sample-list">
            {files.map((file) => (
              <div key={file.id} className={`file-row ${file.id === activeFileId ? "active" : ""}`}>
                <button
                  type="button"
                  className={`sample-item ${file.id === activeFileId ? "active" : ""}`}
                  onClick={() => openFile(file)}
                >
                  {file.path || "untitled"}
                </button>
                {files.length > 1 && (
                  <button
                    type="button"
                    className="file-close"
                    onClick={() => closeFile(file.id)}
                    aria-label={`Close ${file.path}`}
                  >
                    ×
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="sidebar-section">
          <div className="sidebar-label">Samples</div>
          <div className="sample-list">
            {SAMPLES.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`sample-item ${item.id === sampleId ? "active" : ""}`}
                onClick={() => loadSample(item)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <div className="sidebar-section sidebar-history">
          <div className="sidebar-label">History</div>
          <div className="history-list">
            {history.length === 0 && <div className="empty">No reviews yet.</div>}
            {history.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`history-item ${item.id === activeHistoryId ? "active" : ""}`}
                onClick={() => restoreHistory(item)}
              >
                <strong>{item.path}</strong>
                <span>
                  {new Date(item.createdAt).toLocaleTimeString()} · {item.result.findings.length} comments
                </span>
                <em>
                  {item.result.findings.map((finding) => finding.title).join(" · ") || "No issues found"}
                </em>
              </button>
            ))}
          </div>
        </div>

        <div className="sidebar-foot">
          <label>
            API key
            <input
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="devkey"
            />
          </label>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <div>
              <div className="file-title">
                {path || "untitled"}
                {dirty ? " •" : ""}
              </div>
              <div className="file-sub">{dirty ? "Unsaved changes" : "Saved"}</div>
            </div>
          </div>
          <div className="topbar-right">
            <span className="metric-chip">
              <strong>{metrics?.reviews_last_7d ?? "—"}</strong> reviews
            </span>
            <span className="metric-chip">
              <strong>
                {metrics?.p95_latency_ms != null ? `${Math.round(metrics.p95_latency_ms)} ms` : "—"}
              </strong>{" "}
              p95
            </span>
            <button
              type="button"
              className="theme-toggle"
              onClick={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
            >
              {theme === "dark" ? "Light" : "Dark"}
            </button>
            <div className="status-pill">
              <span className={`dot ${apiUp ? "" : "off"}`} />
              {apiUp === null ? "Checking API" : apiUp ? "API online" : "API offline"}
            </div>
          </div>
        </header>

        <section className="main-grid">
          <div className="editor-pane">
            <div className="pane-toolbar">
              <div className="meta-row">
                <select value={language} onChange={(e) => setLanguage(e.target.value)}>
                  <option value="python">Python</option>
                  <option value="javascript">JavaScript</option>
                  <option value="typescript">TypeScript</option>
                </select>
                <input value={path} onChange={(e) => setPath(e.target.value)} />
              </div>
              <div className="toolbar">
                <button
                  type="button"
                  className="ghost"
                  onClick={() => {
                    setNewFileName("untitled.py");
                    setNewFileLanguage(language);
                    setNewFileOpen(true);
                  }}
                >
                  New file
                </button>
                <button type="button" className="ghost" onClick={saveFile}>
                  Save
                </button>
                <button
                  type="button"
                  className="ghost"
                  onClick={() => {
                    setPasteDraft("");
                    setPasteOpen(true);
                  }}
                >
                  Paste
                </button>
                <button
                  type="button"
                  className="ghost"
                  onClick={() => {
                    setCode("");
                    setResult(null);
                    setHighlightLine(null);
                    appendTerminal(["$ clear", "editor cleared"]);
                  }}
                >
                  Clear
                </button>
                <button className="primary" type="button" onClick={runReview} disabled={busy || !code.trim()}>
                  {busy ? "Reviewing…" : "Run review"}
                </button>
              </div>
            </div>
            <div className="editor-shell">
              <pre className="gutter" ref={gutterRef}>
                {lineNumbers(code, highlightLine)}
              </pre>
              <textarea
                ref={editorRef}
                className="code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                onScroll={(e) => {
                  if (gutterRef.current) {
                    gutterRef.current.scrollTop = e.currentTarget.scrollTop;
                  }
                }}
                placeholder="Paste or type any amount of code here"
              />
            </div>
          </div>

          <div className="review-pane">
            <div className="pane-toolbar">
              <div className="file-title">Review output</div>
              <span className="hint">
                {result ? `${result.model} · ${result.latency_ms ?? "?"} ms` : "Ctrl+Enter to run"}
              </span>
            </div>
            <div className="review-body">
              <pre className="terminal" ref={terminalRef}>
                {terminal.join("\n")}
                {busy ? "\nworking..." : ""}
              </pre>
              {error && <div className="error">{error}</div>}
              {!result && !busy && <div className="empty">Run a review to see findings for this file.</div>}
              {result && (
                <>
                  <div className="summary">
                    <button
                      type="button"
                      className={`chip ${filter === "all" ? "active" : ""}`}
                      onClick={() => setFilter("all")}
                    >
                      All {reviewFindings.length}
                    </button>
                    <button
                      type="button"
                      className={`chip ${filter === "bug" ? "active" : ""}`}
                      onClick={() => setFilter("bug")}
                    >
                      Bugs {counts.bug}
                    </button>
                    <button
                      type="button"
                      className={`chip ${filter === "security" ? "active" : ""}`}
                      onClick={() => setFilter("security")}
                    >
                      Security {counts.security}
                    </button>
                    <button
                      type="button"
                      className={`chip ${filter === "quality" ? "active" : ""}`}
                      onClick={() => setFilter("quality")}
                    >
                      Quality {counts.quality}
                    </button>
                    {reviewFindings.some(canApplyFix) && (
                      <button type="button" className="ghost" onClick={applyAllFixes}>
                        Fix remaining
                      </button>
                    )}
                  </div>
                  {visibleFindings.length === 0 && (
                    <div className="empty">No issues found in the current file.</div>
                  )}
                  {visibleFindings.map((finding) => (
                    <article
                      className="finding"
                      key={finding.id}
                      onClick={() => setHighlightLine(finding.start_line ?? null)}
                    >
                      <div className="finding-meta">
                        <span className={`badge sev-${finding.severity}`}>{finding.severity}</span>
                        <span>{finding.category}</span>
                        {finding.start_line != null && <span>line {finding.start_line}</span>}
                      </div>
                      <h3>{finding.title}</h3>
                      <p>{finding.detail}</p>
                      {finding.suggested_fix && <pre className="fix">{finding.suggested_fix}</pre>}
                      {canApplyFix(finding) && (
                        <button
                          type="button"
                          className="ghost"
                          onClick={(event) => {
                            event.stopPropagation();
                            applyFix(finding);
                          }}
                        >
                          Fix line {finding.start_line ?? ""}
                        </button>
                      )}
                    </article>
                  ))}
                </>
              )}
            </div>
          </div>
        </section>
      </div>

      {newFileOpen && (
        <div className="modal-backdrop" onClick={() => setNewFileOpen(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <h2>New file</h2>
            <p>Create an empty file and start typing or paste code into it.</p>
            <label className="modal-field">
              File name
              <input
                value={newFileName}
                onChange={(e) => {
                  setNewFileName(e.target.value);
                  setNewFileLanguage(languageFromPath(e.target.value, newFileLanguage));
                }}
                placeholder="untitled.py"
              />
            </label>
            <label className="modal-field">
              Language
              <select
                value={newFileLanguage}
                onChange={(e) => setNewFileLanguage(e.target.value)}
              >
                <option value="python">Python</option>
                <option value="javascript">JavaScript</option>
                <option value="typescript">TypeScript</option>
              </select>
            </label>
            <div className="actions">
              <button type="button" className="ghost" onClick={() => setNewFileOpen(false)}>
                Cancel
              </button>
              <button type="button" className="primary" onClick={createFile}>
                Create file
              </button>
            </div>
          </div>
        </div>
      )}

      {pasteOpen && (
        <div className="modal-backdrop" onClick={() => setPasteOpen(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <h2>Paste code</h2>
            <p>This replaces the current editor contents.</p>
            <textarea
              ref={pasteRef}
              className="code"
              value={pasteDraft}
              onChange={(e) => setPasteDraft(e.target.value)}
              placeholder="Paste your code here with Ctrl+V"
            />
            <div className="actions">
              <button type="button" className="ghost" onClick={() => setPasteOpen(false)}>
                Cancel
              </button>
              <button type="button" className="primary" onClick={confirmPaste}>
                Use this code
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
