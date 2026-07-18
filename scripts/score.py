#!/usr/bin/env python3
"""
Scores CodeQL alerts against the labeled corpus.

Ground truth is encoded in method names: a method whose name starts with `bad`
is a true-positive site (should be flagged); one starting with `good` is a
true-negative site (should NOT be flagged). Each alert is attributed to its
enclosing method by line number. Reports per-pattern and overall
precision/recall/F1.
"""
import csv
import re
import sys
from pathlib import Path
from collections import defaultdict

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "corpus" / "src"
ALERTS = REPO / "results" / "alerts.csv"
OUT = REPO / "results" / "precision-recall.csv"

METHOD_RE = re.compile(r"\b(?:public|private|protected)\s+[\w<>\[\]]+\s+(bad\w*|good\w*)\s*\(")
RULE_RE = re.compile(r"(PQC-[A-Z]+-\d+)")


def method_index():
    """Map each corpus file (by basename) to a sorted list of (line, methodName)."""
    idx = {}
    for f in CORPUS.rglob("*.java"):
        entries = []
        for i, line in enumerate(f.read_text().splitlines(), start=1):
            m = METHOD_RE.search(line)
            if m:
                entries.append((i, m.group(1)))
        idx[f.name] = sorted(entries)
    return idx


def enclosing_method(entries, line):
    name = None
    for ln, nm in entries:
        if ln <= line:
            name = nm
        else:
            break
    return name


def label_of(method_name):
    if method_name is None:
        return None
    return "positive" if method_name.startswith("bad") else "negative"


def main():
    idx = method_index()
    # ground-truth site inventory: every bad*/good* method is a labeled site
    sites = {}  # (basename, method) -> label
    for f, entries in idx.items():
        for _, nm in entries:
            sites[(f, nm)] = label_of(nm)

    # alerts: rule -> set of (file, method) flagged
    flagged = defaultdict(set)
    alert_rules = set()
    with open(ALERTS) as fh:
        for row in csv.reader(fh):
            if not row:
                continue
            rule = RULE_RE.search(row[0] or "")
            if not rule:
                continue
            rule = rule.group(1)
            alert_rules.add(rule)
            # CodeQL CSV columns: name,desc,severity,message,path,startline,...
            base = Path(row[4]).name          # basename, unique per pattern
            line = int(row[5])
            method = enclosing_method(idx.get(base, []), line)
            if method:
                flagged[rule].add((base, method))

    # map each pattern to its file prefix for per-pattern positive/negative sets
    patterns = sorted({r for r in alert_rules} |
                      {"PQC-KEM-01", "PQC-KEM-02", "PQC-KEM-03", "PQC-KEM-04",
                       "PQC-SIG-01", "PQC-SIG-02", "PQC-HYB-01", "PQC-API-01"})

    # A pattern owns the corpus file whose name matches its code (Kem01 -> KEM-01)
    def owns(rule, filekey):
        fam, num = rule.split("-")[1], rule.split("-")[2]
        return filekey.lower().startswith(fam.lower() + num)

    rows = []
    tot_tp = tot_fp = tot_fn = 0
    for rule in patterns:
        pos = {(f, m) for (f, m), lab in sites.items() if lab == "positive" and owns(rule, f)}
        neg = {(f, m) for (f, m), lab in sites.items() if lab == "negative" and owns(rule, f)}
        hits = flagged.get(rule, set())
        tp = len(hits & pos)
        fp = len(hits & neg) + len({h for h in hits if h not in pos and h not in neg})
        fn = len(pos - hits)
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        rows.append((rule, len(pos), len(neg), tp, fp, fn,
                     f"{prec:.3f}", f"{rec:.3f}", f"{f1:.3f}"))

    P = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) else 1.0
    R = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) else 1.0
    F = 2 * P * R / (P + R) if (P + R) else 0.0

    with open(OUT, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["pattern", "positives", "negatives", "tp", "fp", "fn",
                    "precision", "recall", "f1"])
        w.writerows(rows)
        w.writerow(["OVERALL", "", "", tot_tp, tot_fp, tot_fn,
                    f"{P:.3f}", f"{R:.3f}", f"{F:.3f}"])

    print(f"{'pattern':<12}{'pos':>4}{'neg':>4}{'TP':>4}{'FP':>4}{'FN':>4}"
          f"{'prec':>8}{'rec':>8}{'f1':>8}")
    for r in rows:
        print(f"{r[0]:<12}{r[1]:>4}{r[2]:>4}{r[3]:>4}{r[4]:>4}{r[5]:>4}"
              f"{r[6]:>8}{r[7]:>8}{r[8]:>8}")
    print(f"{'OVERALL':<12}{'':>4}{'':>4}{tot_tp:>4}{tot_fp:>4}{tot_fn:>4}"
          f"{P:>8.3f}{R:>8.3f}{F:>8.3f}")


if __name__ == "__main__":
    main()
