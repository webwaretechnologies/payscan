#!/usr/bin/env bash
# Find public repos with payment-webhook code, clone them, run PayScan on each,
# and write a per-repo and per-rule summary.
#
# Usage: scripts/scan_repos.sh [options]
#   -q, --queries FILE   Code-search queries, one per line (default: scripts/corpus-queries.txt)
#   -r, --repos FILE     Skip the search and scan these repos (owner/name per line)
#   -l, --limit N        Results per query (default: 30, GitHub max 100)
#   -w, --workdir DIR    Where clones and results go (default: ./corpus)
#   -d, --delay SECONDS  Pause between searches to respect rate limits (default: 7)
#   -c, --cleanup        Delete each clone after it is scanned (saves disk)
#   -n, --dry-run        Search and list repos, but don't clone or scan
#   -h, --help           Show this help
#
# Output (in WORKDIR):
#   repos.txt                     repos found or given, one per line
#   src/<owner>__<name>/          shallow clones
#   results/<owner>__<name>/      payscan-report.json and payscan-report.md
#   summary.csv                   one row per repo: commit and counts by severity
#   rules.csv                     findings per rule, and how many repos each rule hit
#   errors.log                    repos that failed to clone or scan
#
# Needs: gh (signed in), git, payscan, python3.
# Set GH or PAYSCAN to override the commands (used by the tests).
#
# Findings in other people's repos can be real vulnerabilities. Don't publish
# repo names with findings. Report serious issues privately (SECURITY.md or
# GitHub private vulnerability reporting).

set -euo pipefail

GH="${GH:-gh}"
PAYSCAN="${PAYSCAN:-payscan}"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
queries_file="$script_dir/corpus-queries.txt"
repos_file=""
limit=30
workdir="./corpus"
delay=7
cleanup=0
dry_run=0

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p;}' "${BASH_SOURCE[0]}"; }
die() { echo "scan_repos: $*" >&2; exit 2; }
log() { echo "scan_repos: $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -q|--queries) queries_file="${2:?missing value for $1}"; shift 2 ;;
    -r|--repos) repos_file="${2:?missing value for $1}"; shift 2 ;;
    -l|--limit) limit="${2:?missing value for $1}"; shift 2 ;;
    -w|--workdir) workdir="${2:?missing value for $1}"; shift 2 ;;
    -d|--delay) delay="${2:?missing value for $1}"; shift 2 ;;
    -c|--cleanup) cleanup=1; shift ;;
    -n|--dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

if ! [[ "$limit" =~ ^[0-9]+$ ]] || (( limit < 1 || limit > 100 )); then die "--limit must be 1-100"; fi
[[ "$delay" =~ ^[0-9]+$ ]] || die "--delay must be a whole number of seconds"

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' not found on PATH"; }
need "$GH"
need git
need python3
(( dry_run )) || need "$PAYSCAN"

mkdir -p "$workdir/src" "$workdir/results"
workdir="$(cd "$workdir" && pwd)"
repo_list="$workdir/repos.txt"
errors="$workdir/errors.log"
: > "$errors"

# Only accept plain owner/name, so a repo name can never be read as a path or option.
valid_repo() { [[ "$1" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && "$1" != *..* ]]; }

# 1. Build the repo list.
if [[ -n "$repos_file" ]]; then
  [[ -f "$repos_file" ]] || die "repos file not found: $repos_file"
  { grep -Ev '^[[:space:]]*(#|$)' "$repos_file" || true; } | sed 's/[[:space:]]//g' | sort -u > "$repo_list.tmp"
else
  [[ -f "$queries_file" ]] || die "queries file not found: $queries_file"
  : > "$repo_list.tmp"
  first=1
  while IFS= read -r query || [[ -n "$query" ]]; do
    query="${query%$'\r'}"
    [[ -z "${query//[[:space:]]/}" || "$query" =~ ^[[:space:]]*# ]] && continue
    (( first )) || sleep "$delay"
    first=0
    log "searching: $query"
    # Word-split on purpose so qualifiers like language:python reach gh as separate terms.
    # shellcheck disable=SC2086
    if ! "$GH" search code $query --limit "$limit" --json repository \
        --jq '.[].repository.nameWithOwner' >> "$repo_list.tmp"; then
      echo "search failed: $query" >> "$errors"
    fi
  done < "$queries_file"
  sort -u -o "$repo_list.tmp" "$repo_list.tmp"
fi

: > "$repo_list"
while IFS= read -r repo; do
  if valid_repo "$repo"; then echo "$repo" >> "$repo_list"; else echo "skipped invalid name: $repo" >> "$errors"; fi
done < "$repo_list.tmp"
rm -f "$repo_list.tmp"

total=$(wc -l < "$repo_list" | tr -d ' ')
log "$total repos in $repo_list"
if (( dry_run )); then cat "$repo_list"; exit 0; fi
(( total > 0 )) || die "no repos to scan"

# 2. Clone and scan each repo.
n=0
while IFS= read -r repo; do
  n=$((n + 1))
  slug="${repo/\//__}"
  src="$workdir/src/$slug"
  out="$workdir/results/$slug"
  log "[$n/$total] $repo"

  if [[ ! -d "$src/.git" ]]; then
    rm -rf "$src"
    if ! "$GH" repo clone "$repo" "$src" -- --depth 1 --quiet </dev/null >/dev/null 2>&1; then
      echo "clone failed: $repo" >> "$errors"
      continue
    fi
  fi

  mkdir -p "$out"
  git -C "$src" rev-parse HEAD > "$out/commit.txt" 2>/dev/null || echo unknown > "$out/commit.txt"
  echo "$repo" > "$out/repo.txt"
  if ! "$PAYSCAN" scan "$src" -f json,md -o "$out" --fail-on none -q </dev/null; then
    echo "scan failed: $repo" >> "$errors"
  fi

  if (( cleanup )); then rm -rf "$src"; fi
done < "$repo_list"

# 3. Summarize.
python3 - "$workdir" <<'PY'
import csv, json, sys
from collections import Counter
from pathlib import Path

workdir = Path(sys.argv[1])
sev = ["critical", "high", "medium", "low", "info"]
rule_findings, rule_repos = Counter(), Counter()
rows = []
for d in sorted((workdir / "results").iterdir()):
    report = d / "payscan-report.json"
    if not report.is_file():
        continue
    data = json.loads(report.read_text())
    summary = data["summary"]
    rows.append([(d / "repo.txt").read_text().strip(), (d / "commit.txt").read_text().strip()]
                + [summary.get(s, 0) for s in sev] + [summary.get("total", 0)])
    ids = Counter(f["rule_id"] for f in data["findings"])
    rule_findings.update(ids)
    rule_repos.update(ids.keys())

with open(workdir / "summary.csv", "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["repo", "commit", *sev, "total"])
    w.writerows(rows)
with open(workdir / "rules.csv", "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["rule_id", "findings", "repos", "true_positives", "false_positives"])
    for rule in sorted(rule_findings):
        w.writerow([rule, rule_findings[rule], rule_repos[rule], "", ""])

hit = sum(1 for r in rows if r[-1])
print(f"scan_repos: scanned {len(rows)} repos, {hit} with findings, "
      f"{sum(rule_findings.values())} findings total", file=sys.stderr)
print(f"scan_repos: wrote {workdir / 'summary.csv'} and {workdir / 'rules.csv'}", file=sys.stderr)
PY

if [[ -s "$errors" ]]; then
  log "$(wc -l < "$errors" | tr -d ' ') problems logged in $errors"
fi
