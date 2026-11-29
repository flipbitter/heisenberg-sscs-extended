# heisenberg/compromise_analysis.py

import csv
import os
import sys
import argparse
import tempfile
from dataclasses import dataclass, field

from .config import Settings

_settings = Settings()
DEFAULT_OUTPUT = getattr(_settings, "output_csv", "analyze_matches.csv")

from .sbom_utils import (
    write_repos_file,
    load_repos_from_file,
    run_github_sbom_script,
    iter_selected_sboms,
    cleanup_sbom_dir,
)


@dataclass
class Investigation:
    """Structured result of an analyze run: shared by the CLI and MCP."""

    targets: list
    header: list = field(default_factory=list)
    matches: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)


def investigate(
    targets,
    *,
    sbom=None,
    repos=None,
    org=None,
    case_sensitive=False,
    column="package",
    sbom_dir=None,
    keep_sboms=False,
):
    """Search dependency inventories for investigation targets."""
    if (sbom is None) == (repos is None):
        raise ValueError("provide exactly one of: sbom, repos")
    inv = Investigation(targets=list(targets))

    if sbom is not None:
        inv.header, rows = run_analyze(
            sbom, targets, case_sensitive, match_column=column
        )
        inv.matches = [{"repo_name": None, **dict(zip(inv.header, r))} for r in rows]
        inv.coverage = {"mode": "sbom", "sbom": sbom, "complete": True}
        return inv

    work_dir = sbom_dir or tempfile.mkdtemp(prefix="heisenberg-sbom-")
    scanned, missing, generated = [], [], False
    try:
        write_repos_file(work_dir, repos, _settings.repos_file_name)
        generated = run_github_sbom_script(work_dir, org, _settings.repos_file_name)
        if not generated:
            inv.errors.append("SBOM generation subprocess failed (details on stderr)")
        for repo in repos:
            path = os.path.join(work_dir, f"{repo}_sbom.csv")
            if not os.path.exists(path):
                missing.append(repo)
                continue
            try:
                header, rows = run_analyze(
                    path, targets, case_sensitive, match_column=column
                )
            except (ValueError, OSError) as e:
                inv.errors.append(f"{repo}: {e}")
                missing.append(repo)
                continue
            inv.header = inv.header or header
            scanned.append(repo)
            inv.matches += [{"repo_name": repo, **dict(zip(header, r))} for r in rows]
    finally:
        if not keep_sboms:
            cleanup_sbom_dir(work_dir)

    inv.coverage = {
        "mode": "repos",
        "org": org,
        "requested": list(repos),
        "scanned": scanned,
        "missing_sbom": missing,
        "complete": bool(generated) and not missing,
    }
    return inv


def _read_list_file(path):
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            out.append(s)
    return out


def _split_csv_list(s):
    if not s:
        return []
    return [x.strip() for x in s.split(",") if x.strip()]


def _normalize(s, case_sensitive):
    s = (s or "").strip()
    return s if case_sensitive else s.lower()


def _dedupe_rows_preserve_order(rows):
    seen = set()
    out = []
    for r in rows:
        key = tuple(r)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _load_header_and_rows(sbom_csv, match_column="package"):
    if not os.path.exists(sbom_csv):
        raise FileNotFoundError(f"SBOM not found: {sbom_csv}")
    with open(sbom_csv, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        if match_column not in header:
            raise ValueError(f"SBOM CSV is missing required '{match_column}' column.")
        rows = list(reader)
    return header, rows


def run_analyze(sbom_csv, targets, case_sensitive, match_column="package"):
    print(f"[INFO] Loading SBOM: {sbom_csv}", file=sys.stderr)
    header, rows = _load_header_and_rows(sbom_csv, match_column=match_column)

    print(
        f"[INFO] Matching {len(targets)} targeta against column '{match_column}'",
        file=sys.stderr,
    )
    wanted = {_normalize(x, case_sensitive) for x in targets if x.strip()}

    matches = []
    for row in rows:
        pkg = row.get(match_column, "")
        if _normalize(pkg, case_sensitive) in wanted:
            matches.append([row.get(col, "") for col in header])

    matches = _dedupe_rows_preserve_order(matches)
    print(f"[INFO] Found {len(matches)} matching row(s)", file=sys.stderr)
    return header, matches


def add_arguments(parser):
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("-sbom", "--sbom", help="Path to SBOM CSV to scan.")
    target.add_argument(
        "-r", "--repos", help="Comma-separated repo list, e.g. 'repo1,repo2'."
    )
    target.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="Use repos from repos.txt (requires --org/--repos-file).",
    )

    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument(
        "-pkg", "--pkg", help="Comma-separated package names, e.g. 'pkg1,pkg2'."
    )
    g.add_argument("-file", "--file", help="Text file of package names (one per line).")

    parser.add_argument(
        "-o",
        "--output",
        "--out",
        dest="output",
        default=DEFAULT_OUTPUT,
        help=f"Output CSV path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Match package names case-sensitively (default: case-insensitive).",
    )
    parser.add_argument(
        "--column",
        default="package",
        help="CSV column to match against (default: 'package'). Use 'full_action' for actions investigations.",
    )
    parser.add_argument(
        "--org",
        default=_settings.org,
        help="GitHub org name (used when -r/--repos or -a/--all is provided).",
    )
    parser.add_argument(
        "--repos-file",
        default=_settings.repos_file_name,
        help="Path to repos.txt (used with -a/--all).",
    )
    parser.add_argument(
        "--sbom-dir",
        default=_settings.sbom_dir,
        help="Directory to write/read SBOM CSVs when using repo mode.",
    )


def parse_cli():
    p = argparse.ArgumentParser(
        description="Analyze SBOM CSV for presence of specific package names."
    )
    add_arguments(p)
    return p.parse_args()


# def _analyze_single(
#     sbom_csv,
#     targets,
#     case_sensitive,
#     writer,
#     wrote_header: list[bool],
#     repo_name: str | None = None,
# ):
#     header, rows = run_analyze(sbom_csv, targets, case_sensitive)
#     if repo_name:
#         if not wrote_header[0]:
#             writer.writerow(["repo_name"] + header)
#             wrote_header[0] = True
#         for r in rows:
#             writer.writerow([repo_name] + r)
#     else:
#         if not wrote_header[0]:
#             writer.writerow(header)
#             wrote_header[0] = True
#         writer.writerows(rows)


def main(args=None):
    args = args or parse_cli()
    targets = _split_csv_list(args.pkg) if args.pkg else _read_list_file(args.file)
    if not targets:
        print("[ERROR] No package names provided.", file=sys.stderr)
        return 2

    if getattr(args, "sbom", None):
        try:
            inv = investigate(
                targets,
                sbom=args.sbom,
                case_sensitive=args.case_sensitive,
                column=args.column,
            )
        except Exception as e:
            print(f"[ERROR] {e}")
            return 1
        header = inv.header
        rows = [[m.get(c, "") for c in inv.header] for m in inv.matches]
    else:
        if args.all:
            selected_repos = load_repos_from_file(args.repos_file)
        else:
            selected_repos = [
                r.strip() for r in (args.repos or "").split(",") if r.strip()
            ]
        if not selected_repos:
            print("[ERROR] No repositories selected.")
            return 2
        inv = investigate(
            targets,
            repos=selected_repos,
            org=args.org,
            case_sensitive=args.case_sensitive,
            column=args.column,
            sbom_dir=args.sbom_dir,
        )
        for repo in inv.coverage["missing_sbom"]:
            print(f"[WARN] SBOM not found for repo '{repo}'")
        if not inv.coverage["scanned"]:
            print("[WARN] SBOM generation failed; aborting.")
            return 1
        header = ["repo_name"] + inv.header
        rows = [
            [m["repo_name"]] + [m.get(c, "") for c in inv.header] for m in inv.matches
        ]

    try:
        if args.output == "-":
            writer = csv.writer(sys.stdout)
            writer.writerow(header)
            writer.writerows(rows)
            print("[INFO] Wrote matches to stdout", file=sys.stderr)
        else:
            with open(args.output, "w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(header)
                writer.writerows(rows)
            print(f"[INFO] Done. Results saved to {args.output}")
    except Exception as e:
        print(f"[ERROR] Failed to write output: {e}")
        return 1
    return 0


def cli(args=None):
    return main(args)


if __name__ == "__main__":
    sys.exit(main())
