"""Command line entry point.

    python -m valid run              # collect, enrich, score, follow, claims, triage, cluster, eei, report (last 24h)
    python -m valid collect [--source ID]
    python -m valid enrich  [--days N]
    python -m valid score   [--days N] [--rescore]   # --rescore re-scores already-assessed CVEs
    python -m valid triage  [--days N]   # classify non-CVE articles (Claude; off by default)
    python -m valid cluster              # group triaged non-CVE articles into items (deterministic)
    python -m valid eei     [--days N]   # write the EEI narrative for scored CVEs (Claude; off by default)
    python -m valid report  [--days N] [--out reports]

--days is the review window and defaults to 1 (a daily 24h review); use --days 2
after a weekend, or --days 0 for all items (for example a one-time first run).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

from . import db
from .claim_extract import claims_stage, refilter_claims
from .eei_extract import eei_stage
from .llm.config import load_llm_config
from .cluster import assign_non_cve_items
from .collectors import failed_sources, run_collectors
from .collectors.primary import load_primary_config
from .config import ConfigError, load_config, load_item_rubrics
from .follow import follow_stage
from .http import make_client
from .pipeline import dumps, item_ids, run_enrichment, run_scoring, since_iso
from .report import attach_eei, build_non_cve_items, with_claims, write_reports
from .triage_extract import triage_stage


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="valid", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config-dir", default="config")
    p.add_argument("--db", default="data/valid.db")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="pull enabled sources")
    c.add_argument("--source", help="run only this source id (even if disabled)")

    days_help = "items active in the last N days (0 = all); default 1 for a daily review, 2 after a weekend"
    for name, helptext in (("enrich", "NVD and EPSS lookups"), ("score", "rule-based CARVER")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--days", type=int, default=1, help=days_help)
        if name == "score":
            s.add_argument(
                "--rescore", action="store_true",
                help="re-score CVEs already assessed (overrides the score-once guard; "
                     "rebuilds every dimension from current NVD, EPSS and KEV data). "
                     "A changed total or tier bumps item activity, so the CVE returns "
                     "to the next report; combine with --days 0 to re-score all items.",
            )

    r = sub.add_parser("report", help="write Markdown and JSON")
    r.add_argument("--days", type=int, default=1, help=days_help)
    r.add_argument("--out", default="reports")

    cl = sub.add_parser("claims", help="extract grounded claims from articles (Claude)")
    cl.add_argument("--days", type=int, default=1, help=days_help)
    cl.add_argument("--refilter", action="store_true",
                    help="re-apply the grounding filter to stored claims; no model call, no cost")

    sub.add_parser("follow", help="fetch primary sources cited for in-window CVEs").add_argument(
        "--days", type=int, default=1, help=days_help)

    sub.add_parser("triage", help="classify non-CVE articles into item types (Claude)").add_argument(
        "--days", type=int, default=1, help=days_help)

    sub.add_parser("cluster", help="assign triaged non-CVE articles to items (deterministic, no cost)")

    sub.add_parser("eei", help="write the EEI narrative for scored CVEs (Claude)").add_argument(
        "--days", type=int, default=1, help=days_help)

    a = sub.add_parser("run", help="collect, enrich, score, follow, claims, triage, cluster, eei, report")
    a.add_argument("--days", type=int, default=1, help=days_help)
    a.add_argument("--out", default="reports")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        cfg = load_config(args.config_dir)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 2

    conn = db.connect(args.db)
    nvd_key = os.environ.get("NVD_API_KEY")
    days = getattr(args, "days", 1) or None
    exit_code = 0

    with make_client(cfg.defaults) as client:
        if args.command in ("collect", "run"):
            res = run_collectors(cfg.enabled_sources(getattr(args, "source", None)), conn, client, cfg.defaults)
            print("Collect:", dumps(res))
            failed = failed_sources(res)
            if failed:
                print(f"Source(s) failed: {', '.join(failed)}", file=sys.stderr)
                exit_code = 1

        if args.command in ("enrich", "run"):
            ids = item_ids(conn, days)
            if not nvd_key and len(ids) > 10:
                print(f"No NVD_API_KEY set: {len(ids)} NVD lookups at about 6.5 s each.", file=sys.stderr)
            print("Enrich:", dumps(run_enrichment(conn, client, ids, nvd_key)))

    if args.command in ("score", "run"):
        scored = run_scoring(conn, cfg, item_ids(conn, days), rescore=getattr(args, "rescore", False))
        tiers: dict[str, int] = {}
        for a in scored:
            tiers[a["tier"]] = tiers.get(a["tier"], 0) + 1
        print(f"Scored {len(scored)} items:", dumps(tiers))

    if args.command in ("follow", "run"):
        # Best-effort, like claims: a following failure must never cost the report.
        try:
            fstats = follow_stage(
                conn, days, config_dir=args.config_dir,
                announce=lambda m: print(m, file=sys.stderr),
            )
            print("Follow:", dumps(vars(fstats)))
        except Exception as exc:  # noqa: BLE001 - deliberately broad; report must still write
            logging.getLogger("valid.cli").warning("Following failed: %s", exc)
            print(f"Following error (skipped): {exc}", file=sys.stderr)

    if args.command in ("claims", "run"):
        # A claims failure must never cost the analyst the day's report, so the
        # whole stage is guarded here as a last resort on top of its own internal
        # skip-and-continue handling.
        try:
            if getattr(args, "refilter", False):
                print("Refilter:", dumps(refilter_claims(conn, config_dir=args.config_dir)))
            else:
                stats = claims_stage(
                    conn, days, config_dir=args.config_dir,
                    announce=lambda m: print(m, file=sys.stderr),
                )
                print("Claims:", dumps(vars(stats)))
        except Exception as exc:  # noqa: BLE001 - deliberately broad; report must still write
            logging.getLogger("valid.cli").warning("Claim extraction failed: %s", exc)
            print(f"Claim extraction error (skipped): {exc}", file=sys.stderr)

    if args.command in ("triage", "run"):
        # Like claims: a triage failure must never cost the analyst the day's
        # report, so the whole stage is guarded here on top of its own internal
        # skip-and-continue handling.
        try:
            tstats = triage_stage(
                conn, days, config_dir=args.config_dir,
                announce=lambda m: print(m, file=sys.stderr),
            )
            print("Triage:", dumps(vars(tstats)))
        except Exception as exc:  # noqa: BLE001 - deliberately broad; report must still write
            logging.getLogger("valid.cli").warning("Triage failed: %s", exc)
            print(f"Triage error (skipped): {exc}", file=sys.stderr)

    if args.command in ("cluster", "run"):
        # Deterministic, no model, no spend: assign any triaged non-CVE article
        # that has no item yet. Guarded so a failure never costs the report.
        try:
            print("Cluster:", dumps(vars(assign_non_cve_items(conn))))
        except Exception as exc:  # noqa: BLE001 - deliberately broad; report must still write
            logging.getLogger("valid.cli").warning("Clustering failed: %s", exc)
            print(f"Clustering error (skipped): {exc}", file=sys.stderr)

    if args.command in ("eei", "run"):
        # Like claims: an EEI failure must never cost the analyst the day's
        # report, so the whole stage is guarded on top of its own skip handling.
        try:
            estats = eei_stage(
                conn, days, config_dir=args.config_dir,
                announce=lambda m: print(m, file=sys.stderr),
            )
            print("EEI:", dumps(vars(estats)))
        except Exception as exc:  # noqa: BLE001 - deliberately broad; report must still write
            logging.getLogger("valid.cli").warning("EEI stage failed: %s", exc)
            print(f"EEI error (skipped): {exc}", file=sys.stderr)

    if args.command in ("report", "run"):
        assessments = db.latest_assessments(conn, since_iso(days))
        srcs = cfg.sources.get("sources", [])
        reliability = {s["id"]: s.get("reliability") for s in srcs}
        names = {s["id"]: s.get("name", s["id"]) for s in srcs}
        # Non-CVE triaged items are surfaced alongside CVEs; a day with no CVEs
        # but non-CVE items still writes a report. The item rubric is loaded here
        # and guarded: if it fails, the items render without role scores rather
        # than the report failing to write.
        item_rubrics = None
        try:
            item_rubrics = load_item_rubrics(args.config_dir, cfg.criticality)
        except ConfigError as exc:
            logging.getLogger("valid.cli").warning("Item rubric did not load: %s", exc)
            print(f"Item rubric error (non-CVE items shown without scores): {exc}", file=sys.stderr)
        non_cve = build_non_cve_items(
            db.triaged_non_cve_items(conn, since_iso(days)), names, reliability,
            rubrics=item_rubrics, criticality=cfg.criticality)
        if not assessments and not non_cve:
            print("Nothing to report. Run collect, enrich and score first.")
        else:
            if assessments:
                try:
                    primary_letter = load_primary_config(args.config_dir).reliability
                except ConfigError:
                    primary_letter = None
                with_claims(conn, assessments, reliability=reliability, names=names,
                            primary_letter=primary_letter)
                try:
                    eei_chars = load_llm_config(args.config_dir).eei.max_chars
                except ConfigError:
                    eei_chars = None
                if eei_chars is not None:
                    attach_eei(conn, assessments, eei_chars)
            out = write_reports(assessments, cfg.rubric, args.out, non_cve)
            print(f"Report: {out / 'index.md'}")

    conn.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
