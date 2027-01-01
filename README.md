# VALID (minimum viable product)

**VALID** stands for Verified Assessment of Likelihood, Impact, and Damage.

A cyber news aggregator that collects vulnerability reporting, enriches it
from authoritative sources, and scores each item with a rule-based
Criticality, Accessibility, Recuperability, Vulnerability, Effect,
Recognizability (CARVER) matrix for a human analyst to review.

This version is fully deterministic: no language model is involved yet. The
unit of assessment is one Common Vulnerabilities and Exposures (CVE) ID.

## Pipeline

```
collect -> enrich -> score -> follow -> claims -> triage -> cluster -> eei -> report
 KEV        NVD       rule-    primary   Claude    Claude    rule-      Markdown
 RSS feeds  EPSS      based    sources   (opt.)    (opt.)    based      + JSON
```

- **collect**: CISA Known Exploited Vulnerabilities (KEV) catalog plus RSS
  feeds from `config/sources.yaml`. CVE IDs are pulled from article titles,
  summaries, and (optionally) full article text. Articles are deduplicated by
  canonical URL and by content hash.
- **enrich**: National Vulnerability Database (NVD) API 2.0 for description,
  Common Vulnerability Scoring System (CVSS) vector, reference tags (Patch,
  Mitigation, Exploit, Vendor Advisory), and affected product names (CPE).
  For CVEs the NVD has not scored yet, CISA Vulnrichment is a fallback CVSS
  source, with the report recording that the vector did not come from the NVD.
  FIRST Exploit Prediction Scoring System (EPSS) for exploitation likelihood.
- **score**: classifies the product into a role category
  (`config/criticality.yaml`), then applies `config/carver_rubric.yaml`.
  Every dimension records its score, the rule that fired, the evidence, and a
  confidence level. Each CVE is scored once, when first seen; later runs leave
  an existing assessment unchanged and only score CVEs not yet assessed (unless
  you re-score with `valid score --rescore`). The one exception is CISA KEV: a
  CVE whose KEV state escalates after it was scored (newly listed, or its
  known-ransomware flag turning to Known) is re-scored automatically at the end
  of the score stage, raising its Vulnerability to the confirmed-exploitation
  level, which can lift its total into a higher tier band (and so alert), instead
  of keeping its pre-KEV tier. Analyst overrides,
  history and the report's Change column are preserved. This is escalate-only: a
  KEV entry CISA later withdraws does not de-escalate a stored assessment.
- **follow** (optional, off by default): fetches the primary sources an
  in-window scored CVE's reporting points to. Candidates are the allowlisted
  outbound links captured from feed articles plus the allowlisted NVD references
  tagged Vendor Advisory, Patch or Mitigation. Each fetch is guarded (HTTPS and
  allowlist only, no private-network addresses, robots.txt honored, redirects
  re-validated per hop, HTML only, bounded size, Traffic Light Protocol (TLP)
  CLEAR only). A primary
  source is stored as its own article and linked to the CVEs that cite it, so
  claims extract from it too, but it never creates or re-activates a scored CVE.
  Configured in `config/primary_sources.yaml` (`enabled`, allowlist, per-run
  fetch cap); ships `enabled: false`.
- **claims** (optional, uses Claude): extracts atomic claims from each in-window
  article (plus any earlier article a prior run never extracted, so one left
  behind by the per-run cap or a budget halt is not stranded past the window),
  then keeps only those the code can ground: the supporting sentence
  must match the article verbatim, and CVE ids, versions and numbers must check
  out. Dropped claims are kept for audit. Enabled in `config/llm.yaml`
  (`claims.enabled`); it spends API credit (about 1.8 cents an article, so
  roughly 10 to 20 cents on a typical day's handful of CVE-bearing articles),
  so it needs `ANTHROPIC_API_KEY_VALID` set. With
  no key set, the stage skips and the rest of the run still completes; set
  `enabled: false` to turn it off entirely. `valid claims --refilter` re-applies the grounding filter
  to already-stored claims with no model call (and no cost), so a filter change
  takes effect without re-extracting.
- **triage** (optional, uses Claude): classifies each in-window article that has
  no linked CVE (plus any earlier such article a prior run never triaged, so it is
  not stranded past the window) (a vendor breach, a malware campaign, a social engineering
  tactic, a vulnerability with no CVE identifier yet, or not a security item at
  all) and extracts a grounded fact sheet for the analyst, on Claude Haiku. As
  with claims, the model only proposes; the code keeps only the facts whose
  supporting sentence matches the article verbatim, and records a failed attempt
  so it is neither re-billed nor silently lost. The fact sheet is a boost to an
  investigation, not a verdict: VALID holds no data about which vendors the
  business uses, so it never decides relevance on that basis; when non-CVE items
  are rendered, the report will always show the source link so the analyst can
  keep investigating. Enabled in `config/llm.yaml` (`triage.enabled`, on after a
  live smoke against the real no-CVE articles); it spends about a tenth of a cent
  an article on Claude Haiku, so set `enabled: false` to turn it off. With no
  `ANTHROPIC_API_KEY_VALID` set, the stage skips and the rest of the run still
  completes. The triage also assigns the item a category (the organization's
  role for a breach, what a campaign targets, the function a social engineering
  lure abuses), which code turns into a role score (see **role scoring**). The
  result is rendered on a separate `non-cve.md` page (see **report**); the role
  score is not folded into the CARVER total or a tier.
- **cluster** (deterministic, no cost): gives each triaged non-CVE article a
  stable item identity (a `non_cve_item`), the analog of a `cve_id`, so several
  reports of one event become one item. Like scoring, it assigns once: an article
  already linked to an item is left alone, and a new article joins an existing
  item of the same type and key within a 14-day window or starts its own. The key
  is conservative so a wrong merge cannot hide a story: the breached organization
  for a vendor breach, a named malware family for a campaign, and a singleton
  otherwise; it never keys on a threat actor or a dropped fact.
- **role scoring**: `config/item_rubrics.yaml` holds the non-CVE role rubrics (a
  vendor breach on the higher of its role and the data exposed, a malware
  campaign on what it targets, a social engineering tactic on the business
  function), and `valid/item_score.py` turns the model's assigned category into a
  score from those tables, the same deterministic split Criticality uses: the
  model assigns a category, code owns the score. Tuning the YAML re-scores every
  item with no re-triage, because the category is stored, not the score. A data
  level counts only when a grounded `data_exposed` fact was kept, so a score never
  rests on the model's guess. An item the model marks "none fits" is surfaced in a
  **Threat landscape** section for awareness, not scored; a stored category that
  is not a current rubric row is flagged for review rather than silently dropped.
  The score assumes the item is relevant to your business (VALID holds no data on
  which vendors or functions you use), and that assumption is printed with each
  item.
- **eei** (optional, uses Claude): writes the Essential Elements of Information,
  at most two short paragraphs per scored CVE, on Claude Sonnet. It writes only
  from the CARVER result, the enrichment facts (NVD, KEV, EPSS), and the CVE's own
  verified claim values (scoped to that CVE, so a roundup article's sibling claims
  never bleed in); it never sees raw article text. Deterministic code then checks
  the draft (two single paragraphs; every number, date and CVE id traces to that
  brief; acronyms expanded on first use; no em or en dashes; no banned FUD
  phrasing). On a failure it regenerates once, then stores the draft for analyst
  review and the report shows a flag instead of unverified prose. The narrative is
  stored with a hash of its brief, so a re-extraction or re-score marks it stale
  rather than showing an out-of-date summary. Enabled in `config/llm.yaml`
  (`eei.enabled`, off by default; `scope_tiers` limits which tiers get one, the
  default being EMERGENCY, and `scope_exploited` (default true) also covers any
  confirmed-exploited CVE below that tier); it spends API credit and needs
  `ANTHROPIC_API_KEY_VALID` set. With no key, the stage skips and the rest of the
  run still completes.
- **report**: `reports/<timestamp>/index.md` (sorted by tier, then total),
  one Markdown file per CVE, and `assessments.json`. The index table shows the same
  reference columns as the dashboard, derived read-only from the current records:
  CISA KEV, EPSS, CVSS 3.1 and 4.0 base scores, a remote code execution (RCE) verdict,
  and whether the CVE is remotely exploitable (the Tenable Vulnerability Priority
  Rating (VPR) is not included). That JSON is an object:
  `cve_items` (the CARVER assessments, sorted as in the index), `non_cve_items`
  (the role-scored and threat-landscape non-CVE items, each with its category,
  rationale, role score and basis, facts, and source links, in the page's order,
  not ranked by score), `non_cve_audit` (not_relevant, failed, and untriaged
  non-CVE articles, so none is a silent drop), and `non_cve_scoring_available`
  (false only when the item rubric failed to load). JSON string values (article
  text, titles, model prose) are verbatim and are NOT Markdown-escaped the way the
  pages are, so a consumer that renders them must escape them first. Each CVE's
  page carries an
  **Attack chain and prerequisites** section, derived in code from the verified
  facts: what the CVE targets, and the honest preconditions a threat actor needs
  (where they must be, what privileges and user interaction are required, how
  reliable the attack is), its impact, exploitation status, and whether a patch
  is referenced. That section also lists **reported conditions**: grounded
  `prerequisite` and `initial_access` claims from the reporting that a severity
  vector cannot express (an account is required, a feature must be enabled, an
  interface must be exposed), each attributed to the specific CVE it names so a
  condition on a multi-CVE roundup is never credited to a sibling it is not
  about. When the reporting says the CVE is used together with another
  vulnerability, a **part of an exploit chain** note lists the other chain
  members it names by identifier, so an analyst sees a flaw is only one link.
  Kept and dropped claims are rendered live from the claims
  table, each kept claim carrying an Admiralty Code rating (see below).
  Triaged articles with no CVE are written to a separate `non-cve.md` page and
  summarized in the index: each is a fact card (item type, target, grounded
  facts, with empty expected fact kinds marked and the source link always shown),
  and every in-window no-CVE article appears exactly once, with `not_relevant`,
  failed, and not-yet-triaged articles listed in audit sections rather than
  dropped. Each item carries its role score, the relevance assumption, and the
  model's one-sentence reasoning for the category (labeled as the model's
  classification, not a quoted fact, so the analyst can correct it); items
  the model found no category for are grouped under **Threat landscape**. These
  role scores are not folded into the CARVER total or a tier, so the page is
  labeled as such.
- **dashboard**: a local web view of the same day's items, for an analyst who
  would rather click than read Markdown. It renders from the same assembly the
  report uses (so the two never disagree). An index lists CVEs by tier with a
  review-window selector and the non-CVE items (every one keeping its source
  links); a per-CVE page shows the CARVER matrix and its evidence, the analyst
  briefing (shown or flagged by the same gate as the report), the verified
  facts, the source reporting and the kept and dropped claims. Needs the `web`
  extra (`pip install -e ".[web]"`); run it with `python -m valid dashboard`
  (binds `127.0.0.1:8000`; it has no authentication, so it warns if you bind it
  elsewhere). Reads open their own SQLite connection in `mode=ro`, so a read
  never changes the database.

  The analyst can also correct items from the dashboard. On a CVE: override a
  CARVER dimension's score (with a required reason) or its Criticality category,
  acknowledge it as reviewed, and revert any of these. An override recomputes
  that CVE's stored assessment in the same request, touching only the dimension
  you changed and recomputing the total and tier, so the five you did not touch
  keep their scores; a revert recomputes that dimension from the evidence stored
  now (the same inputs, so in a single review session it restores the prior
  value). On a
  non-CVE card: mark it not relevant, correct its category (chosen from that item
  type's own categories, which the server also enforces), detach an article to
  its own card, merge one card into another, acknowledge, and revert. Non-CVE
  corrections are a read overlay reapplied every time the day is assembled, so
  they never fight re-triage or re-clustering. Every correction is stored in the
  `analyst_overrides` table so it survives a pipeline re-run.

  Corrections open a separate `mode=rw` connection that still never migrates:
  the pipeline owns the schema. If you point the dashboard at a database written
  before the `analyst_overrides` table existed, actions are disabled with a note
  to run any `valid` command once (which migrates it) and reads still work. The
  server is loopback-only with no authentication, so to keep another page the
  analyst has open from posting to it, every write requires HTMX's `HX-Request`
  header and a loopback `Host`.
- **alert**: an opt-in email digest of CVEs that newly reach an alert tier (Act
  now). Off by default. It selects the day's CVEs at a trigger tier, skips any it
  has already alerted on (state kept in `alerts_sent`, one row per CVE, so a plain
  re-run never re-sends), and sends one plain-text digest: CVE id, tier, CARVER
  total, vendor and product, KEV due date and an NVD link, no article text. The
  subject is a fixed count, so a title from a feed can never inject a mail header.
  Config (`config/alerts.yaml`) holds only non-identifying settings; the
  addresses and the password come from the environment (`VALID_SMTP_HOST`,
  `VALID_SMTP_USERNAME`, `VALID_SMTP_FROM`, `VALID_SMTP_TO`, `SMTP_PASSWORD_VALID`),
  so nothing private is committed. TLS certificates are always verified. See the
  Run section for first-time setup (baseline, then enable).

Each kept claim is tagged with an **Admiralty Code** rating, derived in code and
computed live at report time: a source-reliability letter (A to F, from the
source's configured `reliability`; an unrated source is F) and an
information-credibility number (1 to 3). Credibility is 1 for an unattributed
exploitation claim on a CISA KEV CVE, 2 for an attributed one, for a patch
confirmed by an NVD Patch reference, or for a claim on a CVE corroborated by two
or more distinct cited sources; everything else is 3. Confirmation against a
specific CVE is applied only when the claim's article names exactly one CVE, so
a claim on a multi-CVE roundup is not credited to a CVE it may not be about. The
4 (doubtful) and 5 (improbable) rungs need a reliable signal that information is
contradicted, which VALID does not have, so they are not assigned.

## Setup (Ubuntu)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest                      # offline tests, no network needed
```

The analyst dashboard is opt-in, so the core install stays lean. Add the `web`
extra (FastAPI, uvicorn, Jinja2) when you want it:

```bash
pip install -e ".[dev,web]"
```

Optional but recommended: a free NVD API key raises the rate limit from about
5 to about 50 requests per 30 seconds.

```bash
export NVD_API_KEY="your-key"
```

## Run

```bash
valid run                       # collect, enrich, score, report (last 24 hours)
valid run --days 2              # a Monday run, covering the weekend
valid -v run --days 7           # verbose, items active in the last 7 days
valid collect --source thehackernews
valid score --days 0            # score any not-yet-assessed items (0 = no date filter)
valid triage                    # classify non-CVE articles (Claude; off by default)
valid eei                       # write the EEI narrative for scored CVEs (Claude; off by default)
valid report --out reports
valid dashboard --days 7        # local web view at http://127.0.0.1:8000 (needs the web extra)
valid alert --dry-run           # preview the email digest; send nothing (ignores --days)
valid --db data/cve-matrix-1.db vpr  # look up Tenable VPR for a CVE Matrix cohort (one-time; see below)
```

Each CVE Matrix tab reads its own cohort database sitting next to the main one:
Matrix 1 from `data/cve-matrix-1.db`, Matrix 2 from `data/cve-matrix-2.db`, Matrix 3 from
`data/cve-matrix-3.db`. Point `valid vpr`
at whichever cohort database you are backfilling.

`valid vpr` is a one-time proof of concept that reads the Tenable Vulnerability
Priority Rating (VPR) for each CVE in a CVE Matrix cohort from Tenable's public
plugin pages, and shows it as a column on that dashboard (a plain score from a
single-CVE plugin, a `~`-marked upper bound from a multi-CVE plugin, or `-` when
there is no coverage or it has not been looked up yet). It is display only: VPR never
feeds the CARVER score, tiers, alerts or EEI. It runs only against a cohort database
(a `batch_cohort` table), never the production `valid.db`, is paced and resumable
(`--cap`, `--delay`), and does not run on the daily timer. The supported long-term
path is a licensed Tenable API, not continued scraping.

Data lives in `data/valid.db` (SQLite, WAL mode). Delete it to start over, along
with its `data/valid.db-wal` and `data/valid.db-shm` sidecars. To copy the
database, use a SQLite online backup (`Connection.backup`, or the `sqlite3` CLI's
`.backup`), never a plain `cp`: in WAL mode committed rows can sit in the `-wal`
file, so copying only the main file gives a stale database.

### Email alerts (opt-in)

Off by default. To turn on the EMERGENCY email digest:

```bash
export VALID_SMTP_HOST="smtp.example.com"
export VALID_SMTP_FROM="valid@example.com"
export VALID_SMTP_TO="soc@example.com, lead@example.com"   # comma-separated
export SMTP_PASSWORD_VALID="your-app-password"             # never committed
valid alert --baseline            # record the whole current EMERGENCY backlog as already alerted (sends nothing)
# then set `enabled: true` in config/alerts.yaml
```

The scope is set in `config/alerts.yaml`: `trigger_tiers` (EMERGENCY by default)
plus, when `alert_exploited` is true (the default), any confirmed-exploited CVE
(CISA KEV or Microsoft) whatever its tier, since v2's category-capped totals can
hold an exploited CVE below EMERGENCY. After that, `valid run` (or `valid alert`)
emails a digest only for CVEs newly in scope (and re-alerts only on a genuine
escalation, never a demotion). Alerting is window-independent (it ignores
`--days`): it works from every current
assessment, so the baseline covers the whole backlog and a retry is never lost
when a CVE's activity ages out of the daily window. A failed send is not
recorded, so it retries next run, and the command exits nonzero so a cron job
notices.

A CVE that CISA adds to KEV after it was first scored is re-scored automatically
(see the score stage above), so a newly exploited CVE can cross into a trigger
tier and alert without a manual re-score.

## How the scores work

CARVER v2 (`Carver_Matrix_v2`): every dimension is scored 1 to 5, for a total out
of 30. Four dimensions come from the product-role category table
(`config/criticality.yaml`); the category table stores Criticality and
Recognizability on a 1 to 10 role scale (shared with the non-CVE item scoring),
which the scorer maps to 1 to 5 with `(x + 1) // 2`.

| Dimension | Inputs | Notes |
|---|---|---|
| Criticality | Product role category | The category's disaster-recovery (DR) tier, assuming the product is deployed. An initial estimate the analyst confirms against the manual DR lookup. |
| Accessibility | Product category network exposure | A category-level estimate (1 to 5), not the CVSS attack vector: VALID has no per-asset network data. |
| Recuperability | Product category DR tier | Recoverability: the same DR tier as Criticality (owner decision). |
| Vulnerability | Public exploit references, CISA KEV / Microsoft exploitation, the description text | Exploitation maturity: public exploit with no user action (5), confirmed exploited (4), user interaction required or no reported exploitation (3, a best-effort baseline), email delivery or a non-default feature precondition (2). Nothing is auto-assigned 1 ("Not vulnerable" is an analyst override only). EPSS is shown as a column, not folded into the score. |
| Effect | CVSS confidentiality, integrity, availability impact; remote code execution in the text | Remote code execution or full impact (5) down to no impact (1). |
| Recognizability | Product category discoverability | A category-level estimate of how easily exposed instances are found. |

Tiers are pure total bands (first match wins, set in `carver_rubric.yaml`):

1. **EMERGENCY**: total 25 or higher
2. **MEDIUM**: total 13 to 24
3. **LOW**: total 12 or lower

Exploitation and per-dimension scores no longer force a tier on their own; they
raise the total, and the total sets the tier. All numbers are starting values.
Calibrate them against past items you have already triaged before relying on the
tiers.

CVEs scored before the v2 cutover keep their v1 assessment (total out of 60,
tiers Act now / Prioritize / Routine / Awareness) until a `valid score --rescore`;
reports and the dashboard sort the two rubrics together by severity.

## Correcting a category

When an item is flagged "Product category not recognized," or the category is
wrong, add an override to `config/criticality.yaml`:

```yaml
overrides:
  CVE-2026-33333: Edge and perimeter
```

An override applies the next time a CVE is scored. Because each CVE is scored
once, add overrides before an item is first scored; an override added after a
CVE was already scored does not change its stored assessment unless you re-score
it (`valid score --rescore`).

A YAML override is the right tool when you want the correction to be part of the
configuration (reviewed, committed, applied to every future run). For a one-off
correction while reviewing the day, the dashboard's Criticality category
override does the same thing without editing YAML and applies to the stored
assessment immediately. The two can both name a CVE: the dashboard override
(stored in the database) wins over the YAML `overrides:` entry, and the CARVER
matrix's rule text says which source applied. Clear the dashboard override to
fall back to YAML (or to keyword matching).

Adding keywords to a category fixes the same product for future CVEs. Keywords
match as whole words, so `nas` does not match `nasdaq`. A category may also carry
`strong_only_keywords`: these match the vendor and product names (the KEV fields
and NVD CPE) but never the free-text description, so a term that reliably names a
product but is often mentioned in passing (an app that merely runs on IIS, say)
does not pull unrelated CVEs into the category.

To apply an override or a new keyword to CVEs that were already scored, run
`valid score --rescore` (add `--days 0` for all items, or `--days N` for the
window). A re-score rebuilds every dimension from the data already stored for the
CVE (NVD, EPSS and KEV), keeps the prior assessment as history, and a changed
total or tier bumps the CVE back into the next report. It does not re-fetch NVD,
so a newer NVD record (a CPE added after the CVE was first enriched) is not
picked up by a re-score alone.

## Adding a source

RSS or Atom: add an entry to `config/sources.yaml` with `type: rss`. Confirm the
feed URL is a live RSS or Atom feed first, then set `enabled: true`. The shipped
feeds are BleepingComputer, The Hacker News, GBHackers, Dark Reading, CISA
advisories, and Federal Bureau of Investigation (FBI) Internet Crime Complaint
Center (IC3) public service announcements. A feed whose article pages
block automated fetches (Dark Reading returns HTTP 403) is kept with
`fetch_full_text: false` so the RSS summary is used instead.

A new source type: write a function with the signature
`(source, conn, client, defaults) -> dict` in `valid/collectors/`,
register it in `COLLECTORS` in `collectors/__init__.py`, and add the type
name to `VALID_SOURCE_TYPES` in `config.py`.

## Known limits of this version

- Articles with no CVE ID (phishing campaigns, breaches, new social
  engineering tactics) are triaged by the optional Claude stage, clustered into
  items, role scored from `item_rubrics.yaml`, and rendered on the `non-cve.md`
  page. That role score is a single-axis signal and is not folded into the CARVER
  total or a tier, so it is not comparable to a CVE's score; and because VALID
  holds no data on which vendors or functions your business uses, the score
  assumes the item is relevant to you. Clustering keys only on strong identity signals
  (breached organization, named malware family), so it errs toward singletons:
  two reports of one event merge only when those match within the window, and
  otherwise show as separate items. When several sources do merge into one item,
  the card's fact sheet is drawn from the most recent source and says so; the
  other sources are linked for the detail they may add.
- No circular-reporting detection, and no fear, uncertainty, and doubt (FUD)
  filtering yet.
- NVD analysis lags for new CVEs. Items in that state are flagged and their
  defaults are marked low confidence. CISA Vulnrichment now supplies a fallback
  CVSS vector for these when it has one, though its coverage is partial.
- Some news sites block automated full-text fetches. When that happens the
  RSS summary is used, which may leave out CVE IDs that are only in the body.

## Changelog

### 2027-01-01

Brought the CVE Matrix reference columns into the daily runs (pull requests #88,
#89, #90). The columns are derived read-only from data the pipeline already
stores: CISA Known Exploited Vulnerabilities (KEV) status, Exploit Prediction
Scoring System (EPSS) probability, Common Vulnerability Scoring System (CVSS) 3.1
and 4.0 base scores, a remote code execution (RCE) verdict read from the CVE
text, and a remotely-exploitable verdict read from the CVSS attack vector. The
Tenable Vulnerability Priority Rating (VPR) is deliberately not included.

- Daily dashboard lists (Review and Today) show the columns plus a
  plain-language scoring why-popover (#88).
- A self-contained, single-file HTML export of the daily lists (#89).
- The Markdown report carries the same columns on its index table and on each
  per-CVE item page (#90).

The columns are display only: no change to scoring, tiering, alerting, the
briefing, or the run schedule.
