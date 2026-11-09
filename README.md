# patchlag

**Live:** https://thewingthewong.github.io/patchlag/

How many days pass between a CVE going public and your Linux distribution shipping the fix? patchlag answers that
for Debian, Ubuntu and RHEL. It takes CISA's catalog of actively exploited vulnerabilities and every kernel.org CVE,
and joins them with each distro's own machine-readable security data. Package archives date when a fix actually
reached users. The delays are estimated with survival analysis, so a CVE that is still unfixed counts as still unfixed
rather than being dropped.

**Headline (data as of 2026-11-09).** Take the 3,870 Linux kernel CVEs published since Debian 13 came out that both
Debian 13 and Ubuntu 24.04 LTS were exposed to:

- **Debian 13 shipped a fix in a median of 12 days and fixed 78% within a month.**
- **Ubuntu 24.04 took 109 days and fixed 0% within a month.**
- Where both fixed the same CVE, Ubuntu was later 1,363 times out of 1,387.
- Many of those CVEs are recent (median follow-up 79 days). On the 1,597 published before August 2026 the
  medians are 15 and 104 days.

For actively exploited CVEs the gap is smaller and the samples are small. On the 29 that both Debian 12 and Ubuntu
24.04 were exposed to, the medians are 9 and 22 days.

![Kaplan-Meier curves: share of CVEs fixed vs days since disclosure, per release](assets/curves.png)

Why now: CVE-2026-98432, a use-after-free in the kernel's IPv4 TCP code, was disclosed on
15 October. Debian 13 shipped the fix on 16 October and Debian 12 on 17 October. On 9 November it is still open on
every supported Ubuntu release. patchlag asks whether that is one bad month or the usual pattern. For the kernel, it
is the usual pattern.

## Quickstart

Python 3.10 or newer. No dependencies.

```sh
git clone https://github.com/TheWingTheWong/patchlag && cd patchlag
python3 -m patchlag report      # headline tables from the committed dataset, offline, ~2 s
python3 -m patchlag check       # on a Debian/Ubuntu/RHEL box: which exploited CVEs is it exposed to?
python3 -m patchlag build       # re-download every source (~1 GB) and recompute everything, ~15 min
python3 -m unittest discover -s tests -t .
```

`report` output, complete and unedited:

```
patchlag: data as of 2026-11-09  (104 exploited CVEs outside browsers, 34 in browsers, 15862 kernel CVEs)

1. Matched comparisons: same CVEs, published after both releases existed, exposed in both at
   disclosure; unfixed ones counted as censored. Median days to a fix (95% CI), share fixed in 30 d:

  kernel debian:13 vs ubuntu:24.04   n= 3870   Debian 13       12 (12-13)  78%   Ubuntu 24.04   109 (104-110)   0%   log-rank p<1e-300
                                       median follow-up 79 d
  kernel debian:13 vs ubuntu:24.04   n= 1597   Debian 13       15 (15-17)  74%   Ubuntu 24.04   104 (101-109)   1%   log-rank p=5e-215
                                     ^ same comparison, only CVEs published before 2026-08-01
  kernel debian:12 vs ubuntu:24.04   n= 6721   Debian 12       29 (27-29)  57%   Ubuntu 24.04   109 (104-110)   2%   log-rank p=4e-268
                                       median follow-up 174 d
  kernel debian:12 vs ubuntu:22.04   n= 6013   Debian 12       28 (27-29)  57%   Ubuntu 22.04    81 (79-82)   5%   log-rank p=2e-280
                                       median follow-up 185 d
  kev debian:12 vs ubuntu:24.04      n=   29   Debian 12        9 (5-12)  86%   Ubuntu 24.04    22 (12-59)  55%   log-rank p=0.03
                                       median follow-up 467 d
  kev debian:12 vs rhel:9            n=   31   Debian 12       10 (6-14)  81%   RHEL 9          16 (8-27)  71%   log-rank p=0.2
                                       median follow-up 489 d
  kev ubuntu:24.04 vs rhel:9         n=   23   Ubuntu 24.04    35 (19-92)  43%   RHEL 9          22 (7-66)  61%   log-rank p=0.5
                                       median follow-up 467 d

2. Same CVE, both fixed: who shipped first? (positive = second release later)

  kernel debian:12 vs ubuntu:24.04       n= 3610  median +70 d   second later 3402, same day 1, first later 207
  kernel debian:13 vs ubuntu:24.04       n= 1387  median +77 d   second later 1363, same day 3, first later 21
  kernel ubuntu:24.04 vs ubuntu:22.04    n= 3949  median -11 d   second later 988, same day 688, first later 2273
  kev debian:12 vs ubuntu:24.04          n=   28  median +12 d   second later 21, same day 3, first later 4
  kev debian:12 vs rhel:9                n=   29  median +3 d   second later 17, same day 5, first later 7
  kev ubuntu:24.04 vs rhel:9             n=   22  median -13 d   second later 4, same day 4, first later 14

3. Kernel CVEs (kernel.org CNA, since 2024-02-13), main kernel package, all CVEs each release was exposed to:

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 6996 | 29 (27-29) | 17% | 56% | 73% | 1892 |
| Debian 13 | 4298 | 13 (12-13) | 29% | 77% | 92% | 241 |
| Ubuntu 22.04 | 7851 | 75 (74-76) | 0% | 5% | 64% | 2452 |
| Ubuntu 24.04 | 10011 | 97 (95-97) | 0% | 2% | 45% | 3171 |
| Ubuntu 26.04 | 5854 | 42 (42-42) | 1% | 17% | n/a* | 557 |

4. Actively exploited CVEs (CISA KEV) outside browsers, one unit per (CVE, release):

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 53 | 10 (6-12) | 40% | 81% | 90% | 5 |
| Debian 13 | 19 | 6 (1-17) | 63% | n/a* | n/a* | 1 |
| Ubuntu 22.04 | 56 | 21 (14-35) | 27% | 59% | 84% | 2 |
| Ubuntu 24.04 | 32 | 22 (12-92) | 28% | 53% | 66% | 2 |
| Ubuntu 26.04 | 6 | 4 (0-70) | 67% | 67% | 100% | 0 |
| RHEL 8 | 66 | 25 (16-53) | 24% | 58% | 74% | 0 |
| RHEL 9 | 43 | 20 (11-27) | 28% | 72% | 88% | 0 |
| RHEL 10 | 12 | 14 (0-51) | 25% | 67% | 78% | 1 |
| Ubuntu 22.04 (pro) | 10 | 157 (17-566) | 0% | 20% | 40% | 1 |
| Ubuntu 24.04 (pro) | 3 | 88 (72-343) | 0% | 0% | 67% | 0 |

   Browser packages only (chromium, firefox, thunderbird; snaps on Ubuntu, so not tracked there):

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 23 | 2 (1-2) | 96% | 100% | 100% | 0 |
| Debian 13 | 8 | 2 (1-3) | 88% | 100% | 100% | 0 |
| Ubuntu 22.04 | 3 | 5 (2-5) | 100% | 100% | 100% | 0 |
| Ubuntu 24.04 | 1 | n/a* (n/a*-n/a*) | n/a* | n/a* | n/a* | 1 |
| RHEL 8 | 10 | 4 (1-6) | 90% | 100% | 100% | 0 |
| RHEL 9 | 3 | 6 (1-6) | 100% | 100% | 100% | 0 |

5. Kernel fix cadence, last 365 days: distinct days a kernel CVE fix shipped, median and longest gap:

  Debian 12       13 days   median gap 33 d   longest 52 d
  Debian 13       20 days   median gap 14 d   longest 49 d
  Ubuntu 22.04    20 days   median gap 16 d   longest 50 d
  Ubuntu 24.04    20 days   median gap 16 d   longest 49 d
  Ubuntu 26.04     9 days   median gap 19 d   longest 28 d

6. Sensitivity: Debian fixes that reached stable only via a point release, dated +60 days. Kernel medians:
   Debian 12 37,  Debian 13 15,  Ubuntu 22.04 75,  Ubuntu 24.04 97,  Ubuntu 26.04 42

7. Exploited CVEs not yet fixed on the day CISA added them to KEV:
  Debian 12        18 of   51
  Debian 13         6 of   18
  Ubuntu 22.04     25 of   48
  Ubuntu 24.04     17 of   31
  Ubuntu 26.04      1 of    6
  RHEL 8           29 of   61
  RHEL 9           23 of   39
  RHEL 10           5 of   12

8. Exploited CVEs with no fix in any package on a supported release: 7 CVEs, 11 (CVE, release) pairs
  Ubuntu 22.04   CVE-2023-32409   public 1235 d   qtwebkit-opensource-src (ignored) wpewebkit (ignored)
  Ubuntu 24.04   CVE-2023-43000   public  369 d   qtwebkit-opensource-src (ignored)
  Debian 12      CVE-2026-3909    public  241 d   webkit2gtk wpewebkit (ignored)
  Ubuntu 22.04   CVE-2026-3909    public  241 d   qtwebkit-opensource-src (ignored) webkit2gtk (ignored) wpewebkit (ignored)
  Ubuntu 24.04   CVE-2026-3909    public  241 d   qtwebkit-opensource-src (ignored) webkit2gtk (deferred)
  Debian 12      CVE-2026-34197   public  216 d   activemq
  Debian 13      CVE-2026-34197   public  216 d   activemq
  Debian 12      CVE-2026-87902   public   48 d   wordpress
  Debian 12      CVE-2026-97229   public   27 d   ruby3.1
  RHEL 10        CVE-2026-97229   public   27 d   ruby (Affected) ruby4.0 (Affected)
  Debian 12      CVE-2026-119977  public    9 d   wordpress

* n/a: past the point where fewer than min(10, 5% of exposures) were still under observation, or never reached
```

"Exposures" are (CVE, release) pairs that the distro's own tracker lists as affected and still vulnerable on the day the
CVE went public. Ubuntu shows more kernel exposures than Debian because Debian already had more of the fixes before
the CVEs were published (see "What is excluded").

`check`, run against the example package list in `examples/` (an Ubuntu 24.04 machine that last upgraded in
mid-2025), first lines:

```
$ python3 -m patchlag check --os-release examples/ubuntu-24.04.os-release --packages examples/ubuntu-24.04.dpkg.txt
ubuntu:24.04: 9 source packages installed; data as of 2026-11-09
  missing-fix   CVE-2025-48384   git                  installed 1:2.43.0-1ubuntu7.1  ->  fix 1:2.43.0-1ubuntu7.3  (public 489 d, KEV since 2025-08-25)
  missing-fix   CVE-2025-38352   linux                installed 6.8.0-71.71  ->  fix 6.8.0-87.88  (public 475 d, KEV since 2025-09-04)
  missing-fix   CVE-2025-31277   webkit2gtk           installed 2.48.5-0ubuntu0.24.04.1  ->  fix 2.50.1-0ubuntu0.24.04.1  (public 467 d, KEV since 2026-03-20)
  ...
  no-fix-yet    CVE-2026-3909    webkit2gtk           installed 2.48.5-0ubuntu0.24.04.1  ->  no fix from the distro yet  (public 241 d, KEV since 2026-03-13)
```

`missing-fix` means the distro shipped a fix and this machine has not installed it. `no-fix-yet` means the distro has
not shipped one. The command exits 1 when anything is `missing-fix`, so it can gate a cron job or a CI step.

## What the numbers say

- **Kernel: Debian ships in days, Ubuntu in months.** The matched comparison takes CVEs published after both releases
  existed that both trackers list as exposed at disclosure, with unfixed ones censored. On those, Debian 13's median is
  12 days and Ubuntu 24.04's is 109. Debian 12 against Ubuntu 22.04 gives 28 days against 81. Among CVEs both fixed,
  Ubuntu 24.04 was later than Debian 13 on 1,363 of 1,387 (median gap +77 days). That pairing understates the gap,
  because it leaves out CVEs Debian fixed and Ubuntu still has open.
- **Ubuntu does not ship less often; each update carries older fixes.** In the last year, the main kernel package got a
  CVE fix on 20 distinct days for Debian 13 and 20 for Ubuntu 24.04, with a median gap of 14 and 16 days. So the
  cadence is the same and the latency is not. This fits how the two kernels are built. Debian 13 tracks upstream's
  6.12 long-term series, where fixes arrive already backported. Ubuntu 24.04's 6.8 kernel is not an upstream
  long-term series, so Canonical backports each fix itself and runs it through its multi-week SRU testing cycle.
  patchlag measures the delay; it does not test that explanation.
- **Debian 12 stalls.** It starts fast but flattens at about 76%: its tracker still lists 1,892 kernel CVEs as open
  for bookworm. Bookworm left regular security support in June 2026 and is now maintained by Debian's LTS team,
  which fixes fewer kernel CVEs; this is a support-phase effect as much as a speed one. Ubuntu 24.04 is slower, but by day 150 it has fixed a larger share than Debian 12.
- **Exploited CVEs: smaller gap, small samples.** Browsers are left out (see below). On the 29 exploited CVEs both
  Debian 12 and Ubuntu 24.04 were exposed to, the medians are 9 and 22 days (log-rank p=0.03). Against RHEL 9 the
  differences are not significant: Debian 12 at 10 days vs RHEL 9 at 16 (n=31, p=0.2), and Ubuntu 24.04 at 35 vs
  RHEL 9 at 22 (n=23, p=0.5).
- **CISA's listing often arrives before the fix.** When CISA added a CVE to KEV, confirming exploitation, the release
  had not shipped a fix yet in 18 of 51 cases on Debian 12, 23 of 39 on RHEL 9 and 17 of 31 on Ubuntu 24.04.
- **Browsers are fast where they are packaged.** Debian ships Chromium and Firefox ESR fixes for exploited CVEs in a
  median of 2 days, and RHEL 8 in 4. Ubuntu ships them as snaps, which its security tracker does not cover, so
  browsers are excluded from every cross-distro number above.
- **7 exploited CVEs have no fix in any package** on a supported release (11 CVE-release pairs). ActiveMQ
  (CVE-2026-34197) has been public for 216 days and is open on Debian 12 and 13. WebKitGTK (CVE-2026-3909, 241
  days) is open on Debian 12 and marked `deferred` on Ubuntu 24.04 and `ignored` (will not fix) on 22.04. The list
  shows each tracker's own state next to the package, so "nobody has shipped it yet" and "the distro decided not
  to" stay distinguishable.

## How it works

```
CISA KEV ──┐                      Debian security tracker (status per release)
kernel.org │   OSV.dev exports:   Ubuntu UBUNTU-CVE records (status per release)
 CNA CVEs ─┤   DSA/DLA, USN       Ubuntu CVE Tracker (triage state, exploited CVEs)
           │        │             Red Hat Security Data API (fixes + open states)
           ▼        │                          │
      CVE set ──────┴──── join on (CVE, release, source package) ──── Observation
                                                │               │
               snapshot.debian.org + Launchpad: │               │ disclosure date: earliest of the
               when did the fixed version reach │               │ kernel CNA / NVD-derived records
               the archive users pull from?  ───┘               ▼
                                     Kaplan-Meier per release, matched sets, log-rank, paired gaps
```

- **Unit of analysis.** One observation is a (CVE, release, source package) that the distro's tracker lists as
  affected. Kernel CVEs use the main kernel package only: `linux` on Debian and Ubuntu, without Ubuntu's dozen
  cloud, OEM and HWE flavours. For exploited CVEs, kernel flavours and browsers are dropped and packages are collapsed
  to one unit per (CVE, release), fixed when the release shipped its first fix. On Ubuntu, entries that Canonical's CVE
  Tracker marks `needs-triage`, `not-affected` or `DNE` are dropped, and so are exploited CVEs the tracker has no
  file for (13 entries in all). Records their publisher has withdrawn are ignored everywhere.
- **Matched comparisons** are the fair test between two releases. They use only CVEs published after both releases
  existed and listed by both trackers as exposed at disclosure, so neither side gets an easier mix or a longer window.
- **When is a CVE fixed?** At the earlier of two dates. One is the advisory (DSA/DLA, USN, RHSA). The other is the day
  the fixed version reached an archive users pull from by default: `-security`/`-updates` on Ubuntu, from Launchpad's
  publishing history, and `debian-security` on Debian, from snapshot.debian.org. The second date matters. Ubuntu
  packages reach the archive a median of 5 days before their USN, and using USN dates would have penalised Ubuntu.
  A Debian fix that only appears in the main archive reached stable users at a later point release, so its upload
  date flatters Debian. Those fixes are flagged `point-release`, and a sensitivity run adds 60 days to each of them.
  Debian 13's kernel median moves from 13 to 15 days and Debian 12's from 29 to 37. The ranking does not change.
- **Unfixed is censored.** A CVE still open on 2026-11-09, the download date, counts as "at least N days" in the
  Kaplan-Meier estimator (`patchlag/survival.py`, written from scratch). Confidence intervals use Greenwood's
  variance with the log-log transform. Median intervals are read off the pointwise band. A curve is not read past
  the point where fewer than min(10, 5% of its exposures) remain under observation (`n/a` in the tables), unless
  every exposure in that tail is already fixed.
- **What is excluded.** CVEs published before a release existed are left out. So are fixes that shipped more than a
  day before the CVE was published (status `pre`): the kernel CNA assigns many CVEs to fixes that are months old, and
  a release that already had the fix was never exposed. 12,762 observations fall in this group, mostly Debian kernel
  ones, because Debian follows upstream stable closely. Counting them as day-0 fixes instead would make Debian's
  kernel median 0. They are reported, not plotted.
- **Version comparison.** `check` needs to answer "is installed < fixed?". `patchlag/versions.py` implements dpkg's
  ordering (deb-version(7)) and rpm's (rpmvercmp) from their specifications. It is tested against rpm's own test
  vectors and with randomized total-order properties: antisymmetry, transitivity, and `~` sorting before everything.

### Verification

`bench/verify_joins.py` checks random samples against a second source. What each check can show is spelled out,
because not every second source is independent (`bench/verify_joins.md`, seed 7, 30 per check):

| check | independent? | result |
|---|---|---|
| Ubuntu status and fixed version (OSV export) vs Canonical's Ubuntu CVE Tracker files; half exploited non-kernel rows, half kernel | no: the OSV records are generated from these files, so this tests patchlag's parsing and joins | 30/30 agree |
| Debian fix dates taken from snapshot.debian.org vs the DSA list in the security tracker's git repository | yes: two systems recording the same event | 30/30 within 1 day |
| RHEL fix date (Security Data API) vs the RHSA's CSAF document | partly: both published by Red Hat | 30/30 within 1 day |
| USN date minus the day the package reached `-security`/`-updates`, all 17,624 Ubuntu fixes with both | measurement, not a check | median +5 days |

Two kinds of date have no second source. Ubuntu archive dates come only from Launchpad, which is the archive's own
publishing record. The 1,464 Debian fixes that reached stable through a point release are covered by the +60-day
sensitivity run instead.

## Design decisions and trade-offs

- **Stdlib only.** The whole pipeline is plain Python: zip readers, joins, Kaplan-Meier, log-rank, version
  comparison and the SVG chart. The numbers can be audited without trusting a stats package, and `check` runs on a
  bare server.
- **Committed data, reproducible offline.** `data/observations.csv` (48,313 rows) holds every observation with its
  advisory, date source and fixed version, and `report` recomputes every table from it. Launchpad, snapshot and
  Ubuntu CVE Tracker lookups are cached in `data/*.json`, so a rebuild gives the same dates without hitting those
  services again.
- **Daily refresh.** The Pages workflow rebuilds from the live sources every morning and publishes the site. If a
  source is down, it falls back to the last committed data.

## Limitations

- **Only what the trackers say.** "Affected", "fixed" and "not affected" are each distro's own judgment. A distro
  that marks CVEs "not affected" or "ignored" too easily looks faster than one that tracks them.
- **Live patching is not measured.** Ubuntu Livepatch and RHEL kpatch can protect a running kernel before a package
  update ships.
- **Only the general-availability kernel is compared on Ubuntu 24.04.** Many desktop installs run a newer HWE kernel
  (6.11 and later) instead.
- **RHEL is in the exploited-CVE cohort only.** Its kernel CVE states come from a per-CVE API, and fetching 16,000
  of them was out of scope. Exploited-CVE samples are small (12 to 66 per release), so their intervals are wide.
- **Arch, Alpine, Fedora and SUSE are not included.** Their public data either has no fix dates (Alpine's secdb,
  Arch's tracker) or no machine-readable "still affected" state (SUSE's OSV export). Without that state, unfixed CVEs
  cannot be censored correctly.
- **Disclosure date** is the earliest publication date in the kernel CNA, NVD-derived Debian or NVD-derived Ubuntu
  records. For kernel CVEs the fix is already in an upstream stable release by then, so the clock measures the
  distro's own delay. For other CVEs, upstream's delay is part of the number.
- **The OSV export of Debian advisories has no `linux` DSAs after March 2026.** Those fixes are dated from
  debian-security uploads instead, which match the DSA list (verification above).
- **`check` reads installed packages, not the running kernel.** Reboot after a kernel update.

## Layout

```
patchlag/fetch.py      download the public sources (no keys)
patchlag/sources.py    KEV, OSV zips, Debian tracker, Ubuntu status
patchlag/redhat.py     Red Hat Security Data API
patchlag/snapshot.py   snapshot.debian.org: when a version reached debian-security
patchlag/launchpad.py  Launchpad: when a version reached -security/-updates
patchlag/ubuntu_cve.py Ubuntu CVE Tracker triage state
patchlag/build.py      the join -> data/observations.csv
patchlag/survival.py   Kaplan-Meier, Greenwood/log-log intervals, log-rank
patchlag/report.py     cohorts, curves, paired gaps, sensitivity runs
patchlag/versions.py   dpkg and rpm version ordering
patchlag/check.py      the machine check
site/                  static site (vanilla JS), deployed to GitHub Pages
bench/verify_joins.py  random samples checked against independent sources
```

## References

- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OSV.dev data exports (Debian, Ubuntu, kernel.org records): https://google.github.io/osv.dev/data/
- Debian security tracker JSON: https://security-tracker.debian.org/tracker/data/json
- Red Hat Security Data API: https://access.redhat.com/documentation/en-us/red_hat_security_data_api/
- Launchpad API, `getPublishedSources`: https://api.launchpad.net/
- Ubuntu CVE Tracker: https://git.launchpad.net/ubuntu-cve-tracker
- Debian DSA list: https://salsa.debian.org/security-tracker-team/security-tracker/-/blob/master/data/DSA/list
- snapshot.debian.org machine-readable interface: https://salsa.debian.org/snapshot-team/snapshot/-/blob/master/API
- Kaplan, E. L. and Meier, P. (1958). Nonparametric estimation from incomplete observations. JASA 53(282).
- Kleinbaum, D. and Klein, M. *Survival Analysis: A Self-Learning Text*. The test suite reproduces its 6-MP worked
  example.
- "Ubuntu still has not released patch for Linux 0day RCE in almost 3 weeks" (Hacker News, November 2026):
  https://news.ycombinator.com/item?id=50341462 and the article it links,
  https://freenode.net/article/ubuntu-lts-kernels-still-unfixed-for-critical-cve-2026-98432

## License

MIT
