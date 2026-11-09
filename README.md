# patchlag

**Live:** https://thewingthewong.github.io/patchlag/

How many days pass between a CVE going public and your Linux distribution shipping the fix? patchlag answers that
for Debian, Ubuntu and RHEL. It joins CISA's catalog of actively exploited vulnerabilities and every kernel.org CVE
with each distro's own machine-readable security data. Package archives date when a fix actually reached users, and
the delays are estimated with survival analysis, so CVEs that are still unfixed count as still unfixed. Averaging only
the CVEs that did get fixed would make slow distros look fast.

**Headline (data as of 2026-11-06):** after a Linux kernel CVE goes public, Debian 13 ships the fix in a median of
**13 days**. Ubuntu 24.04 LTS takes **97 days**. Of the 1,387 kernel CVEs both releases fixed, Ubuntu shipped later
1,363 times (median gap +77 days) and earlier 21 times. For actively exploited CVEs the order is the same and the gap
is smaller: Debian 12 takes 5 days, RHEL 9 20 days, Ubuntu 22.04 27 days and Ubuntu 24.04 35 days.

![Kaplan-Meier curves: share of CVEs fixed vs days since disclosure, per release](assets/curves.png)

This week's news prompted it. CVE-2026-98432, a remotely reachable use-after-free in the kernel's IPv4 TCP stack,
was fixed in Debian 13 on 16 October and Debian 12 on 17 October, and it is still open on every supported Ubuntu
release ("Ubuntu still has not released patch for Linux 0day RCE in almost 3 weeks", "WTF Ubuntu?", "Ask HN: What in
the world is taking Ubuntu so long?"). patchlag checks whether that is one bad month or the normal pattern. For the
kernel it is the normal pattern.

## Quickstart

Python 3.10 or newer. No dependencies.

```sh
git clone https://github.com/TheWingTheWong/patchlag && cd patchlag
python3 -m patchlag report      # headline tables from the committed dataset, offline, ~2 s
python3 -m patchlag check       # on a Debian/Ubuntu/RHEL box: which exploited CVEs is it exposed to?
python3 -m patchlag build       # re-download every source (~1 GB) and recompute everything, ~15 min
python3 -m unittest discover -s tests -t .
```

`report` output, unedited:

```
Actively exploited CVEs (CISA KEV), days from public disclosure to a fix:

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 71 | 5 (2-8) | 58% | 89% | 94% | 4 |
| Debian 13 | 26 | 2 (1-6) | 73% | 96% | 96% | 1 |
| Ubuntu 22.04 | 65 | 27 (19-38) | 28% | 54% | 77% | 9 |
| Ubuntu 24.04 | 38 | 35 (19-65) | 24% | 45% | 72% | 8 |
| Ubuntu 26.04 | 10 | 61 (0-never*) | 40% | 40% | 64% | 4 |
| RHEL 8 | 73 | 21 (11-30) | 33% | 62% | 77% | 0 |
| RHEL 9 | 43 | 20 (10-27) | 30% | 72% | 88% | 0 |
| RHEL 10 | 11 | 22 (0-91) | 18% | 64% | 76% | 1 |
| Ubuntu 22.04 (pro) | 10 | 157 (17-566) | 0% | 20% | 40% | 1 |
| Ubuntu 24.04 (pro) | 3 | 88 (72-343) | 0% | 0% | 67% | 0 |

Kernel CVEs (kernel.org CNA, since 2024-02-13), main kernel package, days to a fix:

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 6996 | 29 (27-29) | 17% | 56% | 74% | 1892 |
| Debian 13 | 4298 | 13 (12-13) | 29% | 77% | 92% | 241 |
| Ubuntu 22.04 | 7851 | 75 (74-76) | 0% | 5% | 64% | 2452 |
| Ubuntu 24.04 | 10011 | 97 (94-97) | 0% | 2% | 46% | 3171 |
| Ubuntu 26.04 | 5854 | 42 (42-42) | 1% | 18% | 100% | 557 |

Same CVE, same package, both fixed (positive = second release shipped later):

  kernel debian:12 vs ubuntu:24.04       n= 3610  median +70 d   second later 3402, same day 1, first later 207
  kernel debian:13 vs ubuntu:24.04       n= 1387  median +77 d   second later 1363, same day 3, first later 21
  kernel ubuntu:24.04 vs ubuntu:22.04    n= 3949  median -11 d   second later 988, same day 688, first later 2273
  kev debian:12 vs ubuntu:24.04          n=   28  median +18 d   second later 21, same day 3, first later 4
  kev debian:12 vs rhel:9                n=   30  median +5 d   second later 19, same day 6, first later 5
  kev ubuntu:22.04 vs rhel:9             n=   40  median +0 d   second later 18, same day 3, first later 19

Log-rank tests:
  kernel debian:12 vs ubuntu:24.04       chi2=1058.5  p=3.5e-232
  kev debian:12 vs ubuntu:24.04          chi2=19.2  p=1.2e-05
```

"Exposures" counts (CVE, release) pairs the distro's own tracker lists as affected. Ubuntu shows more kernel
exposures than Debian because Debian marks more CVEs as fixed before they were even published (see below).

`check`, run against the example package list in `examples/` (an Ubuntu 24.04 machine that last upgraded in
mid-2025):

```
$ python3 -m patchlag check --os-release examples/ubuntu-24.04.os-release --packages examples/ubuntu-24.04.dpkg.txt
ubuntu:24.04: 9 source packages installed; data as of 2026-11-06
  no-fix-yet    CVE-2026-3909    webkit2gtk  installed 2.48.5-0ubuntu0.24.04.1  ->  no fix from the distro yet  (public 238 d, KEV since 2026-03-13)
  no-fix-yet    CVE-2026-48710   starlette   installed 0.31.1-1  ->  no fix from the distro yet  (public 164 d, KEV since 2026-09-02)
  not-installed CVE-2025-0411    p7zip       installed 16.02+dfsg-8  ->  fix 16.02+transitional.1  (public 650 d, KEV since 2025-02-06)
  not-installed CVE-2025-48384   git         installed 1:2.43.0-1ubuntu7.1  ->  fix 1:2.43.0-1ubuntu7.3  (public 486 d, KEV since 2025-08-25)
  not-installed CVE-2025-38352   linux       installed 6.8.0-71.71  ->  fix 6.8.0-87.88  (public 472 d, KEV since 2025-09-04)
  ...
```

It exits 1 when a fix exists that the machine has not installed, so it can gate a cron job or CI step.

## What the numbers say

- **Kernel: Debian ships in days, Ubuntu in months.** Debian 13 fixes 29% of kernel CVEs within a week of disclosure
  and 77% within 30 days. Ubuntu 24.04 fixes 2% within 30 days, and its median is 97 days. Paired on the same CVE,
  the gap is not an artifact of different CVE mixes: Ubuntu 24.04 was later on 98% of the CVEs both fixed. The likely
  mechanism is structural. Debian ships upstream's stable kernel series (6.1.y, 6.12.y) almost as-is. Ubuntu 24.04's
  6.8 kernel is not an upstream long-term series, so every fix has to be backported, and fixes ship on Canonical's
  multi-week kernel SRU cadence. Ubuntu Livepatch can patch a running kernel sooner; it is not measured here.
- **Debian 12 stalls.** Debian 12 starts fast but flattens at about 76%: its tracker still lists 1,892 kernel CVEs as
  open for bookworm. Ubuntu 24.04 is slower, but by day 150 it has fixed a larger share than Debian 12.
- **Exploited CVEs: everyone is faster, and Debian is still first.** Debian 12 ships a fix within a week for 58% of
  actively exploited CVEs, RHEL 9 for 30%, Ubuntu 24.04 for 24%. On the 28 exploited CVEs that both Debian 12 and
  Ubuntu 24.04 fixed, Ubuntu was later 21 times, with a median gap of 18 days.
- **CISA's listing often comes first.** When CISA added a CVE to KEV, which means exploitation is confirmed, the
  release had not yet shipped a fix in 21 of 69 cases on Debian 12, 23 of 39 on RHEL 9 and 19 of 37 on Ubuntu 24.04.
- **Ubuntu Pro is not a fast lane.** Exploited CVEs in Ubuntu's universe packages, which only Pro subscribers get
  fixes for, took a median of 157 days on 22.04. The sample is small (10).
- **27 exploited CVEs have no fix at all** on a release that still gets security support, including ActiveMQ
  (CVE-2026-34197, 213 days public, open on Debian 12, Debian 13 and Ubuntu 24.04) and WebKit (CVE-2026-3909, 238 days,
  open on Ubuntu 22.04 and 24.04). The site lists them with day counters.

## How it works

```
CISA KEV ──┐                      Debian security tracker (status per release)
kernel.org │   OSV.dev exports:   Ubuntu UBUNTU-CVE records (status per release)
 CNA CVEs ─┤   DSA/DLA, USN       Red Hat Security Data API (fixes + open states)
           ▼        │                          │
      CVE set ──────┴──── join on (CVE, release, source package) ──── Observation
                                                │               │
               snapshot.debian.org + Launchpad: │               │ disclosure date: earliest of the
               when did the fixed version reach │               │ kernel CNA / NVD-derived records
               the archive users pull from?  ───┘               ▼
                                              Kaplan-Meier per release, log-rank, paired gaps
```

- **Unit of analysis.** One observation is a (CVE, release, source package) that the distro's tracker lists as
  affected. Distros split the same upstream code differently: Ubuntu ships a dozen kernel flavours, Debian packages
  Chromium as a .deb while Ubuntu ships a snap, and RHEL names its kernel `kernel`. So exploited CVEs are collapsed
  to one unit per (CVE, release), fixed when the release shipped its first fix. Kernel CVEs use the main kernel
  package only (`linux` on Debian and Ubuntu).
- **When is a CVE fixed?** At the earlier of two dates: the advisory (DSA/DLA, USN, RHSA) or the day the fixed
  version reached an archive users pull from by default. That is `-security`/`-updates` on Ubuntu, via Launchpad's
  publishing history, and `debian-security` on Debian, via snapshot.debian.org. The second date matters. Ubuntu
  kernels routinely reach `-security` three to seven days before their USN (`bench/verify_joins.md`), and using the
  USN date would have penalised Ubuntu. A Debian fix that only appears in the main archive reached stable users at a
  later point release, so its upload date flatters Debian. Those fixes are flagged `point-release`, and a sensitivity
  run adds 60 days to every one of them. The Debian 13 kernel median moves from 13 to 15 days and Debian 12 from 29 to
  37. The ranking does not change.
- **Unfixed is censored.** A CVE still open on 2026-11-06 contributes "at least N days" to the Kaplan-Meier
  estimator (`patchlag/survival.py`, written from scratch). Confidence intervals use Greenwood's variance with the
  log-log transform. Median intervals are read off the pointwise band.
- **What is excluded.** CVEs published before a release existed. Fixes that shipped more than a day before the CVE
  was published (status `pre`): the kernel CNA assigns many CVEs to fixes that are months old, and a release that
  already had the fix was never exposed. 12,764 observations fall in this group, mostly Debian kernel ones, because
  Debian tracks upstream stable closely. They are reported, not plotted.
- **Version comparison.** `check` needs "is installed < fixed?". `patchlag/versions.py` implements dpkg's
  (deb-version(7)) and rpm's (rpmvercmp) orderings from their specifications. It is tested against rpm's own test
  vectors and with randomized total-order properties: antisymmetry, transitivity, and `~` sorting before everything.

### Verification

`bench/verify_joins.py` draws a random sample from each kind of join and checks the date patchlag uses against a
second, independent source. Current result (`bench/verify_joins.md`, seed 7):

| stratum | second source | within 1 day | never earlier | median diff |
|---|---|---:|---:|---:|
| Ubuntu, dated by archive (kernel) | USN date | 2/15 | 15/15 | +5 d |
| Ubuntu, dated by archive (exploited) | USN date | 5/15 | 15/15 | +3 d |
| Ubuntu, dated by USN | Launchpad publish | 15/15 | 15/15 | 0 |
| Debian, dated by DSA | snapshot.debian.org | 15/15 | 15/15 | 0 |
| Debian, dated by security upload | DSA | 1/1 | 1/1 | +1 d |
| RHEL, dated by Red Hat API | RHSA CSAF document | 15/15 | 15/15 | 0 |

"Never earlier" is the property that matters. No second source ever had the fix available earlier than the date
patchlag uses, so the delays reported here are not inflated by late advisories.

## Design decisions and trade-offs

- **Stdlib only.** The whole pipeline (zip readers, joins, Kaplan-Meier, log-rank, version comparison, SVG chart)
  is plain Python, so the numbers can be audited without trusting a stats package and `check` runs on a bare
  server.
- **Committed data, reproducible offline.** `data/observations.csv` (49,553 rows) holds every observation with its
  advisory, date source and fixed version. `report` recomputes every table from it. The Launchpad and snapshot
  lookups are cached in `data/*.json` so a rebuild gives the same dates without hitting those services again.
- **Daily refresh.** The Pages workflow rebuilds from the live sources every morning and publishes the site. If a
  source is down, it falls back to the last committed data.

## Limitations

- **Only what the trackers say.** "Affected", "fixed" and "not affected" are each distro's own judgment. A distro
  that marks a CVE "not affected" or "ignored" too easily looks faster than one that tracks it.
- **Ubuntu Livepatch, Ubuntu Pro kernels and RHEL kernel live patches are not measured.** They can protect a running
  system before a package update.
- **RHEL is in the exploited-CVE cohort only.** Its kernel CVE states come from a per-CVE API, and fetching 16,000
  of them was out of scope. The exploited cohort is small (11 to 73 CVEs per release), so its confidence intervals
  are wide.
- **Arch, Alpine, Fedora and SUSE are not included.** Their public data either has no fix dates (Alpine's secdb, Arch's
  tracker) or no machine-readable "still affected" state (SUSE's OSV export). Without the second, unfixed CVEs cannot
  be censored correctly.
- **Disclosure date** is the earliest publication date in the kernel CNA, NVD-derived Debian or NVD-derived Ubuntu
  records. For kernel CVEs the fix is already in an upstream stable release by then, so the clock measures the
  distro's own delay. For other CVEs, upstream's delay is part of the number.
- **`check` looks at installed packages, not the running kernel.** Reboot after a kernel update.

## Layout

```
patchlag/fetch.py      download the public sources (no keys)
patchlag/sources.py    KEV, OSV zips, Debian tracker, Ubuntu status
patchlag/redhat.py     Red Hat Security Data API
patchlag/snapshot.py   snapshot.debian.org: when a version reached debian-security
patchlag/launchpad.py  Launchpad: when a version reached -security/-updates
patchlag/build.py      the join -> data/observations.csv
patchlag/survival.py   Kaplan-Meier, Greenwood/log-log intervals, log-rank
patchlag/report.py     cohorts, curves, paired gaps, sensitivity runs
patchlag/versions.py   dpkg and rpm version ordering
patchlag/check.py      the machine check
site/                  static site (vanilla JS), deployed to GitHub Pages
bench/verify_joins.py  independent re-dating of a random sample
```

## References

- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OSV.dev data exports (Debian, Ubuntu, kernel.org records): https://google.github.io/osv.dev/data/
- Debian security tracker JSON: https://security-tracker.debian.org/tracker/data/json
- Red Hat Security Data API: https://access.redhat.com/documentation/en-us/red_hat_security_data_api/
- Launchpad API, `getPublishedSources`: https://api.launchpad.net/
- snapshot.debian.org machine-readable interface: https://salsa.debian.org/snapshot-team/snapshot/-/blob/master/API
- Kaplan, E. L. and Meier, P. (1958). Nonparametric estimation from incomplete observations. JASA 53(282).
- Kleinbaum, D. and Klein, M. *Survival Analysis: A Self-Learning Text*. The test suite reproduces its 6-MP worked
  example.
- The week's discussion: "WTF Ubuntu?", "Ubuntu still has not released patch for Linux 0day RCE in almost 3 weeks"
  and "Ask HN: What in the world is taking Ubuntu so long?" (Hacker News, November 2026).

## License

MIT
