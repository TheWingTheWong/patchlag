# patchlag

**Live:** https://thewingthewong.github.io/patchlag/

How many days pass between a CVE going public and your Linux distribution shipping the fix? patchlag answers that
for Debian, Ubuntu, Fedora and RHEL. It takes CISA's catalog of actively exploited vulnerabilities and every kernel.org CVE,
and joins them with each distro's own machine-readable security data. Package archives date when a fix actually
reached users. The delays are estimated with survival analysis, so a CVE that is still unfixed counts as still unfixed
rather than being dropped.

**Headline (data as of 2026-12-24).** Take the 5,655 Linux kernel CVEs published since Debian 13 came out that both
Debian 13 and Ubuntu 24.04 LTS were exposed to:

- **Debian 13 shipped a fix in a median of 9 days and fixed 83% within a month.**
- **Ubuntu 24.04 took 63 days and fixed 14% within a month.**
- Where both fixed the same CVE, Ubuntu was later 4,321 times out of 4,347.
- **Ubuntu is catching up.** For CVEs published in the last quarter of 2025 its median was 121 days. For this quarter's it
  is 22, against 7 on Debian 13.

**Is the newest kernel the safest?** ([asked in #1](https://github.com/TheWingTheWong/patchlag/issues/1)) It gets fixed
soonest. On the 2,532 kernel CVEs that Fedora 44, Debian 13 and Ubuntu 26.04 were all exposed to, the medians are 1, 7
and 41 days. But newer code brings its own bugs: since Fedora 44 came out, 2,144 kernel CVEs hit its kernels but not
Debian 13's, against 787 the other way round.

For actively exploited CVEs the gap is smaller and the samples are small. On the 32 that both Debian 12 and Ubuntu
24.04 were exposed to, the medians are 10 and 22 days.

![Kaplan-Meier curves: share of CVEs fixed vs days since disclosure, per release](assets/curves.png)

> **Correction, 24 December 2026.** The first version of this page, dated 9 November, gave Ubuntu 24.04 a median of 109
> days. It should have been 77. A new Ubuntu kernel had reached users on 6 November, but Canonical's tracker still
> listed its 2,228 fixes as `pending`, and patchlag counted them as unfixed. For the same reason the page wrongly said
> that no supported Ubuntu release had a fix for CVE-2026-98432: all three had shipped one on 5 and 6 November, about
> three weeks after Debian. Debian's median and the ranking were not affected. patchlag now checks every `pending` kernel
> fix against the packages Launchpad has actually published.

## Quickstart

Python 3.10 or newer, no packages to install. `build` also needs `git`.

```sh
git clone https://github.com/TheWingTheWong/patchlag && cd patchlag
python3 -m patchlag report      # headline tables from the committed dataset, offline, a few seconds
python3 -m patchlag build       # re-download every source (~1.5 GB) and recompute everything, 5-10 min
python3 -m unittest discover -s tests -t .
```

`report` output, complete and unedited:

```
patchlag: data as of 2026-12-24  (111 exploited CVEs outside browsers, 36 in browsers, 19759 kernel CVEs)

1. Matched comparisons: same CVEs, published after both releases existed, exposed in both at
   disclosure; unfixed ones counted as censored. Median days to a fix (95% CI), share fixed in 30 d:

  kernel debian:13 vs ubuntu:24.04   n= 5655   Debian 13        9 (9-10)  83%   Ubuntu 24.04    63 (56-63)  14%   log-rank p<1e-300
                                       median follow-up 98 d
  kernel debian:13 vs ubuntu:24.04   n= 1596   Debian 13       15 (15-17)  74%   Ubuntu 24.04   104 (101-106)   1%   log-rank p=5e-173
                                     ^ same comparison, only CVEs published before 2026-08-01
  kernel debian:12 vs ubuntu:24.04   n= 8771   Debian 12       20 (18-22)  66%   Ubuntu 24.04    70 (69-72)  17%   log-rank p=9e-275
                                       median follow-up 131 d
  kernel debian:12 vs ubuntu:22.04   n= 7827   Debian 12       21 (18-22)  67%   Ubuntu 22.04    70 (68-73)  15%   log-rank p<1e-300
                                       median follow-up 131 d
  kernel fedora:44 vs debian:13      n= 2775   Fedora 44        1 (0-1) 100%   Debian 13        9 (6-9)  90%   log-rank p<1e-300
                                       median follow-up 34 d
  kernel fedora:44 vs ubuntu:26.04   n= 3176   Fedora 44        1 (1-1) 100%   Ubuntu 26.04    41 (41-47)   8%   log-rank p<1e-300
                                       median follow-up 57 d
  kernel fedora:44 vs ubuntu:24.04   n= 2503   Fedora 44        1 (1-1) 100%   Ubuntu 24.04    56 (56-56)   7%   log-rank p<1e-300
                                       median follow-up 52 d
  kev debian:12 vs ubuntu:24.04      n=   32   Debian 12       10 (6-13)  84%   Ubuntu 24.04    22 (12-92)  53%   log-rank p=0.02
                                       median follow-up 512 d
  kev debian:12 vs rhel:9            n=   33   Debian 12       10 (6-14)  82%   RHEL 9          20 (11-27)  70%   log-rank p=0.1
                                       median follow-up 534 d
  kev ubuntu:24.04 vs rhel:9         n=   26   Ubuntu 24.04    35 (19-97)  42%   RHEL 9          22 (8-66)  62%   log-rank p=0.4
                                       median follow-up 520 d

2. Same CVE, both fixed: who shipped first? (positive = second release later)

  kernel debian:12 vs ubuntu:24.04       n= 7261  median +20 d   second later 6173, same day 1, first later 1087
  kernel debian:13 vs ubuntu:24.04       n= 4347  median +38 d   second later 4321, same day 3, first later 23
  kernel ubuntu:24.04 vs ubuntu:22.04    n= 6739  median +0 d   second later 1788, same day 1597, first later 3354
  kernel fedora:44 vs debian:13          n= 2251  median +4 d   second later 1596, same day 248, first later 407
  kernel fedora:44 vs ubuntu:26.04       n= 1910  median +36 d   second later 1909, same day 0, first later 1
  kev debian:12 vs ubuntu:24.04          n=   30  median +12 d   second later 22, same day 3, first later 5
  kev debian:12 vs rhel:9                n=   31  median +5 d   second later 19, same day 5, first later 7
  kev ubuntu:24.04 vs rhel:9             n=   25  median -12 d   second later 6, same day 4, first later 15

3. Kernel CVEs (kernel.org CNA, since 2024-02-13), main kernel package, all CVEs each release was exposed to:

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 9235 | 22 (20-22) | 27% | 65% | 83% | 1065 |
| Debian 13 | 6471 | 10 (9-10) | 44% | 82% | 93% | 748 |
| Ubuntu 22.04 | 9780 | 69 (69-70) | 0% | 13% | 66% | 2361 |
| Ubuntu 24.04 | 12488 | 70 (69-71) | 0% | 14% | 66% | 1508 |
| Ubuntu 26.04 | 9011 | 41 (40-41) | 7% | 29% | 100% | 2098 |
| Fedora 44 | 3632 | 1 (1-1) | 100% | 100% | 100% | 1 |
| Fedora 45 | 1872 | 0 (0-0) | 100% | 100% | 100% | 1 |

   Median days by the quarter the CVE was published in:

  Debian 13      2025 Q4   15   2026 Q1   27   2026 Q2    8   2026 Q3   12   2026 Q4    7
  Ubuntu 24.04   2025 Q4  121   2026 Q1   99   2026 Q2   69   2026 Q3   58   2026 Q4   22
  Ubuntu 22.04   2025 Q4  190   2026 Q1  112   2026 Q2   82   2026 Q3   58   2026 Q4   22

4. Actively exploited CVEs (CISA KEV) outside browsers, one unit per (CVE, release):

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 59 | 11 (6-13) | 37% | 76% | 91% | 5 |
| Debian 13 | 23 | 6 (1-17) | 61% | 83% | n/a* | 3 |
| Ubuntu 22.04 | 59 | 22 (14-38) | 27% | 58% | 82% | 3 |
| Ubuntu 24.04 | 36 | 27 (14-92) | 28% | 50% | 61% | 3 |
| Ubuntu 26.04 | 8 | 5 (0-76) | 50% | 50% | 100% | 1 |
| RHEL 8 | 70 | 25 (19-53) | 23% | 56% | 73% | 0 |
| RHEL 9 | 46 | 20 (11-27) | 26% | 70% | 85% | 0 |
| RHEL 10 | 13 | 22 (4-51) | 23% | 69% | 77% | 0 |
| Ubuntu 22.04 (pro) | 15 | 191 (38-400) | 0% | 13% | 40% | 1 |
| Ubuntu 24.04 (pro) | 7 | 191 (38-n/a*) | 0% | 0% | 43% | 1 |
| Ubuntu 26.04 (pro) | 2 | 38 (38-191) | 0% | 0% | 50% | 0 |

   Browser packages only (chromium, firefox, thunderbird; snaps on Ubuntu, so not tracked there):

| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |
|---|---:|---:|---:|---:|---:|---:|
| Debian 12 | 25 | 1 (1-2) | 92% | 100% | 100% | 0 |
| Debian 13 | 9 | 2 (1-8) | 78% | 100% | 100% | 0 |
| Ubuntu 22.04 | 3 | 5 (2-5) | 100% | 100% | 100% | 0 |
| Ubuntu 24.04 | 1 | n/a* (n/a*-n/a*) | n/a* | n/a* | n/a* | 1 |
| RHEL 8 | 10 | 4 (1-6) | 90% | 100% | 100% | 0 |
| RHEL 9 | 3 | 6 (1-6) | 100% | 100% | 100% | 0 |

5. Kernel fix cadence, last 365 days: distinct days a kernel CVE fix shipped, median and longest gap:

  Debian 12       16 days   median gap 18 d   longest 50 d
  Debian 13       24 days   median gap 10 d   longest 49 d
  Ubuntu 22.04    22 days   median gap 16 d   longest 27 d
  Ubuntu 24.04    22 days   median gap 16 d   longest 33 d
  Ubuntu 26.04    13 days   median gap 16 d   longest 28 d
  Fedora 44       35 days   median gap 6 d   longest 16 d
  Fedora 45        7 days   median gap 8 d   longest 10 d

6. Sensitivity: Debian fixes that reached stable only via a point release, dated +60 days. Kernel medians:
   Debian 12 28,  Debian 13 10,  Ubuntu 22.04 69,  Ubuntu 24.04 70,  Ubuntu 26.04 41,  Fedora 44 1,  Fedora 45 0

   How many kernel CVEs hit each at all, fixed early or not? Published since 2026-04-28:
   Fedora 44 9927, Debian 13 8570; both 7783, only Fedora 44 2144, only Debian 13 787

7. Exploited CVEs not yet fixed on the day CISA added them to KEV:
  Debian 12        20 of   57
  Debian 13         8 of   22
  Ubuntu 22.04     26 of   51
  Ubuntu 24.04     19 of   35
  Ubuntu 26.04      2 of    8
  RHEL 8           31 of   65
  RHEL 9           24 of   42
  RHEL 10           6 of   13

8. Exploited CVEs with no fix in any non-browser package on a supported release (tracker state in brackets): 7 CVEs, 15 (CVE, release) pairs
  Ubuntu 22.04   CVE-2023-32409   public 1280 d   qtwebkit-opensource-src (ignored) wpewebkit (ignored)
  Ubuntu 24.04   CVE-2023-43000   public  414 d   qtwebkit-opensource-src (ignored)
  Debian 12      CVE-2026-3909    public  286 d   webkit2gtk (end-of-life) wpewebkit (ignored)
  Ubuntu 22.04   CVE-2026-3909    public  286 d   qtwebkit-opensource-src (ignored) webkit2gtk (ignored) wpewebkit (ignored)
  Ubuntu 24.04   CVE-2026-3909    public  286 d   qtwebkit-opensource-src (ignored) webkit2gtk (deferred)
  Debian 12      CVE-2026-34197   public  261 d   activemq
  Debian 13      CVE-2026-34197   public  261 d   activemq
  Debian 12      CVE-2026-97229   public   72 d   ruby3.1
  Debian 12      CVE-2026-123158  public   49 d   openssh (unimportant)
  Debian 13      CVE-2026-123158  public   49 d   openssh (unimportant)
  Ubuntu 22.04   CVE-2026-123158  public   49 d   openssh-ssh1 (ignored)
  Ubuntu 24.04   CVE-2026-123158  public   49 d   openssh-ssh1 (ignored)
  Ubuntu 26.04   CVE-2026-123158  public   49 d   openssh-ssh1 (ignored)
  Debian 12      CVE-2026-90436   public   48 d   axis (ignored)
  Debian 13      CVE-2026-90436   public   48 d   axis (ignored)

* n/a: past the point where fewer than min(10, 5% of exposures) were still under observation, or never reached
```

The matched comparisons (section 1) and the per-release tables (sections 3 and 4) use different CVE sets, which is
why Debian 13's kernel median is 9 days in one and 10 in the other. "Exposures" are (CVE, release) pairs that the distro's own tracker lists as affected and still vulnerable on the day the
CVE went public. Ubuntu shows more kernel exposures than Debian because Debian already had more of the fixes before
the CVEs were published (see "What is excluded").

## What the numbers say

- **Kernel: Debian ships in days, Ubuntu in weeks to months.** The matched comparison takes CVEs published after both
  releases existed that both trackers list as exposed at disclosure, with unfixed ones censored. On those, Debian 13's
  median is 9 days and Ubuntu 24.04's is 63. Debian 12 against Ubuntu 22.04 gives 21 days against 70. Among CVEs both
  fixed, Ubuntu 24.04 was later than Debian 13 on 4,321 of 4,347 (median gap +38 days). That pairing understates the
  gap, because it leaves out CVEs Debian fixed and Ubuntu still has open.
- **Ubuntu has become much faster.** By the quarter a CVE was published in, Ubuntu 24.04's median went 121, 99, 69, 58, 22
  days from the end of 2025 to now, and 22.04's went 190, 112, 82, 58, 22. The overall medians above mix old and new
  CVEs, so they describe the past year better than today. patchlag does not know why it changed.
- **Fedora ships kernel fixes within days, because it ships upstream kernels.** Fedora moves each release to the newest
  upstream stable kernel, so a fix arrives with the next update: 35 fix days for Fedora 44 so far, and no
  exposed CVE took longer than two weeks. The cost is on the other side of the ledger. Its users also run the newest
  code, and 2,144 kernel CVEs published since April hit Fedora 44's kernels in that time but not Debian 13's, against 787
  the other way round. Fast fixes and few bugs are different things, and a CVE count says nothing about severity.
- **Ubuntu does not ship much less often; each update carries older fixes.** In the last year, the main kernel package got a
  CVE fix on 24 distinct days for Debian 13 and 22 for Ubuntu 24.04. This fits how the two kernels are built. Debian 13
  tracks upstream's 6.12 long-term series, where fixes arrive already backported. Ubuntu 24.04's 6.8 kernel is not an
  upstream long-term series, so Canonical backports each fix itself and runs it through its SRU testing cycle.
  patchlag measures the delay; it does not test that explanation.
- **Both older releases stall.** Debian 12 starts fast but flattens: 92% fixed after a year, with 1,065 kernel CVEs
  still open for bookworm. Bookworm left regular security support in June 2026 and is now maintained by Debian's LTS
  team, so this is a support-phase effect as much as a speed one. Ubuntu 22.04 flattens too, at 83% with 2,361 open.
  Ubuntu 24.04 starts slowly but keeps going and reaches 98% after a year.
- **Exploited CVEs: smaller gap, small samples.** Browsers are left out (see below). On the 32 exploited CVEs both
  Debian 12 and Ubuntu 24.04 were exposed to, the medians are 10 and 22 days (log-rank p=0.02). Against RHEL 9 the
  differences are not significant: Debian 12 at 10 days vs RHEL 9 at 20 (n=33, p=0.1), and Ubuntu 24.04 at 35 vs
  RHEL 9 at 22 (n=26, p=0.4).
- **CISA's listing often arrives before the fix.** When CISA added a CVE to KEV, confirming exploitation, the release
  had not shipped a fix yet in 20 of 57 cases on Debian 12, 24 of 42 on RHEL 9 and 19 of 35 on Ubuntu 24.04.
- **Browsers are fast where they are packaged.** Debian ships Chromium and Firefox ESR fixes for exploited CVEs in a
  median of 1 to 2 days, and RHEL 8 in 4. Ubuntu ships them as snaps, which its security tracker does not cover, so
  browsers are excluded from every cross-distro number above.
- **7 exploited CVEs have no fix in any non-browser package** on a supported release (15 CVE-release pairs). The
  tracker's own state is printed next to each package. ActiveMQ (CVE-2026-34197, public for 261 days) is plainly
  open on Debian 12 and 13. Most of the others the distros have decided not to fix: they are marked `ignored`,
  `unimportant` or `end-of-life`.

## How it works

```
CISA KEV ──┐                      Debian security tracker (status per release)
kernel.org │   OSV.dev exports:   Ubuntu UBUNTU-CVE records (status per release)
 CNA CVEs ─┤   DSA/DLA, USN       Ubuntu CVE Tracker (triage state, exploited CVEs)
           │        │             Red Hat Security Data API (fixes + open states)
           │        │             Fedora Bodhi (kernel versions shipped, by date)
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
  cloud, OEM and HWE flavours, and `kernel` on Fedora. For exploited CVEs, kernel flavours and browsers are dropped and packages are collapsed
  to one unit per (CVE, release), fixed when the release shipped its first fix, even if a sibling package (say
  qtwebkit next to webkit2gtk) stays unfixed. On Ubuntu, entries that Canonical's CVE
  Tracker marks `needs-triage`, `not-affected` or `DNE` are dropped, and so are exploited CVEs the tracker has no
  file for (6 entries in all). Records their publisher has withdrawn are ignored everywhere.
- **Matched comparisons** are the fair test between two releases. They use only CVEs published after both releases
  existed and listed by both trackers as exposed at disclosure, so neither side gets an easier mix or a longer window.
- **Fedora's state is worked out, not looked up.** Fedora has no per-CVE list of what is still affected. For the kernel it
  does not need one. Bodhi records the day each kernel reached the stable repository, and the kernel CNA lists the upstream
  versions each CVE affects. A release is exposed while the newest kernel it has shipped is in an affected range, and
  fixed by the first later kernel that is not (`patchlag/fedora.py`). A fix Fedora backports ahead of the upstream version
  is missed, so the error goes against Fedora. The same method run on Debian 13 agrees with Debian's own tracker (check F below).
- **When is a CVE fixed?** At the earlier of two dates. One is the advisory (DSA/DLA, USN, RHSA). The other is the day
  the fixed version reached an archive users pull from by default: `-security`/`-updates` on Ubuntu, from Launchpad's
  publishing history, and `debian-security` on Debian, from snapshot.debian.org. The second date matters. Ubuntu
  packages reach the archive a median of 4 days before their USN, and using USN dates would have penalised Ubuntu.
  Canonical's tracker trails the archive too. A kernel fix it calls `pending (version)` counts as shipped on the day
  Launchpad published that kernel or a newer one; on 24 December this applied to 638 CVEs in Ubuntu 22.04.
  A Debian fix that only appears in the main archive reached stable users at a later point release, so its upload
  date flatters Debian. Those fixes are flagged `point-release`, and a sensitivity run adds 60 days to each of them.
  Debian 13's kernel median stays at 10 days and Debian 12's moves from 22 to 28. The ranking does not change.
- **Unfixed is censored.** A CVE still open on 2026-12-24, the download date, counts as "at least N days" in the
  Kaplan-Meier estimator (`patchlag/survival.py`, written from scratch). Confidence intervals use Greenwood's
  variance with the log-log transform. Median intervals are read off the pointwise band. A curve is not read past
  the point where fewer than min(10, 5% of its exposures) remain under observation (`n/a` in the tables), unless
  every exposure in that tail is already fixed.
- **What is excluded.** CVEs published before a release existed are left out. So are fixes that shipped more than a
  day before the CVE was published (status `pre`): the kernel CNA assigns many CVEs to fixes that are months old, and
  a release that already had the fix was never exposed. 21,632 observations fall in this group, mostly Debian and
  Fedora kernel ones, because both follow upstream stable closely. Counting them as day-0 fixes instead would make
  Debian 13's kernel median 0. They are reported, not plotted.

### Verification

`bench/verify_joins.py` checks random samples against a second source. What each check can show is spelled out,
because not every second source is independent (`bench/verify_joins.md`, seed 7, 30 per check):

| check | independent? | result |
|---|---|---|
| Ubuntu status and fixed version (OSV export) vs Canonical's Ubuntu CVE Tracker files; half exploited non-kernel rows, half kernel | no: the OSV records are generated from these files, so this tests patchlag's parsing and joins | 30/30 agree; on the 21 fixed rows, status and exact fixed version both match |
| Debian fix dates taken from snapshot.debian.org vs the DSA list in the security tracker's git repository; half exploited non-kernel rows, half kernel | yes: two systems recording the same event | 30/30 within 1 day |
| RHEL fix date (Security Data API) vs the RHSA's CSAF document | partly: both published by Red Hat | 30/30 within 1 day |
| USN date minus the day the package reached `-security`/`-updates`, all 24,774 Ubuntu fixes with both | measurement, not a check | median +4 days |
| Fedora kernel fixes: is the fix commit in kernel.org's ChangeLog for a version Fedora had just moved to? (`bench/verify_fedora.py`) | partly: the ChangeLogs are independent of the CVE ranges, both come from kernel.org | 30/30 |
| Fedora's method run on Debian 13 vs Debian's tracker: fixed or still open | yes | 6,439 of 6,441 agree |
| Same, fix date where both say fixed | yes | 5,268 of 5,705 the same day, the rest later, none earlier |

Two kinds of date have no second source. Ubuntu archive dates come only from Launchpad, which is the archive's own
publishing record. The 1,465 Debian fixes that reached stable through a point release are covered by the +60-day
sensitivity run instead.

## Design decisions and trade-offs

- **Stdlib only.** The whole pipeline is plain Python: zip readers, joins, Kaplan-Meier, log-rank and the SVG
  chart. The numbers can be audited without trusting a stats package.
- **Committed data, reproducible offline.** `data/observations.csv` (74,711 rows) holds every observation with its
  advisory, date source and fixed version, and `report` recomputes every table from it. Launchpad, snapshot and
  Bodhi lookups are cached in `data/*.json`, so a rebuild gives the same dates without hitting those
  services again.
- **Daily refresh.** The Pages workflow rebuilds from the live sources every morning and publishes the site, so the
  site moves on while the numbers in this README stay a snapshot of 2026-12-24. If any source fails, the build stops
  before writing the site data, and the last committed data is published instead.

## Limitations

- **Only what the trackers say.** "Affected", "fixed" and "not affected" are each distro's own judgment. A distro
  that marks CVEs "not affected" or "ignored" too easily looks faster than one that tracks them.
- **Live patching is not measured.** Ubuntu Livepatch and RHEL kpatch can protect a running kernel before a package
  update ships.
- **Only the general-availability kernel is compared on Ubuntu 24.04.** Many desktop installs run a newer HWE kernel
  (6.11 and later) instead.
- **Fedora is in the kernel cohort only.** For other packages it publishes no "still affected" state that could be worked out
  from versions. Fedora 45 is seven weeks old, so its row rests on a short window.
- **RHEL is in the exploited-CVE cohort only.** Its kernel CVE states come from a per-CVE API, and fetching 16,000
  of them was out of scope. Exploited-CVE samples are small (8 to 70 per release), so their intervals are wide.
- **Arch, Alpine and SUSE are not included.** Their public data either has no fix dates (Alpine's secdb,
  Arch's tracker) or no machine-readable "still affected" state (SUSE's OSV export). Without that state, unfixed CVEs
  cannot be censored correctly.
- **Disclosure date** is the earliest publication date in the kernel CNA, NVD-derived Debian or NVD-derived Ubuntu
  records. For kernel CVEs the fix is already in an upstream stable release by then, so the clock measures the
  distro's own delay. For other CVEs, upstream's delay is part of the number.
- **The OSV export of Debian advisories has no `linux` DSAs after March 2026.** Those fixes are dated from
  debian-security uploads instead, which match the DSA list (verification above).

## Layout

```
patchlag/fetch.py      download the public sources (no keys)
patchlag/sources.py    KEV, OSV zips, Debian tracker, Ubuntu status
patchlag/redhat.py     Red Hat Security Data API
patchlag/snapshot.py   snapshot.debian.org: when a version reached debian-security
patchlag/launchpad.py  Launchpad: when a version reached -security/-updates
patchlag/ubuntu_cve.py Ubuntu CVE Tracker triage state, and kernel fixes shipped before it was updated
patchlag/fedora.py     Fedora kernels: exposure from shipped versions and CVE ranges
patchlag/build.py      the join -> data/observations.csv
patchlag/survival.py   Kaplan-Meier, Greenwood/log-log intervals, log-rank
patchlag/report.py     cohorts, curves, paired gaps, sensitivity runs
site/                  static site (vanilla JS), deployed to GitHub Pages
bench/verify_joins.py  random samples checked against independent sources
bench/verify_fedora.py the Fedora method checked against changelogs and Debian's tracker
```

## References

- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OSV.dev data exports (Debian, Ubuntu, kernel.org records): https://google.github.io/osv.dev/data/
- Debian security tracker JSON: https://security-tracker.debian.org/tracker/data/json
- Red Hat Security Data API: https://access.redhat.com/documentation/en-us/red_hat_security_data_api/
- Launchpad API, `getPublishedSources`: https://api.launchpad.net/
- Ubuntu CVE Tracker: https://git.launchpad.net/ubuntu-cve-tracker
- Debian DSA list: https://salsa.debian.org/security-tracker-team/security-tracker/-/blob/master/data/DSA/list
- Fedora Bodhi, updates API: https://bodhi.fedoraproject.org/docs/server_api/
- kernel.org ChangeLogs: https://cdn.kernel.org/pub/linux/kernel/
- snapshot.debian.org machine-readable interface: https://salsa.debian.org/snapshot-team/snapshot/-/blob/master/API
- Kaplan, E. L. and Meier, P. (1958). Nonparametric estimation from incomplete observations. JASA 53(282).
- Kleinbaum, D. and Klein, M. *Survival Analysis: A Self-Learning Text*. The test suite reproduces its 6-MP worked
  example.
- "Ubuntu still has not released patch for Linux 0day RCE in almost 3 weeks" (Hacker News, November 2026):
  https://news.ycombinator.com/item?id=50341462 and the article it links,
  https://freenode.net/article/ubuntu-lts-kernels-still-unfixed-for-critical-cve-2026-98432

## License

MIT
