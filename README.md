# patchlag

Your Linux distribution has not fixed every kernel bug that is already public. patchlag shows which ones, whether your
machine runs the affected code, and who has already shipped the fix.

**Live:** https://thewingthewong.github.io/patchlag/

## Check your machine

```sh
curl -sSfL https://thewingthewong.github.io/patchlag/check.py | python3 -
```

SAMPLE

It takes a few seconds and needs no root. It downloads two public files and compares them with your kernel
locally; nothing about your machine is sent anywhere. It is one Python file without dependencies, so you can
[read it first](patchlag/check.py).

| | |
|---|---|
| **Works on** | Ubuntu 22.04, 24.04, 26.04 (AWS, Azure, Google Cloud, HWE and other kernels too), Debian 12 and 13, Fedora, Arch, and others that ship upstream kernels |
| **Not yet** | RHEL and its rebuilds, Amazon Linux, SUSE. It says so and stops, because guessing from their version numbers gives wrong answers. [You can add one](CONTRIBUTING.md) |
| **In scripts** | `--json`, `--fail-on exploited\|fixable\|severe` (exit code 2), `--prometheus` for node_exporter |
| **No internet on the server** | `python3 check.py --collect > facts.json` there, `python3 check.py --facts facts.json` elsewhere |

<details><summary><b>What check does, and what it can miss</b></summary>

1. **Which CVEs are open in this kernel.** On Ubuntu and Debian it compares your package version with the distribution's
   own fix list for that exact kernel package. On distributions that ship upstream kernels it compares the version with
   the ranges kernel.org publishes.
2. **Where each bug lives.** kernel.org names the source files behind each CVE. patchlag reads the kernel's Makefiles to
   work out which module those files end up in and which build options switch them on.
3. **Whether you have that code.** It looks up those options in your kernel's config, and the modules in your loaded and
   installed lists. A built-in driver that no device uses, or a file system nothing has mounted, counts as not in use.

BUILT

It can miss things. A module that is not loaded now may load later, when someone plugs in a device or, for some protocols,
when a local program asks for it. "Running" means the code is in memory, not that an attacker can reach it. Severity
scores are kernel.org's own, and it has not rated most recent CVEs. Live patches are not detected.
</details>

## How far behind is each distribution?

Take the 5,655 kernel CVEs published since Debian 13 came out that both Debian 13 and Ubuntu 24.04 were exposed to
(data as of 2026-12-24):

- **Debian 13 shipped a fix in a median of 9 days, Ubuntu 24.04 in 63.** Within a month they had fixed 83% and 14%.
- **Ubuntu is catching up.** For CVEs published in the last quarter of 2025 its median was 121 days. For this quarter's it
  is 22, against 7 on Debian 13.
- **Fedora and Arch take about a day,** because they ship upstream kernels as they come out. Newer code also brings its own
  bugs: since Fedora 44 came out, 2,144 kernel CVEs hit its kernels but not Debian 13's, against 787 the other way round.

![Kaplan-Meier curves: share of CVEs fixed vs days since disclosure, per release](assets/curves.png)

CVEs that are still unfixed count as "at least this many days" instead of being dropped, and fixes are dated by when the
package reached the archive people update from. The site has every release and CISA's list of actively exploited
bugs. [METHODS.md](METHODS.md) has the full tables, the checks against second sources, and the limits.

> **Correction, 24 December 2026.** The first version of this page gave Ubuntu 24.04 a median of 109 days on 9 November. It
> should have been 77, because Canonical's tracker was behind its own archive. [What happened](METHODS.md).

## Use the data

Everything is published as plain JSON and RSS, rebuilt every morning, free, no key:

```sh
curl -s https://thewingthewong.github.io/patchlag/feed/v1/behind/ubuntu-24.04.json   # open here, fixed elsewhere
```

There is an RSS feed of the severe ones per release, and a fix list for each of 118 Ubuntu and Debian kernel packages.
[FEED.md](FEED.md) describes the format.

## Add your distribution

One distribution is one Python file in [`patchlag/distros/`](patchlag/distros/). [CONTRIBUTING.md](CONTRIBUTING.md) explains
what data it needs and how to prove the dates are right. [Arch](patchlag/distros/arch.py) is a short example.
Reports of wrong numbers are just as welcome.

## Run it yourself

Python 3.10 or newer (`check.py` alone runs on 3.8), no packages. `build` also needs `git`.

```sh
git clone https://github.com/TheWingTheWong/patchlag && cd patchlag
python3 -m patchlag report      # every table, from the committed dataset, offline
python3 -m patchlag build       # download the sources (~1.5 GB) and recompute everything, about 10 minutes
python3 -m unittest discover -s tests -t .
```

```
patchlag/check.py          the check: one file, runs on its own
patchlag/feed.py           the JSON and RSS feed
patchlag/kbuild.py         source file -> module and build options, from the kernel's Makefiles
patchlag/cna.py            kernel.org's CVE records
patchlag/distros/          one module per distribution
patchlag/upstream_kernel.py  exposure from shipped versions, for distributions that follow upstream
patchlag/build.py          the join -> data/observations.csv
patchlag/survival.py       Kaplan-Meier, confidence intervals, log-rank
patchlag/report.py         comparisons and tables
site/                      static site, deployed to GitHub Pages
bench/                     checks against second sources
tests/vm/                  runs the check inside real cloud images, in CI
```

MIT license.
