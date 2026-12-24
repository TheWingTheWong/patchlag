# patchlag

Your Linux distribution has not fixed every kernel bug that is already public. patchlag shows which ones, whether your
machine runs the affected code, and who has already shipped the fix.

**Live:** https://thewingthewong.github.io/patchlag/

## Check your machine

```sh
curl -sSfL https://thewingthewong.github.io/patchlag/check.py | python3 -
```

On a stock Ubuntu 24.04 cloud image that has not been updated:

```
Ubuntu 24.04.5 LTS, kernel 6.8.0-155-generic
judged against Ubuntu's own fix list (linux), data from 2026-12-24

  3,122  known kernel CVEs are open in this version
  1,403  are in code this machine does not have
    664  are in drivers or modules that are not in use right now
  1,055  are in code that is running
    200  of those are severe (rated 7 or higher, or known to be exploited)

Update and reboot fixes 346 of the running ones, 66 severe (needs kernel 6.8.0-163.163).
No fix here yet for 709, 134 severe. Another distribution has already fixed 709 of them.

Look at these first  (score and reach as rated by kernel.org; full list: --json)

  CVE-2026-139120  9.8  blk-mq: set up a queue under tag_list_lock
      over the network, no login; in blk_mq; no fix here yet (needed), already fixed by Arch
      Linux, Fedora 44, Fedora 45 (first on 2026-11-25)
  CVE-2026-139121  9.8  blk-mq: exit the hctxs of a queue under tag_list_lock
      over the network, no login; in blk_mq; update to 6.8.0-163.163
  CVE-2026-143152  9.8  tcp: do not coalesce segments after FIN
      over the network, no login; in tcp_input, tcp_ipv4; no fix here yet (needed), already
      fixed by Arch Linux, Fedora 44, Fedora 45, Debian 12, Debian 13 (first on 2026-12-06)
  CVE-2026-143522  9.8  net: prevent receive header offset overflow during decapsulation
      over the network, no login; in dev, ip_input; no fix here yet (needed), already fixed by
      Debian 12, Debian 13, Fedora 45, Fedora 44, Arch Linux (first on 2026-12-07)
  ... and 196 more severe ones (--top 200)

177 more severe ones are in code that is not in use. A new device, a mount or a local program can load it.

855 of the running ones have no rating yet.
Live patches (Livepatch, kpatch) are not detected.
```

It takes a few seconds and needs no root. It downloads the public lists for your kernel package and compares them with
your machine locally. Your modules, build options and results stay on the machine; a web server log would show which
list you asked for, such as `ubuntu-24.04/linux-aws.json`. It is one Python file without dependencies, so you can
[read it first](patchlag/check.py).

| | |
|---|---|
| **Works on** | Ubuntu 22.04, 24.04, 26.04 (AWS, Azure, Google Cloud, HWE and other kernels too), Debian 12 and 13, Fedora, Arch, and others that ship upstream kernels |
| **Rough estimate** | custom and vendor kernels, Raspberry Pi OS: judged by upstream version alone, and it says so |
| **Not yet** | RHEL and its rebuilds, Amazon Linux, SUSE, Proxmox. It says so and stops, because guessing from their version numbers gives wrong answers. [You can add one](CONTRIBUTING.md) |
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

How well does step 2 work? A distribution's debug packages list the source files that are really inside its kernel. Of
the 4,816 source files named in kernel CVEs that are in Debian 13's kernel, patchlag finds all 4,816, and on Ubuntu 24.04
all 5,508. It errs the other way more often: 848 and 1,023 files count as
present although they are not. The [test](bench/verify_built.py) reruns whenever this code changes, and the check itself
runs inside eight real cloud images.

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
  bugs: since Fedora 44 came out, 2,152 kernel CVEs hit its kernels but not Debian 13's, against 584 the other way round.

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
