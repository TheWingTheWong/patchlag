# Contributing

Two kinds of help matter most: adding a distro, and telling us a number is wrong.

## Add a distro

A distro is one file in `patchlag/distros/`. The build, the report, the chart and the site pick it up from there.
`patchlag/distros/__init__.py` describes what the file has to define. The quickest start is to copy the module that
works most like your distro.

### First: does your distro publish what we need?

patchlag needs two things for each release:

1. **Which CVEs are still unfixed.** Not just which ones were fixed. Slow distros look fast if you only average the
   fixes that shipped, so unfixed CVEs stay in the statistics as "at least this many days".
2. **The day a fix reached users.** That means the day the package was in the repository people update from by default.

There are two routes to that.

**Route A: the distro has a tracker with a state per CVE.** Examples: `debian.py`, `ubuntu.py`, `rhel.py`. Your
`read()` turns the tracker into rows that say `fixed` (with a version) or `open`, and leaves out CVEs that do not
affect the release. Dates come from advisories, from a record of when each version reached the archive, or both.

**Route B: the distro ships upstream kernels almost unmodified.** Example: `fedora.py`. No tracker is needed for the
kernel. You supply the day each kernel version reached users, and `patchlag/upstream_kernel.py` compares those
versions with the ranges kernel.org lists for each CVE. This covers kernel CVEs only. If the distro backports fixes
without changing the version number (as RHEL does), this route gives wrong answers.

Not sure which one fits, or whether the data exists? Open an "Add a distro" issue before writing code.

### Then: write the module

- Use the standard library only. Python 3.10 has to work.
- `read(ctx)` gets a `Context` (`patchlag/context.py`): the CVEs we want, disclosure dates, the snapshot date and a
  cache for slow readers. Respect `ctx.network`: when it is false, use only what is cached.
- Files that can be downloaded whole go in `FILES`. If you need one lookup per package version, cache the answers in
  `data/`, as `patchlag/snapshot.py` does, so a rebuild does not ask again. Make at most 4 requests at a time.
- Say in the docstring where each date comes from and what it means.
- Rolling distro? Use one release called `rolling`. Its date is the day you start counting, so pick a day from which
  the data is complete and explain the choice.
- If your module reads a file of its own, add a small sample with one fixed and one open CVE to `tests/synthetic.py`.

### Then: check it against a second source

Pick about 30 random rows and compare them with a source your module does not read. For example: the advisory's own
page, the package changelog, or the fix commit in the kernel.org ChangeLog. Use a script with a fixed seed so others
can repeat it. `bench/verify_fedora.py` and `bench/verify_joins.py` are examples.

Put the result in the pull request: how many rows agree, and an explanation for each one that does not. Say whether
the second source is really independent. Two exports of the same database are not.

### What gets turned down

- **No "still affected" state.** A list of fixed CVEs is not enough.
- **Guessed dates.** Build dates, tag dates and upload dates are not release dates, unless you can show they are the
  same day. Arch is a real case: file dates in the Arch Linux Archive listing look usable, but they are uploads to the
  testing repository. The kernel reaches users up to 8 days later, and some of those kernels never do.
- **Missing data counted as "not affected".** If the source does not know, leave the row out and count how many you
  left out (`ctx.diag`).
- A new dependency, or a source that needs an account or a key.

## Report a wrong number

Open a "A number looks wrong" issue with the CVE, the release, what patchlag says and what you think is right, with a
link. Every row is in `data/observations.csv`, so one wrong row is enough to go on.

## Run the tests

```
python -m unittest discover -s tests -t .
```

This takes a few seconds and needs no network. `tests/test_distros.py` runs every module in `patchlag/distros/` on
made-up data and checks the rules above that a machine can check.

To rebuild everything from the live sources (about 1.5 GB of downloads the first time):

```
python -m patchlag build
```

If you change shared code, `data/observations.csv` should come out the same for the other distros when it is built
from the same raw files. If it does not, say why in the pull request.
