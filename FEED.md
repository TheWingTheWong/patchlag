# The patchlag data feed

Static JSON files, rebuilt every morning from the distributions' own security data. Free to use, no key, no rate limit
beyond GitHub Pages' own. Please cache: nothing changes more than once a day.

Base address: `https://thewingthewong.github.io/patchlag/feed/v1/`

Within `v1`, fields may be added but not renamed or removed.

| File | What it holds |
|---|---|
| `index.json` | `as_of`, and per system its kernel packages with their upstream series: `{"linux": "6.8"}` |
| `behind/ubuntu-24.04.json` | kernel CVEs open in that release and already fixed by another one, worst first |
| `behind/ubuntu-24.04.xml` | RSS of the severe ones, newest first (at most 100) |
| `ubuntu-24.04/linux-aws.json` | every kernel CVE's state in one kernel package |
| `kernel.json` | every kernel CVE: title, score, where the code lives, who fixed it first (9 MB, 1.3 MB compressed) |

## `behind/<system>.json`

```json
{"as_of": "2026-12-24", "release": "ubuntu:24.04", "cves": [
  {"cve": "CVE-2026-72493", "title": "net: serialize netif_running() check in enqueue_to_backlog()",
   "score": 9.9, "vector": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "published": "2026-08-15", "exploited": null,
   "state": "needed", "fixed_elsewhere": [["fedora:44", "2026-07-27"], ["ubuntu:26.04", "2026-09-22"]],
   "days_behind": 131}]}
```

- `score`, `vector`: CVSS 3.1 from the kernel CNA, `null` when it has not published one. It publishes mostly high ones, so
  `null` means "not rated high", not "harmless".
- `exploited`: the day CISA listed the CVE as actively exploited, or `null`.
- `state`: the distribution's own word (`needed`, `needs-triage`, `deferred`, `pending <version>`, ...). CVEs it marked
  `ignored` are left out of this file.
- `days_behind`: days since the CVE was both public and fixed somewhere else.

## `<system>/<package>.json`

`cves` maps each CVE to a string. `"6.8.0-155.155"` is the version it is fixed in. A leading `!` means open:
`"!needed"`, or `"!pending 6.8.0-164.164"` when a fix is built but not recorded as released. CVEs that do not affect the
package are not listed. `!end-of-life` means that kernel package gets no more fixes. A machine is exposed if its version is
lower than the fixed one, by dpkg's ordering. Compare only within the same series (see `index.json`): a 6.17 kernel is
higher than every version in a 6.8 list and would look fully fixed.

## `kernel.json`

`cves.<id>`: `t` title, `p` published, `s` score, `v` vector, `k` date CISA listed it as exploited, `f` first fixes as
`[release, date]`, `r` affected upstream ranges as `[from, fixed in]` (an empty string means not fixed yet).

Where the code lives: `w` is a list of indexes into the top-level `places`. Each place is
`[module, [options]]`: the code is part of that module and is built when all those options are set. A `+` before an option means the
code goes into the kernel itself even when the option is set to module. `ARCH_x86` and the like stand for the machine's architecture. `core: 1` means shared code that every kernel contains, and `h: 1` that the
fix also touched a shared header. `options` gives the first and last
kernel version that has an option, for those that came or went: a kernel outside that span says nothing by lacking it.

`labels` maps release keys such as `fedora:44` to names for people.

## Using it

- Something wrong with a number? Please [open an issue](https://github.com/TheWingTheWong/patchlag/issues) with the CVE.
- Building on it? Tell us in an issue, so we know who a change would break.
