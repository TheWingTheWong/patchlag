# Fedora verification

Data as of 2026-12-24, seed 7. See the module docstring of `bench/verify_fedora.py` for what each
check shows. Re-run after a build: `python bench/verify_fedora.py`.

| check | result |
|---|---|
| E. Fedora fix: commit listed in the kernel.org ChangeLog of a version Fedora had just moved to | 30/30 |
| F. Version method on Debian 13 vs Debian's tracker: fixed or still open | 6436/6441 agree |
| F. Same, fix date where both say fixed | 5267/5702 the same day; method later on 435, earlier on 0 |

## E. Fix commits vs kernel.org changelogs

| CVE | release | kernel before | fixed upstream in | kernel credited | date | commit found |
|---|---|---|---|---|---|---|
| CVE-2026-90102 | fedora:44 | 7.2.5 | 7.2.6 | 7.2.6-200.fc44 | 2026-09-22 | yes |
| CVE-2026-156730 | fedora:44 | 7.3.9 | 7.3.10 | 7.3.10-200.fc44 | 2026-12-21 | yes |
| CVE-2026-99115 | fedora:44 | 7.2.12 | 7.2.13 | 7.2.13-200.fc44 | 2026-10-28 | yes |
| CVE-2026-99628 | fedora:45 | 7.3.4 | 7.3.5 | 7.3.6-300.fc45 | 2026-11-27 | yes |
| CVE-2026-143342 | fedora:44 | 7.3.6 | 7.3.7 | 7.3.7-200.fc44 | 2026-12-06 | yes |
| CVE-2026-143606 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-143769 | fedora:45 | 7.3.7 | 7.3.8 | 7.3.8-300.fc45 | 2026-12-07 | yes |
| CVE-2026-143784 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-92487 | fedora:44 | 7.2.5 | 7.2.6 | 7.2.6-200.fc44 | 2026-09-22 | yes |
| CVE-2026-146324 | fedora:45 | 7.3.9 | 7.3.10 | 7.3.10-300.fc45 | 2026-12-22 | yes |
| CVE-2026-143488 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-143536 | fedora:45 | 7.3.7 | 7.3.8 | 7.3.8-300.fc45 | 2026-12-07 | yes |
| CVE-2026-53216 | fedora:44 | 7.0.12 | 7.0.13 | 7.0.13-200.fc44 | 2026-06-27 | yes |
| CVE-2026-143253 | fedora:44 | 7.3.6 | 7.3.7 | 7.3.7-200.fc44 | 2026-12-06 | yes |
| CVE-2026-143717 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-99721 | fedora:44 | 7.3.4 | 7.3.5 | 7.3.5-200.fc44 | 2026-11-26 | yes |
| CVE-2026-99593 | fedora:44 | 7.3.4 | 7.3.5 | 7.3.5-200.fc44 | 2026-11-26 | yes |
| CVE-2026-143585 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-74679 | fedora:44 | 7.1.8 | 7.1.9 | 7.1.9-200.fc44 | 2026-08-22 | yes |
| CVE-2026-143756 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-146063 | fedora:45 | 7.3.8 | 7.3.9 | 7.3.9-300.fc45 | 2026-12-16 | yes |
| CVE-2026-99646 | fedora:44 | 7.3.4 | 7.3.5 | 7.3.5-200.fc44 | 2026-11-26 | yes |
| CVE-2026-143497 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |
| CVE-2026-146181 | fedora:45 | 7.3.8 | 7.3.9 | 7.3.9-300.fc45 | 2026-12-16 | yes |
| CVE-2026-146196 | fedora:44 | 7.3.8 | 7.3.9 | 7.3.9-200.fc44 | 2026-12-16 | yes |
| CVE-2026-64530 | fedora:44 | 7.1.4 | 7.1.5 | 7.1.5-200.fc44 | 2026-07-27 | yes |
| CVE-2026-157620 | fedora:45 | 7.3.9 | 7.3.10 | 7.3.10-300.fc45 | 2026-12-22 | yes |
| CVE-2026-157593 | fedora:45 | 7.3.9 | 7.3.10 | 7.3.10-300.fc45 | 2026-12-22 | yes |
| CVE-2026-146325 | fedora:45 | 7.3.9 | 7.3.10 | 7.3.10-300.fc45 | 2026-12-22 | yes |
| CVE-2026-143519 | fedora:44 | 7.3.7 | 7.3.8 | 7.3.8-200.fc44 | 2026-12-08 | yes |

## F. Version method vs Debian's tracker, Debian 13

| tracker says | version method says | CVEs |
|---|---|---:|
| fixed | fixed | 5702 |
| pre | pre | 3535 |
| pre | never | 1627 |
| open | open | 734 |
| pre | fixed | 190 |
| fixed | never | 15 |
| open | never | 13 |
| fixed | open | 4 |
| pre | open | 2 |
| open | fixed | 1 |

`pre` = fixed more than a day before the CVE was published; `never` = no shipped kernel was affected.
