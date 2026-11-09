# Join verification

Random samples (seed 7, n=30 per check), each compared with a source patchlag does not
use for that number. Re-run: `python bench/verify_joins.py`.

| check | result |
|---|---|
| A. Ubuntu status + fixed version vs Ubuntu CVE Tracker | 30/30 agree (0 not in the tracker) |
| B. Debian fix date vs DSA list (salsa) | 30/30 within 1 day; 5452 of 9268 Debian fixes have a DSA to compare with |
| C. RHEL fix date vs RHSA CSAF document | 30/30 within 1 day |
| D. USN date minus the day the package reached -security/-updates | median +5 d over 17624 fixes; USN more than a day later in 13831 |

## A. Ubuntu status and fixed version vs Ubuntu CVE Tracker

| CVE | release | package | patchlag (OSV) | Ubuntu CVE Tracker | verdict |
|---|---|---|---|---|---|
| CVE-2025-21928 | ubuntu:24.04 | linux | fixed 6.8.0-84.84 | released 6.8.0-84.84 | agree |
| CVE-2026-63819 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-31756 | ubuntu:24.04 | linux | fixed 6.8.0-136.136 | released 6.8.0-136.136 | agree |
| CVE-2026-89620 | ubuntu:26.04 | linux | fixed 7.0.0-42.42 | released 7.0.0-42.42 | agree |
| CVE-2024-46871 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2025-21825 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-98588 | ubuntu:24.04 | linux | open  | pending 6.8.0-148.148 | agree |
| CVE-2025-39737 | ubuntu:22.04 | linux | fixed 5.15.0-163.173 | released 5.15.0-163.173 | agree |
| CVE-2025-40360 | ubuntu:24.04 | linux | fixed 6.8.0-106.106 | released 6.8.0-106.106 | agree |
| CVE-2026-64328 | ubuntu:26.04 | linux | fixed 7.0.0-31.31 | released 7.0.0-31.31 | agree |
| CVE-2024-50285 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-92488 | ubuntu:24.04 | linux | open  | pending 6.8.0-148.148 | agree |
| CVE-2026-93787 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2024-41055 | ubuntu:22.04 | linux | fixed 5.15.0-121.131 | released 5.15.0-121.131 | agree |
| CVE-2025-38257 | ubuntu:22.04 | linux | fixed 5.15.0-156.166 | released 5.15.0-156.166 | agree |
| CVE-2026-64096 | ubuntu:24.04 | linux | fixed 6.8.0-139.139 | released 6.8.0-139.139 | agree |
| CVE-2026-52931 | ubuntu:24.04 | linux | fixed 6.8.0-137.137 | released 6.8.0-137.137 | agree |
| CVE-2025-21666 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2026-99071 | ubuntu:22.04 | linux | open  | pending 5.15.0-204.214 | agree |
| CVE-2025-38591 | ubuntu:22.04 | linux | fixed 5.15.0-176.186 | released 5.15.0-176.186 | agree |
| CVE-2026-31578 | ubuntu:26.04 | linux | fixed 7.0.0-27.27 | released 7.0.0-27.27 | agree |
| CVE-2026-53224 | ubuntu:24.04 | linux | fixed 6.8.0-138.138 | released 6.8.0-138.138 | agree |
| CVE-2024-53099 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2026-52956 | ubuntu:26.04 | linux | fixed 7.0.0-28.28 | released 7.0.0-28.28 | agree |
| CVE-2026-31673 | ubuntu:22.04 | linux | fixed 5.15.0-186.196 | released 5.15.0-186.196 | agree |
| CVE-2026-98073 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-74739 | ubuntu:26.04 | linux | fixed 7.0.0-42.42 | released 7.0.0-42.42 | agree |
| CVE-2026-74631 | ubuntu:26.04 | linux | fixed 7.0.0-42.42 | released 7.0.0-42.42 | agree |
| CVE-2026-64335 | ubuntu:26.04 | linux | fixed 7.0.0-31.31 | released 7.0.0-31.31 | agree |
| CVE-2024-56551 | ubuntu:22.04 | linux | fixed 5.15.0-141.151 | released 5.15.0-141.151 | agree |

## B. Debian fix dates vs the DSA list

| CVE | release | package version | patchlag date (source) | DSA date | DSA minus patchlag (d) |
|---|---|---|---|---|---:|
| CVE-2026-93239 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-93819 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-68436 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2024-50232 | debian:12 | linux 6.1.119-1 | 2024-11-24 (advisory) | 2024-11-24 | +0 |
| CVE-2026-43032 | debian:12 | linux 6.1.170-1 | 2026-05-01 (archive) | 2026-05-01 | +0 |
| CVE-2024-47754 | debian:12 | linux 6.1.133-1 | 2025-04-12 (advisory) | 2025-04-12 | +0 |
| CVE-2026-92502 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2025-39782 | debian:12 | linux 6.1.153-1 | 2025-09-22 (advisory) | 2025-09-22 | +0 |
| CVE-2026-23219 | debian:13 | linux 6.12.73-1 | 2026-02-18 (advisory) | 2026-02-18 | +0 |
| CVE-2026-74563 | debian:13 | linux 6.12.105-1 | 2026-08-25 (archive) | 2026-08-25 | +0 |
| CVE-2025-40010 | debian:12 | linux 6.1.158-1 | 2025-11-11 (advisory) | 2025-11-11 | +0 |
| CVE-2026-90286 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2025-38465 | debian:12 | linux 6.1.147-1 | 2025-08-12 (advisory) | 2025-08-12 | +0 |
| CVE-2026-93172 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-23460 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-93051 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-23005 | debian:12 | linux 6.1.162-1 | 2026-02-09 (advisory) | 2026-02-09 | +0 |
| CVE-2025-38201 | debian:12 | linux 6.1.164-1 | 2026-03-12 (advisory) | 2026-03-12 | +0 |
| CVE-2026-93786 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-93175 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2026-98231 | debian:13 | linux 6.12.113-1 | 2026-10-16 (archive) | 2026-10-16 | +0 |
| CVE-2026-23157 | debian:12 | linux 6.1.170-1 | 2026-05-01 (archive) | 2026-05-01 | +0 |
| CVE-2026-53285 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2025-38120 | debian:12 | linux 6.1.147-1 | 2025-08-12 (advisory) | 2025-08-12 | +0 |
| CVE-2026-90364 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2024-57949 | debian:12 | linux 6.1.128-1 | 2025-02-08 (archive) | 2025-02-08 | +0 |
| CVE-2026-93103 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2024-56664 | debian:12 | linux 6.1.128-1 | 2025-02-08 (advisory) | 2025-02-08 | +0 |
| CVE-2026-98017 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-31448 | debian:12 | linux 6.1.170-1 | 2026-05-01 (archive) | 2026-05-01 | +0 |

## C. RHEL fix dates vs CSAF

| CVE | release | advisory | patchlag date | CSAF issued | diff (d) |
|---|---|---|---|---|---:|
| CVE-2026-53266 | rhel:8 | RHSA-2026:39083 | 2026-07-14 | 2026-07-14 | +0 |
| CVE-2025-31277 | rhel:9 | RHSA-2025:18097 | 2025-10-15 | 2025-10-15 | +0 |
| CVE-2023-32435 | rhel:9 | RHSA-2023:4201 | 2023-07-18 | 2023-07-18 | +0 |
| CVE-2025-27363 | rhel:8 | RHSA-2025:8292 | 2025-05-29 | 2025-05-29 | +0 |
| CVE-2023-44487 | rhel:8 | RHSA-2023:5837 | 2023-10-18 | 2023-10-18 | +0 |
| CVE-2026-109618 | rhel:8 | RHSA-2026:87073 | 2026-10-21 | 2026-10-21 | +0 |
| CVE-2023-44487 | rhel:9 | RHSA-2023:5849 | 2023-10-18 | 2023-10-18 | +0 |
| CVE-2025-48384 | rhel:8 | RHSA-2025:11534 | 2025-07-23 | 2025-07-23 | +0 |
| CVE-2023-5217 | rhel:8 | RHSA-2023:5433 | 2023-10-04 | 2023-10-04 | +0 |
| CVE-2023-44487 | rhel:8 | RHSA-2023:5710 | 2023-10-16 | 2023-10-16 | +0 |
| CVE-2022-26486 | rhel:8 | RHSA-2022:0845 | 2022-03-14 | 2022-03-14 | +0 |
| CVE-2021-22555 | rhel:8 | RHSA-2021:3057 | 2021-08-10 | 2021-08-10 | +0 |
| CVE-2025-41244 | rhel:9 | RHSA-2025:17428 | 2025-10-07 | 2025-10-07 | +0 |
| CVE-2022-26486 | rhel:8 | RHSA-2022:0818 | 2022-03-10 | 2022-03-10 | +0 |
| CVE-2019-17026 | rhel:8 | RHSA-2020:0127 | 2020-01-16 | 2020-01-16 | +0 |
| CVE-2023-44487 | rhel:9 | RHSA-2023:6120 | 2023-10-25 | 2023-10-25 | +0 |
| CVE-2026-109619 | rhel:9 | RHSA-2026:87079 | 2026-10-21 | 2026-10-21 | +0 |
| CVE-2023-23529 | rhel:9 | RHSA-2023:0903 | 2023-02-22 | 2023-02-22 | +0 |
| CVE-2026-3909 | rhel:8 | RHSA-2026:74084 | 2026-09-30 | 2026-09-30 | +0 |
| CVE-2023-44487 | rhel:8 | RHSA-2023:5989 | 2023-10-23 | 2023-10-23 | +0 |
| CVE-2025-41244 | rhel:8 | RHSA-2025:17509 | 2025-10-07 | 2025-10-07 | +0 |
| CVE-2023-38180 | rhel:8 | RHSA-2023:4645 | 2023-08-14 | 2023-08-14 | +0 |
| CVE-2023-4863 | rhel:9 | RHSA-2023:5224 | 2023-09-19 | 2023-09-19 | +0 |
| CVE-2019-13272 | rhel:8 | RHSA-2019:2411 | 2019-08-07 | 2019-08-07 | +0 |
| CVE-2020-11023 | rhel:8 | RHSA-2025:1215 | 2025-02-10 | 2025-02-10 | +0 |
| CVE-2023-0266 | rhel:9 | RHSA-2023:1470 | 2023-03-27 | 2023-03-27 | +0 |
| CVE-2025-24813 | rhel:8 | RHSA-2025:3683 | 2025-04-08 | 2025-04-08 | +0 |
| CVE-2021-0920 | rhel:8 | RHSA-2022:0825 | 2022-03-10 | 2022-03-10 | +0 |
| CVE-2025-39964 | rhel:9 | RHSA-2026:70459 | 2026-09-23 | 2026-09-23 | +0 |
| CVE-2020-6819 | rhel:8 | RHSA-2020:1341 | 2020-04-07 | 2020-04-07 | +0 |

