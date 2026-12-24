# Join verification

Random samples (seed 7, up to n=30 per check). See the module docstring of
`bench/verify_joins.py` for what each check can and cannot show. Re-run: `python bench/verify_joins.py`.

| check | result |
|---|---|
| A. Ubuntu status + fixed version vs Ubuntu CVE Tracker files (join check; half exploited non-kernel rows, half kernel) | 30/30 agree, of which fixed rows (status and exact version) 21/21; 0 not in the tracker |
| B. Debian fix date from snapshot.debian.org vs DSA list (independent) | 30/30 within 1 day (1 exploited non-kernel, 29 kernel); 397 snapshot-dated fixes have a DSA to compare with; 1465 point-release fixes have no second source |
| C. RHEL fix date vs RHSA CSAF document | 30/30 within 1 day |
| D. USN date minus the day the package reached -security/-updates | median +4 d over 24774 fixes; USN more than a day later in 17327 |

## A. Ubuntu status and fixed version vs Ubuntu CVE Tracker

| CVE | release | package | patchlag (OSV) | Ubuntu CVE Tracker | verdict |
|---|---|---|---|---|---|
| CVE-2024-9680 | ubuntu:22.04 | mozjs91 | open  | ignored  | agree |
| CVE-2023-38180 | ubuntu:22.04 | dotnet6 | fixed 6.0.121-0ubuntu1~22.04.1 | released 6.0.121-0ubuntu1~22.04.1 | agree |
| CVE-2025-6558 | ubuntu:22.04 | webkit2gtk | fixed 2.48.5-0ubuntu0.22.04.1 | released 2.48.5-0ubuntu0.22.04.1 | agree |
| CVE-2022-48503 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2023-28204 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2025-48384 | ubuntu:24.04 | git | fixed 1:2.43.0-1ubuntu7.3 | released 1:2.43.0-1ubuntu7.3 | agree |
| CVE-2023-32373 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2025-31277 | ubuntu:22.04 | wpewebkit | open  | ignored  | agree |
| CVE-2026-3909 | ubuntu:24.04 | webkit2gtk | open  | deferred  | agree |
| CVE-2023-20867 | ubuntu:22.04 | open-vm-tools | fixed 2:12.1.5-3~ubuntu0.22.04.2 | released 2:12.1.5-3~ubuntu0.22.04.2 | agree |
| CVE-2025-24813 | ubuntu:24.04 | tomcat10 | fixed 10.1.61~us1-0ubuntu1~24.04.2 | released 10.1.61~us1-0ubuntu1~24.04.2 | agree |
| CVE-2023-44487 | ubuntu:22.04 | nghttp2 | fixed 1.43.0-1ubuntu0.1 | released 1.43.0-1ubuntu0.1 | agree |
| CVE-2022-42856 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2023-28205 | ubuntu:22.04 | webkit2gtk | fixed 2.38.6-0ubuntu0.22.04.1 | released 2.38.6-0ubuntu0.22.04.1 | agree |
| CVE-2026-3909 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2025-40263 | ubuntu:24.04 | linux | fixed 6.8.0-106.106 | released 6.8.0-106.106 | agree |
| CVE-2025-21846 | ubuntu:22.04 | linux | fixed 5.15.0-140.150 | released 5.15.0-140.150 | agree |
| CVE-2026-89649 | ubuntu:22.04 | linux | fixed 5.15.0-202.212 | released 5.15.0-202.212 | agree |
| CVE-2025-39714 | ubuntu:22.04 | linux | fixed 5.15.0-163.173 | released 5.15.0-163.173 | agree |
| CVE-2026-64254 | ubuntu:24.04 | linux | fixed 6.8.0-147.147 | released 6.8.0-147.147 | agree |
| CVE-2025-68729 | ubuntu:24.04 | linux | fixed 6.8.0-151.151 | released 6.8.0-151.151 | agree |
| CVE-2024-56531 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2026-74394 | ubuntu:26.04 | linux | fixed 7.0.0-34.34 | released 7.0.0-34.34 | agree |
| CVE-2026-68349 | ubuntu:24.04 | linux | fixed 6.8.0-147.147 | released 6.8.0-147.147 | agree |
| CVE-2026-139731 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-99708 | ubuntu:26.04 | linux | fixed 7.0.0-56.56 | released 7.0.0-56.56 | agree |
| CVE-2026-74453 | ubuntu:22.04 | linux | fixed 5.15.0-198.208 | released 5.15.0-198.208 | agree |
| CVE-2026-97434 | ubuntu:24.04 | linux | fixed 6.8.0-149.149 | released 6.8.0-149.149 | agree |
| CVE-2026-93242 | ubuntu:24.04 | linux | fixed 6.8.0-149.149 | released 6.8.0-149.149 | agree |
| CVE-2026-74453 | ubuntu:24.04 | linux | fixed 6.8.0-149.149 | released 6.8.0-149.149 | agree |

## B. Debian fix dates vs the DSA list

| CVE | release | package version | patchlag date (source) | DSA date | DSA minus patchlag (d) |
|---|---|---|---|---|---:|
| CVE-2025-24813 | debian:12 | tomcat10 10.1.34-0+deb12u2 | 2025-04-04 (archive) | 2025-04-05 | +1 |
| CVE-2026-31773 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-31780 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-146195 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2025-40124 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |
| CVE-2026-146044 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2025-40121 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |
| CVE-2026-31758 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2025-39886 | debian:13 | linux 6.12.48-1 | 2025-09-22 (archive) | 2025-09-22 | +0 |
| CVE-2026-146102 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2026-146209 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2026-145955 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2026-31743 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2025-39876 | debian:13 | linux 6.12.48-1 | 2025-09-22 (archive) | 2025-09-22 | +0 |
| CVE-2026-31768 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-146111 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2026-31759 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-80525 | debian:13 | linux 6.12.105-1 | 2026-08-25 (archive) | 2026-08-25 | +0 |
| CVE-2026-146004 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2025-40202 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |
| CVE-2026-31778 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-43043 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-146011 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2026-146159 | debian:13 | linux 6.12.122-1 | 2026-12-16 (archive) | 2026-12-16 | +0 |
| CVE-2025-40198 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |
| CVE-2026-31751 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-80548 | debian:13 | linux 6.12.105-1 | 2026-08-25 (archive) | 2026-08-25 | +0 |
| CVE-2025-40153 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |
| CVE-2026-31762 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2025-40140 | debian:12 | linux 6.1.158-1 | 2025-11-11 (archive) | 2025-11-11 | +0 |

## C. RHEL fix dates vs CSAF

| CVE | release | advisory | patchlag date | CSAF issued | diff (d) |
|---|---|---|---|---|---:|
| CVE-2023-44487 | rhel:9 | RHSA-2023:5929 | 2023-10-19 | 2023-10-19 | +0 |
| CVE-2021-30858 | rhel:8 | RHSA-2021:4097 | 2021-11-02 | 2021-11-02 | +0 |
| CVE-2026-111497 | rhel:8 | RHSA-2026:90501 | 2026-10-26 | 2026-10-26 | +0 |
| CVE-2024-50302 | rhel:9 | RHSA-2025:2627 | 2025-03-11 | 2025-03-11 | +0 |
| CVE-2022-2586 | rhel:9 | RHSA-2022:8267 | 2022-11-15 | 2022-11-15 | +0 |
| CVE-2024-9680 | rhel:8 | RHSA-2024:8024 | 2024-10-14 | 2024-10-14 | +0 |
| CVE-2026-109619 | rhel:9 | RHSA-2026:87079 | 2026-10-21 | 2026-10-21 | +0 |
| CVE-2023-44487 | rhel:8 | RHSA-2023:5709 | 2023-10-16 | 2023-10-16 | +0 |
| CVE-2025-41244 | rhel:8 | RHSA-2025:17509 | 2025-10-07 | 2025-10-07 | +0 |
| CVE-2023-44487 | rhel:9 | RHSA-2023:5708 | 2023-10-16 | 2023-10-16 | +0 |
| CVE-2025-31277 | rhel:8 | RHSA-2025:17802 | 2025-10-13 | 2025-10-13 | +0 |
| CVE-2023-4863 | rhel:8 | RHSA-2023:5184 | 2023-09-18 | 2023-09-18 | +0 |
| CVE-2023-38180 | rhel:8 | RHSA-2023:4645 | 2023-08-14 | 2023-08-14 | +0 |
| CVE-2022-26485 | rhel:8 | RHSA-2022:0818 | 2022-03-10 | 2022-03-10 | +0 |
| CVE-2021-1789 | rhel:8 | RHSA-2021:4381 | 2021-11-09 | 2021-11-09 | +0 |
| CVE-2024-9680 | rhel:9 | RHSA-2024:7958 | 2024-10-10 | 2024-10-10 | +0 |
| CVE-2022-2586 | rhel:8 | RHSA-2022:7683 | 2022-11-08 | 2022-11-08 | +0 |
| CVE-2019-11708 | rhel:8 | RHSA-2019:1623 | 2019-06-27 | 2019-06-27 | +0 |
| CVE-2023-38180 | rhel:9 | RHSA-2023:4642 | 2023-08-14 | 2023-08-14 | +0 |
| CVE-2026-31431 | rhel:9 | RHSA-2026:13565 | 2026-05-04 | 2026-05-04 | +0 |
| CVE-2026-97229 | rhel:8 | RHSA-2026:102534 | 2026-11-24 | 2026-11-24 | +0 |
| CVE-2026-109619 | rhel:8 | RHSA-2026:87073 | 2026-10-21 | 2026-10-21 | +0 |
| CVE-2023-44487 | rhel:8 | RHSA-2023:5869 | 2023-10-18 | 2023-10-18 | +0 |
| CVE-2025-39682 | rhel:9 | RHSA-2025:16880 | 2025-09-29 | 2025-09-29 | +0 |
| CVE-2025-27363 | rhel:8 | RHSA-2025:8292 | 2025-05-29 | 2025-05-29 | +0 |
| CVE-2023-28205 | rhel:8 | RHSA-2023:1919 | 2023-04-20 | 2023-04-20 | +0 |
| CVE-2023-44487 | rhel:9 | RHSA-2023:6120 | 2023-10-25 | 2023-10-25 | +0 |
| CVE-2019-11707 | rhel:8 | RHSA-2019:1623 | 2019-06-27 | 2019-06-27 | +0 |
| CVE-2020-11023 | rhel:8 | RHSA-2021:4142 | 2021-11-09 | 2021-11-09 | +0 |
| CVE-2026-3909 | rhel:8 | RHSA-2026:74084 | 2026-09-30 | 2026-09-30 | +0 |

