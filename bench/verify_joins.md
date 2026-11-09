# Join verification

Random samples (seed 7, up to n=30 per check). See the module docstring of
`bench/verify_joins.py` for what each check can and cannot show. Re-run: `python bench/verify_joins.py`.

| check | result |
|---|---|
| A. Ubuntu status + fixed version vs Ubuntu CVE Tracker files (join check; half exploited non-kernel rows, half kernel) | 30/30 agree, of which fixed rows (status and exact version) 22/22; 0 not in the tracker |
| B. Debian fix date from snapshot.debian.org vs DSA list (independent) | 30/30 within 1 day (15 exploited non-kernel, 15 kernel); 3555 snapshot-dated fixes have a DSA to compare with; 1464 point-release fixes have no second source |
| C. RHEL fix date vs RHSA CSAF document | 30/30 within 1 day |
| D. USN date minus the day the package reached -security/-updates | median +5 d over 17624 fixes; USN more than a day later in 13831 |

## A. Ubuntu status and fixed version vs Ubuntu CVE Tracker

| CVE | release | package | patchlag (OSV) | Ubuntu CVE Tracker | verdict |
|---|---|---|---|---|---|
| CVE-2024-9680 | ubuntu:22.04 | thunderbird | fixed 1:115.16.0+build2-0ubuntu0.22.04.1 | released 1:115.16.0+build2-0ubuntu0.22.04.1 | agree |
| CVE-2023-38180 | ubuntu:22.04 | dotnet6 | fixed 6.0.121-0ubuntu1~22.04.1 | released 6.0.121-0ubuntu1~22.04.1 | agree |
| CVE-2025-6558 | ubuntu:22.04 | wpewebkit | open  | ignored  | agree |
| CVE-2022-48503 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2023-28204 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2026-109618 | ubuntu:24.04 | php8.3 | fixed 8.3.6-0ubuntu0.24.04.13 | released 8.3.6-0ubuntu0.24.04.13 | agree |
| CVE-2023-32373 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2025-32433 | ubuntu:22.04 | erlang | fixed 1:24.2.1+dfsg-1ubuntu0.4 | released 1:24.2.1+dfsg-1ubuntu0.4 | agree |
| CVE-2023-20867 | ubuntu:22.04 | open-vm-tools | fixed 2:12.1.5-3~ubuntu0.22.04.2 | released 2:12.1.5-3~ubuntu0.22.04.2 | agree |
| CVE-2025-32463 | ubuntu:24.04 | sudo | fixed 1.9.15p5-3ubuntu5.24.04.1 | released 1.9.15p5-3ubuntu5.24.04.1 | agree |
| CVE-2023-44487 | ubuntu:22.04 | nghttp2 | fixed 1.43.0-1ubuntu0.1 | released 1.43.0-1ubuntu0.1 | agree |
| CVE-2022-42856 | ubuntu:22.04 | qtwebkit-opensource-src | open  | ignored  | agree |
| CVE-2023-28205 | ubuntu:22.04 | webkit2gtk | fixed 2.38.6-0ubuntu0.22.04.1 | released 2.38.6-0ubuntu0.22.04.1 | agree |
| CVE-2026-3909 | ubuntu:22.04 | wpewebkit | open  | ignored  | agree |
| CVE-2026-111497 | ubuntu:22.04 | dotnet8 | fixed 8.0.133-8.0.33-0ubuntu1~22.04.1 | released 8.0.133-8.0.33-0ubuntu1~22.04.1 | agree |
| CVE-2025-21839 | ubuntu:22.04 | linux | fixed 5.15.0-144.157 | released 5.15.0-144.157 | agree |
| CVE-2023-52663 | ubuntu:24.04 | linux | fixed 6.8.0-35.35 | released 6.8.0-35.35 | agree |
| CVE-2025-39709 | ubuntu:22.04 | linux | fixed 5.15.0-163.173 | released 5.15.0-163.173 | agree |
| CVE-2026-46027 | ubuntu:26.04 | linux | fixed 7.0.0-27.27 | released 7.0.0-27.27 | agree |
| CVE-2026-63868 | ubuntu:24.04 | linux | fixed 6.8.0-146.146 | released 6.8.0-146.146 | agree |
| CVE-2024-56369 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2026-53111 | ubuntu:26.04 | linux | fixed 7.0.0-28.28 | released 7.0.0-28.28 | agree |
| CVE-2026-43072 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-98283 | ubuntu:22.04 | linux | open  | needed  | agree |
| CVE-2026-80665 | ubuntu:26.04 | linux | fixed 7.0.0-34.34 | released 7.0.0-34.34 | agree |
| CVE-2026-80557 | ubuntu:26.04 | linux | fixed 7.0.0-42.42 | released 7.0.0-42.42 | agree |
| CVE-2026-64491 | ubuntu:26.04 | linux | fixed 7.0.0-31.31 | released 7.0.0-31.31 | agree |
| CVE-2024-56691 | ubuntu:22.04 | linux | fixed 5.15.0-135.146 | released 5.15.0-135.146 | agree |
| CVE-2026-64294 | ubuntu:26.04 | linux | fixed 7.0.0-31.31 | released 7.0.0-31.31 | agree |
| CVE-2026-64592 | ubuntu:26.04 | linux | fixed 7.0.0-31.31 | released 7.0.0-31.31 | agree |

## B. Debian fix dates vs the DSA list

| CVE | release | package version | patchlag date (source) | DSA date | DSA minus patchlag (d) |
|---|---|---|---|---|---:|
| CVE-2026-60137 | debian:13 | wordpress 6.8.6+dfsg1-0+deb13u1 | 2026-07-23 (archive) | 2026-07-23 | +0 |
| CVE-2025-31277 | debian:12 | webkit2gtk 2.50.1-1~deb12u1 | 2025-10-28 (archive) | 2025-10-28 | +0 |
| CVE-2026-48710 | debian:12 | starlette 0.26.1-1+deb12u1 | 2026-05-27 (archive) | 2026-05-27 | +0 |
| CVE-2025-24813 | debian:12 | tomcat10 10.1.34-0+deb12u2 | 2025-04-04 (archive) | 2025-04-05 | +1 |
| CVE-2026-11645 | debian:13 | chromium 149.0.7827.102-1~deb13u1 | 2026-06-10 (archive) | 2026-06-10 | +0 |
| CVE-2026-11645 | debian:12 | chromium 149.0.7827.102-1~deb12u1 | 2026-06-10 (archive) | 2026-06-10 | +0 |
| CVE-2026-5281 | debian:12 | chromium 146.0.7680.177-1~deb12u1 | 2026-04-03 (archive) | 2026-04-02 | -1 |
| CVE-2026-109619 | debian:13 | php8.4 8.4.27-1~deb13u1 | 2026-10-21 (archive) | 2026-10-21 | +0 |
| CVE-2026-5281 | debian:13 | chromium 146.0.7680.177-1~deb13u1 | 2026-04-03 (archive) | 2026-04-02 | -1 |
| CVE-2026-87902 | debian:13 | wordpress 6.8.10+dfsg1-0+deb13u1 | 2026-09-28 (archive) | 2026-09-28 | +0 |
| CVE-2026-48710 | debian:13 | starlette 0.46.1-3+deb13u2 | 2026-05-27 (archive) | 2026-05-27 | +0 |
| CVE-2026-97229 | debian:13 | ruby3.3 3.3.13-0+deb13u1 | 2026-11-07 (archive) | 2026-11-07 | +0 |
| CVE-2026-3909 | debian:13 | webkit2gtk 2.54.0-1~deb13u1 | 2026-10-01 (archive) | 2026-10-01 | +0 |
| CVE-2026-111497 | debian:13 | brotli 1.1.0-2+deb13u1 | 2026-10-23 (archive) | 2026-10-23 | +0 |
| CVE-2026-85046 | debian:13 | chromium 152.0.7977.82-1~deb13u1 | 2026-09-05 (archive) | 2026-09-05 | +0 |
| CVE-2026-90106 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2026-90045 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-90418 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-31562 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2026-74565 | debian:13 | linux 6.12.105-1 | 2026-08-25 (archive) | 2026-08-25 | +0 |
| CVE-2025-40054 | debian:13 | linux 6.12.105-1 | 2026-08-25 (archive) | 2026-08-25 | +0 |
| CVE-2026-89929 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-97430 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-31522 | debian:12 | linux 6.1.170-1 | 2026-05-01 (archive) | 2026-05-01 | +0 |
| CVE-2026-90012 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |
| CVE-2026-31498 | debian:12 | linux 6.1.170-1 | 2026-05-01 (archive) | 2026-05-01 | +0 |
| CVE-2026-90311 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2026-31664 | debian:13 | linux 6.12.85-1 | 2026-04-30 (archive) | 2026-04-30 | +0 |
| CVE-2026-89648 | debian:13 | linux 6.12.115-2 | 2026-11-02 (archive) | 2026-11-02 | +0 |
| CVE-2026-93203 | debian:13 | linux 6.12.111-1 | 2026-09-29 (archive) | 2026-09-29 | +0 |

## C. RHEL fix dates vs CSAF

| CVE | release | advisory | patchlag date | CSAF issued | diff (d) |
|---|---|---|---|---|---:|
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
| CVE-2026-111497 | rhel:9 | RHSA-2026:92492 | 2026-10-29 | 2026-10-29 | +0 |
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
| CVE-2025-43529 | rhel:9 | RHSA-2025:23700 | 2025-12-18 | 2025-12-18 | +0 |
| CVE-2020-6819 | rhel:8 | RHSA-2020:1341 | 2020-04-07 | 2020-04-07 | +0 |
| CVE-2026-31431 | rhel:8 | RHSA-2026:13577 | 2026-05-05 | 2026-05-05 | +0 |
| CVE-2025-24813 | rhel:9 | RHSA-2025:3645 | 2025-04-07 | 2025-04-07 | +0 |

