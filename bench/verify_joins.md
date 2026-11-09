# Join verification

Random sample (seed 7), up to 15 fixed observations per stratum. For each one, the date
patchlag uses is compared with a second, independent source. `diff` = second source minus patchlag.
patchlag takes the earliest date a fix was available, so a second source should never be earlier
(diff >= -1); advisories that trail the package (positive diff) are expected.

| stratum | within 1 day | never earlier | checked | median diff (d) |
|---|---:|---:|---:|---:|
| ubuntu, dated by archive (kernel) | 2 | 15 | 15/15 | 5 |
| ubuntu, dated by archive (exploited) | 5 | 15 | 15/15 | 3 |
| ubuntu, dated by USN | 15 | 15 | 15/15 | 0 |
| debian, dated by DSA | 15 | 15 | 15/15 | 0 |
| debian, dated by security upload | 1 | 1 | 1/1 | 1 |
| rhel, dated by Red Hat API | 15 | 15 | 15/15 | 0 |

| stratum | CVE | release | package | fixed version | advisory | patchlag date | second source | its date | diff (d) |
|---|---|---|---|---|---|---|---|---|---:|
| ubuntu, dated by archive (kernel) | CVE-2026-64362 | ubuntu:24.04 | linux | 6.8.0-147.147 | USN-8917-1 | 2026-10-12 | USN date | 2026-10-13 | 1 |
| ubuntu, dated by archive (kernel) | CVE-2026-98275 | ubuntu:22.04 | linux | 5.15.0-202.212 | USN-8961-1 | 2026-10-28 | USN date | 2026-11-03 | 6 |
| ubuntu, dated by archive (kernel) | CVE-2026-68225 | ubuntu:26.04 | linux | 7.0.0-38.38 | USN-8887-1 | 2026-10-01 | USN date | 2026-10-06 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2025-37912 | ubuntu:22.04 | linux | 5.15.0-144.157 | USN-7654-1 | 2025-07-16 | USN date | 2025-07-18 | 2 |
| ubuntu, dated by archive (kernel) | CVE-2026-23078 | ubuntu:22.04 | linux | 5.15.0-176.186 | USN-8180-1 | 2026-04-15 | USN date | 2026-04-16 | 1 |
| ubuntu, dated by archive (kernel) | CVE-2026-46294 | ubuntu:22.04 | linux | 5.15.0-186.196 | USN-8575-1 | 2026-07-16 | USN date | 2026-07-21 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2026-52958 | ubuntu:26.04 | linux | 7.0.0-28.28 | USN-8566-1 | 2026-07-16 | USN date | 2026-07-20 | 4 |
| ubuntu, dated by archive (kernel) | CVE-2025-38721 | ubuntu:22.04 | linux | 5.15.0-163.173 | USN-7909-1 | 2025-12-02 | USN date | 2025-12-04 | 2 |
| ubuntu, dated by archive (kernel) | CVE-2026-98542 | ubuntu:26.04 | linux | 7.0.0-42.42 | USN-8959-1 | 2026-10-28 | USN date | 2026-11-03 | 6 |
| ubuntu, dated by archive (kernel) | CVE-2025-21690 | ubuntu:24.04 | linux | 6.8.0-62.65 | USN-7595-1 | 2025-06-19 | USN date | 2025-06-24 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2024-56778 | ubuntu:22.04 | linux | 5.15.0-135.146 | USN-7387-1 | 2025-03-24 | USN date | 2025-03-27 | 3 |
| ubuntu, dated by archive (kernel) | CVE-2026-43289 | ubuntu:22.04 | linux | 5.15.0-186.196 | USN-8575-1 | 2026-07-16 | USN date | 2026-07-21 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2026-80621 | ubuntu:26.04 | linux | 7.0.0-38.38 | USN-8887-1 | 2026-10-01 | USN date | 2026-10-06 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2026-74328 | ubuntu:26.04 | linux | 7.0.0-38.38 | USN-8887-1 | 2026-10-01 | USN date | 2026-10-06 | 5 |
| ubuntu, dated by archive (kernel) | CVE-2025-71116 | ubuntu:22.04 | linux | 5.15.0-173.183 | USN-8096-1 | 2026-03-13 | USN date | 2026-03-16 | 3 |
| ubuntu, dated by archive (exploited) | CVE-2026-31431 | ubuntu:22.04 | linux-oracle | 5.15.0-1105.111 | USN-8279-1 | 2026-05-14 | USN date | 2026-05-19 | 5 |
| ubuntu, dated by archive (exploited) | CVE-2024-50302 | ubuntu:22.04 | linux-ibm | 5.15.0-1070.73 | USN-7289-3 | 2025-02-19 | USN date | 2025-02-25 | 6 |
| ubuntu, dated by archive (exploited) | CVE-2026-46300 | ubuntu:24.04 | linux-nvidia-6.17 | 6.17.0-1021.21 | USN-8371-1 | 2026-05-28 | USN date | 2026-06-02 | 5 |
| ubuntu, dated by archive (exploited) | CVE-2024-1086 | ubuntu:22.04 | linux-oem-6.5 | 6.5.0-1018.19 | USN-6707-1 | 2024-03-19 | USN date | 2024-03-20 | 1 |
| ubuntu, dated by archive (exploited) | CVE-2024-53104 | ubuntu:22.04 | linux-oracle-6.8 | 6.8.0-1021.22~22.04.1 | USN-7325-1 | 2025-03-04 | USN date | 2025-03-05 | 1 |
| ubuntu, dated by archive (exploited) | CVE-2025-39964 | ubuntu:22.04 | linux-xilinx-zynqmp | 5.15.0-1062.66 | USN-7928-1 | 2025-12-10 | USN date | 2025-12-11 | 1 |
| ubuntu, dated by archive (exploited) | CVE-2024-1086 | ubuntu:22.04 | linux-starfive-6.5 | 6.5.0-1010.11~22.04.1 | USN-6707-1 | 2024-03-18 | USN date | 2024-03-20 | 2 |
| ubuntu, dated by archive (exploited) | CVE-2026-31431 | ubuntu:24.04 | linux-azure-6.17 | 6.17.0-1015.15~24.04.1 | USN-8310-1 | 2026-05-21 | USN date | 2026-05-26 | 5 |
| ubuntu, dated by archive (exploited) | CVE-2024-1086 | ubuntu:22.04 | linux-gcp-6.5 | 6.5.0-1016.16~22.04.1 | USN-6707-1 | 2024-03-18 | USN date | 2024-03-20 | 2 |
| ubuntu, dated by archive (exploited) | CVE-2025-39964 | ubuntu:22.04 | linux-oracle-6.8 | 6.8.0-1041.42~22.04.1 | USN-7931-1 | 2025-12-11 | USN date | 2025-12-15 | 4 |
| ubuntu, dated by archive (exploited) | CVE-2024-1086 | ubuntu:22.04 | linux-azure-6.5 | 6.5.0-1017.17~22.04.1 | USN-6707-4 | 2024-03-27 | USN date | 2024-03-28 | 1 |
| ubuntu, dated by archive (exploited) | CVE-2024-53150 | ubuntu:22.04 | linux-gkeop | 5.15.0-1062.70 | USN-7387-1 | 2025-03-24 | USN date | 2025-03-27 | 3 |
| ubuntu, dated by archive (exploited) | CVE-2024-50302 | ubuntu:24.04 | linux-gcp | 6.8.0-1027.29 | USN-7402-1 | 2025-03-31 | USN date | 2025-04-01 | 1 |
| ubuntu, dated by archive (exploited) | CVE-2026-46300 | ubuntu:24.04 | linux-hwe-6.17 | 6.17.0-35.35~24.04.1 | USN-8371-1 | 2026-05-28 | USN date | 2026-06-02 | 5 |
| ubuntu, dated by archive (exploited) | CVE-2024-53150 | ubuntu:22.04 | linux-oracle | 5.15.0-1077.83 | USN-7387-1 | 2025-03-24 | USN date | 2025-03-27 | 3 |
| ubuntu, dated by USN | CVE-2024-38594 | ubuntu:24.04 | linux | 6.8.0-40.40 | USN-6949-1 | 2024-08-08 | Launchpad publish | 2024-08-08 | 0 |
| ubuntu, dated by USN | CVE-2024-26717 | ubuntu:22.04 | linux | 5.15.0-106.116 | USN-6766-1 | 2024-05-07 | Launchpad publish | 2024-05-07 | 0 |
| ubuntu, dated by USN | CVE-2024-47672 | ubuntu:24.04 | linux | 6.8.0-54.56 | USN-7301-1 | 2025-02-25 | Launchpad publish | 2025-02-25 | 0 |
| ubuntu, dated by USN | CVE-2024-50302 | ubuntu:22.04 | linux-azure-6.8 | 6.8.0-1026.31~22.04.1 | USN-7402-4 | 2025-04-07 | Launchpad publish | 2025-04-07 | 0 |
| ubuntu, dated by USN | CVE-2024-38616 | ubuntu:24.04 | linux | 6.8.0-40.40 | USN-6949-1 | 2024-08-08 | Launchpad publish | 2024-08-08 | 0 |
| ubuntu, dated by USN | CVE-2024-49905 | ubuntu:24.04 | linux | 6.8.0-54.56 | USN-7301-1 | 2025-02-25 | Launchpad publish | 2025-02-25 | 0 |
| ubuntu, dated by USN | CVE-2024-27395 | ubuntu:22.04 | linux | 5.15.0-116.126 | USN-6898-1 | 2024-07-15 | Launchpad publish | 2024-07-15 | 0 |
| ubuntu, dated by USN | CVE-2024-26676 | ubuntu:22.04 | linux | 5.15.0-106.116 | USN-6766-1 | 2024-05-07 | Launchpad publish | 2024-05-07 | 0 |
| ubuntu, dated by USN | CVE-2024-47687 | ubuntu:24.04 | linux | 6.8.0-54.56 | USN-7301-1 | 2025-02-25 | Launchpad publish | 2025-02-25 | 0 |
| ubuntu, dated by USN | CVE-2024-49851 | ubuntu:24.04 | linux | 6.8.0-54.56 | USN-7301-1 | 2025-02-25 | Launchpad publish | 2025-02-25 | 0 |
| ubuntu, dated by USN | CVE-2024-35785 | ubuntu:22.04 | linux | 5.15.0-116.126 | USN-6898-1 | 2024-07-15 | Launchpad publish | 2024-07-15 | 0 |
| ubuntu, dated by USN | CVE-2024-35991 | ubuntu:24.04 | linux | 6.8.0-40.40 | USN-6949-1 | 2024-08-08 | Launchpad publish | 2024-08-08 | 0 |
| ubuntu, dated by USN | CVE-2024-26664 | ubuntu:22.04 | linux | 5.15.0-106.116 | USN-6766-1 | 2024-05-07 | Launchpad publish | 2024-05-07 | 0 |
| ubuntu, dated by USN | CVE-2024-38601 | ubuntu:24.04 | linux | 6.8.0-40.40 | USN-6949-1 | 2024-08-08 | Launchpad publish | 2024-08-08 | 0 |
| ubuntu, dated by USN | CVE-2024-49947 | ubuntu:24.04 | linux | 6.8.0-54.56 | USN-7301-1 | 2025-02-25 | Launchpad publish | 2025-02-25 | 0 |
| debian, dated by DSA | CVE-2024-39487 | debian:12 | linux | 6.1.99-1 | DSA-5731-1 | 2024-07-16 | snapshot first seen | 2024-07-16 | 0 |
| debian, dated by DSA | CVE-2025-40043 | debian:12 | linux | 6.1.158-1 | DSA-6053-1 | 2025-11-11 | snapshot first seen | 2025-11-11 | 0 |
| debian, dated by DSA | CVE-2024-38619 | debian:12 | linux | 6.1.99-1 | DSA-5731-1 | 2024-07-16 | snapshot first seen | 2024-07-16 | 0 |
| debian, dated by DSA | CVE-2025-68787 | debian:12 | linux | 6.1.162-1 | DSA-6127-1 | 2026-02-09 | snapshot first seen | 2026-02-09 | 0 |
| debian, dated by DSA | CVE-2024-50264 | debian:12 | linux | 6.1.119-1 | DSA-5818-1 | 2024-11-24 | snapshot first seen | 2024-11-24 | 0 |
| debian, dated by DSA | CVE-2025-39686 | debian:12 | linux | 6.1.153-1 | DSA-6009-1 | 2025-09-22 | snapshot first seen | 2025-09-22 | 0 |
| debian, dated by DSA | CVE-2026-23038 | debian:12 | linux | 6.1.162-1 | DSA-6127-1 | 2026-02-09 | snapshot first seen | 2026-02-09 | 0 |
| debian, dated by DSA | CVE-2025-39847 | debian:12 | linux | 6.1.153-1 | DSA-6009-1 | 2025-09-22 | snapshot first seen | 2025-09-22 | 0 |
| debian, dated by DSA | CVE-2025-38346 | debian:12 | linux | 6.1.147-1 | DSA-5973-1 | 2025-08-12 | snapshot first seen | 2025-08-12 | 0 |
| debian, dated by DSA | CVE-2025-40300 | debian:13 | linux | 6.12.48-1 | DSA-6008-1 | 2025-09-22 | snapshot first seen | 2025-09-22 | 0 |
| debian, dated by DSA | CVE-2025-22054 | debian:12 | linux | 6.1.135-1 | DSA-5907-1 | 2025-04-27 | snapshot first seen | 2025-04-27 | 0 |
| debian, dated by DSA | CVE-2025-38487 | debian:12 | linux | 6.1.147-1 | DSA-5973-1 | 2025-08-12 | snapshot first seen | 2025-08-12 | 0 |
| debian, dated by DSA | CVE-2025-6558 | debian:12 | webkit2gtk | 2.48.5-1~deb12u1 | DSA-5978-1 | 2025-08-18 | snapshot first seen | 2025-08-18 | 0 |
| debian, dated by DSA | CVE-2026-23237 | debian:13 | linux | 6.12.74-2 | DSA-6162-1 | 2026-03-12 | snapshot first seen | 2026-03-12 | 0 |
| debian, dated by DSA | CVE-2025-38456 | debian:12 | linux | 6.1.147-1 | DSA-5973-1 | 2025-08-12 | snapshot first seen | 2025-08-12 | 0 |
| debian, dated by security upload | CVE-2025-24813 | debian:12 | tomcat10 | 10.1.34-0+deb12u2 | DSA-5893-1 | 2025-04-04 | DSA date | 2025-04-05 | 1 |
| rhel, dated by Red Hat API | CVE-2023-0386 | rhel:8 | kernel-rt | 0:4.18.0-425.19.2.rt7.230.el8_7 | RHSA-2023:1584 | 2023-04-04 | CSAF initial release | 2023-04-04 | 0 |
| rhel, dated by Red Hat API | CVE-2022-0847 | rhel:8 | kernel-rt | 0:4.18.0-348.20.1.rt7.150.el8_5 | RHSA-2022:0819 | 2022-03-10 | CSAF initial release | 2022-03-10 | 0 |
| rhel, dated by Red Hat API | CVE-2025-6558 | rhel:9 | webkit2gtk3 | 0:2.48.5-1.el9_6 | RHSA-2025:13782 | 2025-08-13 | CSAF initial release | 2025-08-13 | 0 |
| rhel, dated by Red Hat API | CVE-2021-1870 | rhel:8 | webkit2gtk3 | 0:2.32.3-2.el8 | RHSA-2021:4381 | 2021-11-09 | CSAF initial release | 2021-11-09 | 0 |
| rhel, dated by Red Hat API | CVE-2023-4911 | rhel:9 | glibc | 0:2.34-60.el9_2.7 | RHSA-2023:5453 | 2023-10-05 | CSAF initial release | 2023-10-05 | 0 |
| rhel, dated by Red Hat API | CVE-2025-39964 | rhel:9 | kernel | 0:5.14.0-687.50.1.el9_8 | RHSA-2026:70459 | 2026-09-23 | CSAF initial release | 2026-09-23 | 0 |
| rhel, dated by Red Hat API | CVE-2022-0847 | rhel:8 | kernel | 0:4.18.0-348.20.1.el8_5 | RHSA-2022:0825 | 2022-03-10 | CSAF initial release | 2022-03-10 | 0 |
| rhel, dated by Red Hat API | CVE-2019-17026 | rhel:8 | firefox | 0:68.4.1-1.el8_1 | RHSA-2020:0111 | 2020-01-14 | CSAF initial release | 2020-01-14 | 0 |
| rhel, dated by Red Hat API | CVE-2022-2586 | rhel:9 | kernel | 0:5.14.0-162.6.1.el9_1 | RHSA-2022:8267 | 2022-11-15 | CSAF initial release | 2022-11-15 | 0 |
| rhel, dated by Red Hat API | CVE-2025-6558 | rhel:8 | webkit2gtk3 | 0:2.48.5-1.el8_10 | RHSA-2025:13780 | 2025-08-13 | CSAF initial release | 2025-08-13 | 0 |
| rhel, dated by Red Hat API | CVE-2025-31277 | rhel:8 | webkit2gtk3 | 0:2.50.0-1.el8_10 | RHSA-2025:17802 | 2025-10-13 | CSAF initial release | 2025-10-13 | 0 |
| rhel, dated by Red Hat API | CVE-2023-44487 | rhel:8 | go-toolset:rhel8 | 8080020231013004859.6b4b45d8 | RHSA-2023:5721 | 2023-10-16 | CSAF initial release | 2023-10-16 | 0 |
| rhel, dated by Red Hat API | CVE-2024-50302 | rhel:9 | kernel | 0:5.14.0-503.31.1.el9_5 | RHSA-2025:2627 | 2025-03-11 | CSAF initial release | 2025-03-11 | 0 |
| rhel, dated by Red Hat API | CVE-2024-53150 | rhel:8 | kernel | 0:4.18.0-553.50.1.el8_10 | RHSA-2025:3893 | 2025-04-15 | CSAF initial release | 2025-04-15 | 0 |
| rhel, dated by Red Hat API | CVE-2023-0266 | rhel:8 | kernel | 0:4.18.0-425.19.2.el8_7 | RHSA-2023:1566 | 2023-04-04 | CSAF initial release | 2023-04-04 | 0 |
