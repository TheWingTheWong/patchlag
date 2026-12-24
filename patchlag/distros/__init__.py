"""The distros patchlag follows, one module each.

To add one, add a file here; CONTRIBUTING.md has the details. A module defines

  NAME, LABEL   "debian", "Debian"
  KERNEL        source package name of its main kernel
  RELEASES      list of model.Release (date, chart colour)
  FILES         {file name: URL} to download into the raw directory, often {}
  read(ctx)     -> (status, advisories, archive), given a context.Context:

    status      {(cve, release key, package): {"status": "fixed" or "open",
                 "fixed_version": str, "state": the tracker's own word, optional}}
                CVEs that do not affect the release are left out.
    advisories  {(cve, release key, package): [(date, advisory id, fixed version)]}, oldest first
    archive     {(package, version): (date, kind) or None}, the day that version reached the
                archive users pull from. Kind "point-release" marks a date that is too early.

build() takes the earlier of the advisory and the archive date as the fix date.
"""

from __future__ import annotations

import dataclasses
import importlib
import pkgutil

from .. import fetch

# These come first, in this order, on the site and in build(): rhel needs what
# debian and ubuntu found. Any other module here follows alphabetically.
_FIRST = ["debian", "ubuntu", "rhel", "fedora"]
_found = {m.name for m in pkgutil.iter_modules(__path__)}

ADAPTERS = [importlib.import_module(f"{__name__}.{n}") for n in _FIRST + sorted(_found - set(_FIRST))]
RELEASES = [dataclasses.replace(r, name=a.LABEL) for a in ADAPTERS for r in a.RELEASES]
RELEASE_BY_KEY = {r.key: r for r in RELEASES}
KERNEL_PACKAGES = {a.NAME: a.KERNEL for a in ADAPTERS}

for _a in ADAPTERS:
    fetch.SOURCES.update(_a.FILES)  # so that fetch_all() downloads and refreshes them
