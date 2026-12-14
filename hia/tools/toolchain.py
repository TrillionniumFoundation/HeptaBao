"""Select the pinned Hepta compiler for the HeptaBao build and test bridge.

Loading never downloads or substitutes a compiler. ``fetch`` explicitly
acquires the immutable commit below. This Python module is infrastructure,
not a HIA implementation of HeptaBao.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HEPTA_REPOSITORY = "https://github.com/TrillionniumFoundation/Hepta.git"
HEPTA_COMMIT = "29ce89eda8ecfaf914f458db23f361bee2314cf7"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CHECKOUT = REPOSITORY_ROOT.parent / "toolchain" / "Hepta"


class ToolchainError(RuntimeError):
    """The selected checkout does not provide the pinned compiler source."""


def _git(path, *arguments, check=True):
    result = subprocess.run(["git", "-C", str(path), *arguments],
                            capture_output=True, text=True, timeout=60, check=False)
    if check and result.returncode:
        raise ToolchainError(f"git {' '.join(arguments[:2])} failed: {result.stderr.strip()}")
    return result


def toolchain_path(path=None):
    selected = path if path is not None else os.environ.get("HEPTABAO_HIA_TOOLCHAIN")
    return Path(selected if selected is not None else DEFAULT_CHECKOUT).expanduser().resolve()


def verify_toolchain(path=None):
    """Check exact commit and source before importing the compiler package."""
    root = toolchain_path(path)
    if not (root / "hepta" / "hia_program_native.py").is_file():
        raise ToolchainError(f"Pinned Hepta checkout is missing at {root}; run "
                             "python -B -m hia.tools.toolchain fetch --path <checkout> first.")
    actual = _git(root, "rev-parse", "HEAD").stdout.strip()
    if actual != HEPTA_COMMIT:
        raise ToolchainError(f"Hepta commit differs: expected {HEPTA_COMMIT}, found {actual}")
    if _git(root, "diff", "--quiet", HEPTA_COMMIT, "--", check=False).returncode:
        raise ToolchainError("Pinned Hepta checkout has modified tracked source")
    untracked = _git(root, "ls-files", "--others", "--", "hepta").stdout.splitlines()
    if any(Path(name).suffix in {".py", ".so", ".pyd", ".pyc", ".pyo"} for name in untracked):
        raise ToolchainError("Pinned Hepta package contains untracked importable files or bytecode")
    if (root / "hepta.py").exists():
        raise ToolchainError("Top-level hepta.py could change package resolution")
    return {"repository": HEPTA_REPOSITORY, "commit": actual, "path": str(root)}


def load_toolchain(path=None):
    """Load a clean pinned checkout and refuse mixed Python module identities."""
    root = Path(verify_toolchain(path)["path"])
    selectors = sorted(name for name, value in os.environ.items()
                       if name.startswith("HEPTA_HIA_") and value)
    if selectors:
        raise ToolchainError("Unexpected native helper selectors: " + ", ".join(selectors))
    expected = root / "hepta"
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta."):
            filename = getattr(module, "__file__", None)
            if filename is not None and not Path(filename).resolve().is_relative_to(expected):
                raise ToolchainError(f"{name} is already loaded from another Hepta checkout")
    sys.dont_write_bytecode = True
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    package = importlib.import_module("hepta")
    if not Path(package.__file__).resolve().is_relative_to(expected):
        raise ToolchainError("Imported Hepta package differs from the selected checkout")
    return root


def fetch_toolchain(path=None):
    """Acquire exactly the pinned commit; never reset an existing directory."""
    destination = toolchain_path(path)
    if destination.exists():
        return verify_toolchain(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".heptabao-hia-fetch-", dir=destination.parent) as staging:
        checkout = Path(staging) / "checkout"
        checkout.mkdir()
        _git(checkout, "init", "--quiet")
        _git(checkout, "remote", "add", "origin", HEPTA_REPOSITORY)
        _git(checkout, "fetch", "--no-tags", "--depth=1", "origin", HEPTA_COMMIT)
        _git(checkout, "checkout", "--quiet", "--detach", HEPTA_COMMIT)
        verify_toolchain(checkout)
        if destination.exists():
            raise ToolchainError("Toolchain destination appeared while fetching")
        checkout.rename(destination)
    return verify_toolchain(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "fetch"))
    parser.add_argument("--path", type=Path)
    args = parser.parse_args(argv)
    try:
        result = fetch_toolchain(args.path) if args.action == "fetch" else verify_toolchain(args.path)
    except (OSError, subprocess.SubprocessError, ToolchainError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
