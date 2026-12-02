#!/usr/bin/env python3
"""Two clean local builds for ADR-009. This does NOT prove operator independence.

Requires Python >=3.12, Git, and Go with the pinned toolchain available. No keys,
wallets, repository writes, cloud builders, registry uploads, or execution of the
built CLI are performed. Run only for source you have reviewed and trust to build.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

TOOLCHAIN = "go1.26.10"
DEPENDENCY = "github.com/cosmos/btcutil@v1.0.5"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, *, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-repo", type=Path, required=True)
    parser.add_argument("--commit", required=True, help="exact full reviewed CLI commit")
    parser.add_argument("--output", type=Path, required=True, help="new empty experiment directory")
    a = parser.parse_args()
    repo, out = a.cli_repo.resolve(), a.output.resolve()
    commit = run(["git", "rev-parse", a.commit + "^{commit}"], cwd=repo)
    if commit != a.commit or len(commit) != 40:
        parser.error("--commit must be the exact full commit SHA")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    archive = out / "cli-source.tar"
    subprocess.run(["git", "archive", "--format=tar", "--output=" + str(archive), commit], cwd=repo, check=True)
    # Explicit build environment. Disable workspace, persisted Go settings and
    # cross-platform instruction selection inherited from the invoking shell.
    common = os.environ.copy()
    common.update(GOTOOLCHAIN=TOOLCHAIN, GOENV="off", GOWORK="off", GOFLAGS="", CGO_ENABLED="0",
                  GOOS="linux", GOARCH="amd64", GOAMD64="v1", GOEXPERIMENT="", TZ="UTC")
    results = []
    for label in ("a", "b"):
        work = out / ("builder-" + label)
        source = work / "source"
        source.mkdir(parents=True)
        with tarfile.open(archive) as tf:
            tf.extractall(source, filter="data")
        env = common | {"GOCACHE": str(work / "build-cache")}
        # Fresh source and build cache, shared verified module cache/toolchain.
        # Separate administrative control is intentionally not claimed here.
        run(["go", "mod", "download"], cwd=source, env=env)
        run(["go", "mod", "verify"], cwd=source, env=env)
        modules = run(["go", "list", "-mod=readonly", "-m", "-json", "all"], cwd=source, env=env)
        decoder, remaining, module_list = json.JSONDecoder(), modules, []
        while remaining.strip():
            item, end = decoder.raw_decode(remaining.lstrip())
            remaining = remaining.lstrip()[end:]
            if item.get("Replace"):
                raise RuntimeError("pilot refuses replaced dependencies")
            module_list.append({k: item[k] for k in ("Path", "Version", "Sum", "GoModSum", "Main") if k in item})
        graph = json.dumps(module_list, sort_keys=True, separators=(",", ":")) + "\n"
        (work / "modules.json").write_text(graph)
        build = work / "upside-linux-amd64"
        run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(build), "./cmd/upside"], cwd=source, env=env)
        version = run(["go", "version"], cwd=source, env=env)
        if not version.startswith("go version " + TOOLCHAIN + " "):
            raise RuntimeError("unexpected Go toolchain: " + version)
        dep = json.loads(run(["go", "mod", "download", "-json", DEPENDENCY], cwd=source, env=env))
        if not any(m.get("Path") == dep["Path"] and m.get("Version") == dep["Version"] and m.get("Sum") == dep["Sum"] for m in module_list):
            raise RuntimeError("selected dependency not in CLI module graph")
        imports = run(["go", "list", "-mod=readonly", "-deps", "./cmd/upside"], cwd=source, env=env).splitlines()
        if "github.com/cosmos/btcutil/bech32" not in imports:
            raise RuntimeError("selected dependency not linked into CLI")
        dep_zip = work / "btcutil-v1.0.5.zip"
        shutil.copyfile(dep["Zip"], dep_zip)
        tool_dir = Path(run(["go", "env", "GOTOOLDIR"], cwd=source, env=env))
        results.append({"builder": label, "cli_sha256": sha(build), "cli_length": build.stat().st_size,
                        "dependency_sha256": sha(dep_zip), "dependency_length": dep_zip.stat().st_size,
                        "dependency_module_sum": dep["Sum"], "dependency_commit": dep["Origin"]["Hash"],
                        "module_graph_sha256": hashlib.sha256(graph.encode()).hexdigest(),
                        "go_mod_sha256": sha(source / "go.mod"), "go_sum_sha256": sha(source / "go.sum"),
                        "compiler_sha256": sha(tool_dir / "compile"), "linker_sha256": sha(tool_dir / "link"),
                        "go_version": version})
    comparable = lambda r: {k: v for k, v in r.items() if k != "builder"}
    if comparable(results[0]) != comparable(results[1]):
        raise RuntimeError("build/input mismatch; no candidate authorized")
    report = {"schema": "upside-local-build-experiment/1", "cli_repository": "0xUp5ide/upside-cli",
              "cli_commit": commit, "platform": "linux-amd64", "toolchain": TOOLCHAIN,
              "recipe_sha256": sha(Path(__file__)), "source_archive_sha256": sha(archive),
              "independent_administration": False, "production_authorized": False,
              "dependency": DEPENDENCY, "builds": results}
    (out / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
