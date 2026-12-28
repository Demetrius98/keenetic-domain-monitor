"""Measure executable lines of production Rust using rustup's llvm-tools-preview."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
out = root / "target/coverage"
sources = sorted((root / "src").rglob("*.rs"))


def report(data):
    # All #[cfg(test)] modules and main.rs's standalone test are at EOF.
    # Include each line only once even if compiled into multiple executables.
    coverage = {}
    for line in data.splitlines():
        if line.startswith("SF:"):
            path = Path(line[3:]).resolve()
            lines = path.read_text().splitlines()
            stop = next((i for i, s in enumerate(lines, 1)
                         if s in ("#[cfg(test)]", "#[test]")), len(lines) + 1)
            part = coverage.setdefault(path, {})
        elif line.startswith("DA:"):
            n, hits = map(int, line[3:].split(",")[:2])
            if n < stop:
                part[n] = part.get(n, False) or hits > 0
    if set(coverage) != set(sources) or not all(coverage.values()):
        raise RuntimeError("LLVM source list does not match src/")
    total = hit = 0
    for path, part in sorted(coverage.items()):
        covered = sum(part.values())
        print(f"{str(path.relative_to(root)):26} {covered:4}/{len(part):4}   {100 * covered / len(part):5.1f}%")
        total += len(part)
        hit += covered
    print(f"{'Rust src/':26} {hit:4}/{total:4}   {100 * hit / total:5.1f}%")
    return coverage


def measure(api):
    host = next(line[6:] for line in subprocess.check_output(
        ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    tools = Path(sysroot) / "lib/rustlib" / host / "bin"
    if not (tools / "llvm-cov").exists():
        sys.exit("Install the matching tools with rustup component add llvm-tools-preview")
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, RUSTFLAGS="-C instrument-coverage", CARGO_TARGET_DIR=str(out))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    # Build scripts may also be instrumented. Keep their profiles out of the report.
    with tempfile.TemporaryDirectory(dir=out) as folder:
        scratch = Path(folder)
        env["LLVM_PROFILE_FILE"] = str(scratch / "%p-%m.profraw")
        logs = subprocess.check_output(
            ["cargo", "test", "--locked", "--bins", "--no-run", "--message-format=json"],
            env=env, text=True)
        objects = [r["executable"] for r in map(json.loads, logs.splitlines())
                   if r.get("executable") and r["profile"]["test"]]
        if len(objects) != 2:
            raise RuntimeError(f"Expected test executables for the monitor and updater: {objects}")
        profiles = scratch / "profiles"
        profiles.mkdir()
        unit_env = dict(env, LLVM_PROFILE_FILE=str(profiles / "%p-%m.profraw"))
        for binary in objects:
            subprocess.run([binary], check=True, env=unit_env)
        if api:
            # local_api terminates both server processes. Continuous profiling
            # persists their counters even on SIGTERM and requires aligned sections.
            align = hex(os.sysconf("SC_PAGE_SIZE"))
            flags = [f"-Clink-arg=-Wl,-sectalign,__DATA,__llvm_prf_{section},{align}"
                     for section in ("cnts", "bits", "data")]
            subprocess.run(["cargo", "rustc", "--locked", "--bin", "domain-monitor",
                            "--", *flags], env=env, check=True)
            api_env = dict(env, LLVM_PROFILE_FILE=str(profiles / "%p-%m%c.profraw"))
            test = subprocess.run([sys.executable, "tests/local_api.py"], env=api_env,
                                  stderr=subprocess.PIPE, text=True)
            sys.stderr.write(test.stderr)
            test.check_returncode()
            if "LLVM Profile Error" in test.stderr:
                raise RuntimeError("The API coverage profile is incomplete")
            objects.append(str(out / "debug/domain-monitor"))
        merged = scratch / "combined.profdata"
        subprocess.run([tools / "llvm-profdata", "merge", "-sparse", *profiles.glob("*.profraw"),
                        "-o", merged], check=True)
        cmd = [tools / "llvm-cov", "export", "-format=lcov", "-instr-profile", merged, objects[0]]
        for obj in objects[1:]:
            cmd.extend(["-object", obj])
        data = subprocess.check_output([*cmd, "-sources", *sources], text=True)
        lines = report(data)
        if api:
            # SIGTERM without working continuous profiles can silently lose
            # both API server runs, leaving only the startup and unit tests.
            web = root / "src/web.rs"
            api_start = next(n for n, line in enumerate(web.read_text().splitlines(), 1)
                             if line.startswith("async fn api("))
            if not any(hit for n, hit in lines[web].items() if n >= api_start):
                raise RuntimeError("API requests did not produce coverage counters")
        (out / "src.lcov").write_text("".join(
            f"SF:{path.relative_to(root)}\n" +
            "".join(f"DA:{n},{int(hit)}\n" for n, hit in sorted(part.items())) +
            f"LF:{len(part)}\nLH:{sum(part.values())}\nend_of_record\n"
            for path, part in sorted(lines.items())))


if __name__ == "__main__":
    os.chdir(root)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", action="store_true", help="Include local_api.py on macOS")
    args = parser.parse_args()
    if args.api and sys.platform != "darwin":
        parser.error("--api currently supports macOS only")
    measure(args.api)
