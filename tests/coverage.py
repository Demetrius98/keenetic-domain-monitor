"""Measure executable lines of production Rust using rustup's llvm-tools-preview."""
import argparse
import json
import os
import re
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


# Named decisions, never hand-maintained line ranges. A rename or missing
# instrumented function must fail the check until reviewed.
CRITICAL = {
    "db.rs": ("result", "availability_at", "begin_cleanup"),
    "engine.rs": ("maintain_history", "monitor_connection", "send_batches", "mail_body", "finish"),
    "model.rs": ("active_days", "grace_for", "domain", "public", "active", "every", "https_state", "timing", "expires"),
    "probe.rs": ("diagnose", "response", "run_with"),
    "release.rs": ("version", "verify"),
    "github.rs": ("authenticate", "verify_bytes", "check_digest"),
    "upgrade.rs": ("valid", "automatic", "due", "newer", "choose", "asset"),
    "bin/dm-updater.rs": ("apply", "recover", "ready", "backup", "restore"),
    "web.rs": ("valid", "prune_attempts", "attempt", "token", "allowed"),
}


def function_lines(path, name, measured):
    # Rustfmt puts a multiline function's closing brace at its declaration indent.
    source = path.read_text().splitlines()
    pattern = re.compile(r"^( *)(?:pub(?:\(crate\))? )?(?:async )?fn " + re.escape(name) + r"\(")
    found = [(i, m[1]) for i, line in enumerate(source, 1) if (m := pattern.match(line))]
    if len(found) != 1:
        raise ValueError(f"{path}: expected one function named {name}")
    start, indent = found[0]
    end = next((i for i in range(start + 1, len(source) + 1)
                if source[i - 1] == indent + "}"), None)
    if not end:
        raise ValueError(f"{path}: no closing brace for {name}")
    hits = {n: hit for n, hit in measured.items() if start <= n <= end}
    if not hits:
        raise ValueError(f"{path}: no coverage for {name}")
    return hits


def check_thresholds(lines, critical=CRITICAL):
    total = sum(len(file) for file in lines.values())
    covered = sum(sum(file.values()) for file in lines.values())
    failures = []
    if not total or 10 * covered < 9 * total:
        failures.append(f"Rust coverage below 90% ({covered}/{total})")
    count = 0
    for filename, names in critical.items():
        path = root / "src" / filename
        if path not in lines:
            raise ValueError(f"Missing coverage for {filename}")
        for name in names:
            hits = function_lines(path, name, lines[path])
            missed = [n for n, hit in hits.items() if not hit]
            if missed:
                failures.append(f"{filename}::{name} uncovered lines {missed}")
            count += 1
    if failures:
        raise ValueError("\n".join(failures))
    return count


def export(tools, binary, profiles):
    merged = profiles / "merged.profdata"
    raw = list(profiles.glob("*.profraw"))
    if not raw:
        raise RuntimeError(f"No profiles for {binary}")
    subprocess.run([tools / "llvm-profdata", "merge", "-sparse", *raw,
                    "-o", merged], check=True)
    return subprocess.check_output(
        [tools / "llvm-cov", "export", "-format=lcov", "-instr-profile", merged,
         binary, "-sources", *sources], text=True)


def measure(api, check=False):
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
        # Keep distinct builds separate: cfg(test) can change LLVM function hashes.
        reports = []
        for i, binary in enumerate(objects):
            profiles = scratch / str(i)
            profiles.mkdir()
            unit_env = dict(env, LLVM_PROFILE_FILE=str(profiles / "%p-%m.profraw"))
            subprocess.run([binary], check=True, env=unit_env)
            reports.append(export(tools, binary, profiles))
        if api:
            # local_api terminates both server processes. Continuous profiling
            # persists their counters even on SIGTERM and requires aligned sections.
            align = hex(os.sysconf("SC_PAGE_SIZE"))
            flags = [f"-Clink-arg=-Wl,-sectalign,__DATA,__llvm_prf_{section},{align}"
                     for section in ("cnts", "bits", "data")]
            subprocess.run(["cargo", "rustc", "--locked", "--bin", "domain-monitor",
                            "--", *flags], env=env, check=True)
            profiles = scratch / "api"
            profiles.mkdir()
            api_env = dict(env, LLVM_PROFILE_FILE=str(profiles / "%p-%m%c.profraw"))
            test = subprocess.run([sys.executable, "tests/local_api.py"], env=api_env,
                                  stderr=subprocess.PIPE, text=True)
            sys.stderr.write(test.stderr)
            test.check_returncode()
            if "LLVM Profile Error" in test.stderr:
                raise RuntimeError("The API coverage profile is incomplete")
            api_report = export(tools, out / "debug/domain-monitor", profiles)
            # Check this particular executable, independently of the unit tests.
            web = root / "src/web.rs"
            api_data = {}
            for line in api_report.splitlines():
                if line.startswith("SF:"):
                    current = Path(line[3:]).resolve()
                elif line.startswith("DA:") and current == web:
                    n, hits = map(int, line[3:].split(",")[:2])
                    api_data[n] = hits > 0
            if not any(function_lines(web, "api", api_data).values()):
                raise RuntimeError("API requests did not produce coverage counters")
            reports.append(api_report)
        lines = report("\n".join(reports))
        (out / "src.lcov").write_text("".join(
            f"SF:{path.relative_to(root)}\n" +
            "".join(f"DA:{n},{int(hit)}\n" for n, hit in sorted(part.items())) +
            f"LF:{len(part)}\nLH:{sum(part.values())}\nend_of_record\n"
            for path, part in sorted(lines.items())))
        if check:
            count = check_thresholds(lines)
            print(f"Critical decisions: {count} functions at 100% line coverage")


if __name__ == "__main__":
    os.chdir(root)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", action="store_true", help="Include local_api.py on macOS")
    parser.add_argument("--check", action="store_true", help="Enforce overall and critical thresholds")
    args = parser.parse_args()
    if args.check and not args.api:
        parser.error("--check requires --api")
    if args.api and sys.platform != "darwin":
        parser.error("--api currently supports macOS only")
    measure(args.api, args.check)
