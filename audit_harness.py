#!/usr/bin/env python3
"""Automated multi-vector security audit harness.
This script orchestrates cloning, analysis, fuzzing, timing probes and reporting
for a monitored AuthMeReloaded fork.
The implementation assumes required third party tools are installed and in $PATH.
"""
import argparse
import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

REPO_URL = os.environ.get("AUTHME_FORK", "https://example.com/your/AuthMeReloaded.git")
MIRROR_DIR = Path("mirror.git")
LOG_DIR = Path("audit_logs")
REPORT_FILE = LOG_DIR / "report.json"
CHECK_INTERVAL = 3600  # seconds
REQUIRED_TOOLS = [
    "git",
    "semgrep",
    "jpf",
    "spin",
    "openjml",
    "jazzer",
    "diffuzz",
    "python3",
    "mvn",
    "syft",
    "frida",
    "codeql",
]


def run(cmd, cwd=None, check=False):
    """Run a shell command and return (rc, stdout, stderr)."""
    logging.debug("Running %s", " ".join(cmd))
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    out, err = proc.communicate()
    if check and proc.returncode != 0:
        logging.error("Command failed (%s): %s", proc.returncode, err.strip())
        raise subprocess.CalledProcessError(proc.returncode, cmd, out, err)
    return proc.returncode, out, err


def check_tools():
    missing = [tool for tool in REQUIRED_TOOLS if shutil.which(tool) is None]
    if missing:
        logging.warning("Missing tools: %s", ", ".join(missing))


def ensure_mirror():
    if MIRROR_DIR.exists():
        run(["git", "-C", str(MIRROR_DIR), "fetch", "--all"], check=True)
    else:
        run(["git", "clone", "--mirror", REPO_URL, str(MIRROR_DIR)], check=True)


def list_new_commits(last_commit):
    rc, out, _ = run(["git", "-C", str(MIRROR_DIR), "rev-list", f"{last_commit}..HEAD"], check=True)
    return [c for c in out.splitlines() if c]


def semgrep_scan(target_dir):
    run(["semgrep", "--quiet", "-c", "auto", target_dir], check=True)


def taint_analysis(target_dir):
    run(["semgrep", "--quiet", "--dataflow", "-c", "p/taint", target_dir], check=True)


def symbolic_exec(target_dir):
    run(["jpf", "+search.class=gov.nasa.jpf.search.DFSearch", "jpf-config.jpf"], cwd=target_dir, check=True)


def model_check():
    for promela in Path("models").glob("*.pml"):
        run(["spin", "-search", str(promela)], check=True)


def formal_verify(target_dir):
    run(["openjml", "-esc", "src/main/java"], cwd=target_dir, check=True)


def fuzz(target_dir):
    run(["jazzer", "--cp", "target/classes", "--autofuzz"], cwd=target_dir, check=True)


def differential_fuzz(target_dir):
    run(["diffuzz", "--targets", "fork.jar,upstream.jar"], cwd=target_dir, check=True)


def timing_attack(target_dir):
    run(["python3", "scripts/timing_probe.py"], cwd=target_dir, check=True)


def cache_probe(target_dir):
    run(["python3", "scripts/flush_reload.py"], cwd=target_dir, check=True)


def sbom(target_dir):
    run(["syft", "packages", "-o", "json", "./"], cwd=target_dir, check=True)


def frida_hooks(target_dir):
    run(["frida", "--runtime=v8", "-f", "java", "-l", "scripts/hook.js", "--no-pause"], cwd=target_dir, check=True)


def gc_attack(target_dir):
    run(["python3", "scripts/gc_probe.py"], cwd=target_dir, check=True)


def double_verification(target_dir):
    semgrep_scan(target_dir)
    run(["codeql", "database", "create", "db", "--language=java"], cwd=target_dir, check=True)
    run(["codeql", "database", "analyze", "db", "codeql/java-security-and-quality.qls"], cwd=target_dir, check=True)


def setup_test_env(target_dir):
    """Compile the project and execute unit tests to prime the sandbox."""
    run(["mvn", "-q", "test"], cwd=target_dir, check=True)


def log_finding(file, func, line, vtype, severity, description, poc):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    data = []
    if REPORT_FILE.exists():
        data = json.loads(REPORT_FILE.read_text())
    entry = {
        "file": file,
        "function": func,
        "line": line,
        "vuln_type": vtype,
        "severity": severity,
        "description": description,
        "poc": poc,
    }
    data.append(entry)
    REPORT_FILE.write_text(json.dumps(data, indent=2))


def pattern_scan(target_dir: Path):
    """Lightweight grep-based checks for common injection sinks."""
    patterns = {
        "command-injection": r"Runtime\.getRuntime\(\)\.exec",
        "sql-concatenation": r'execute(?:Query|Update)\([^\n]*"\s*\+',
    }
    for vtype, regex in patterns.items():
        rc, out, _ = run([
            "rg",
            "-P",
            "-n",
            regex,
            "-g",
            "*.java",
            "--",
            ".",
        ], cwd=target_dir, check=False)
        if rc != 0 or not out:
            continue
        for line in out.strip().splitlines():
            file, lineno, _ = line.split(":", 2)
            description = (
                "use of Runtime.exec without sanitization"
                if vtype == "command-injection"
                else "SQL built via string concatenation"
            )
            log_finding(
                file,
                "n/a",
                int(lineno),
                vtype,
                "medium" if vtype == "sql-concatenation" else "high",
                description,
                line,
            )


def process_new_commits(commits):
    for commit in commits:
        workdir = Path("work")
        if workdir.exists():
            shutil.rmtree(workdir)
        run(["git", "clone", str(MIRROR_DIR), str(workdir)], check=True)
        run(["git", "-C", str(workdir), "checkout", commit], check=True)
        setup_test_env(workdir)
        semgrep_scan(workdir)
        taint_analysis(workdir)
        symbolic_exec(workdir)
        model_check()
        formal_verify(workdir)
        fuzz(workdir)
        differential_fuzz(workdir)
        timing_attack(workdir)
        cache_probe(workdir)
        sbom(workdir)
        frida_hooks(workdir)
        gc_attack(workdir)
        double_verification(workdir)
        pattern_scan(workdir)


def watch():
    ensure_mirror()
    last_commit = run(["git", "-C", str(MIRROR_DIR), "rev-parse", "HEAD"], check=True)[1].strip()
    while True:
        ensure_mirror()
        commits = list_new_commits(last_commit)
        if commits:
            process_new_commits(commits)
            last_commit = commits[0]
        time.sleep(CHECK_INTERVAL)


def main():
    global REPO_URL, CHECK_INTERVAL

    parser = argparse.ArgumentParser(description="Continuous security audit harness")
    parser.add_argument("--repo", default=REPO_URL, help="AuthMeReloaded fork URL")
    parser.add_argument("--interval", type=int, default=CHECK_INTERVAL,
                        help="Poll interval in seconds")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    REPO_URL = args.repo
    CHECK_INTERVAL = args.interval

    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO),
                        format="%(asctime)s [%(levelname)s] %(message)s")
    check_tools()
    watch()

if __name__ == "__main__":
    main()
