"""GitHub Actions workflow security (CI/CD supply chain).

Checks follow public guidance: GitHub Docs "Security hardening for GitHub Actions",
GitHub Security Lab "Keeping your GitHub Actions and workflows secure" (parts 1-4),
and the OpenSSF Scorecard checks Token-Permissions, Pinned-Dependencies and
Dangerous-Workflow.

Input: workflow files (.github/workflows/*.yml) or a directory containing them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .rules import Finding, Rule, Severity, register

GH_HARDENING = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
GHSL = "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/"
GHSL_INJ = "https://securitylab.github.com/resources/github-actions-untrusted-input/"
SCORECARD = "https://github.com/ossf/scorecard/blob/main/docs/checks.md"

register(
    Rule("GHA001", "Untrusted pull request code runs with secrets (pwn request)", Severity.CRITICAL,
         (6,), ("SR-11", "CM-7", "AC-6"),
         "Do not check out the pull request head in pull_request_target or workflow_run jobs; "
         "split into an unprivileged pull_request workflow plus a privileged follow-up that only "
         "consumes artifacts.",
         "A privileged trigger checks out and can execute code from an untrusted fork.",
         "github-actions", (GHSL, SCORECARD)),
    Rule("GHA002", "Script injection from untrusted input", Severity.HIGH, (6,),
         ("SI-10", "SR-11"),
         "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and quote "
         "\"$TITLE\" in the script instead of interpolating it into run:.",
         "Attacker-controlled event fields are interpolated directly into a shell script.",
         "github-actions", (GHSL_INJ,)),
    Rule("GHA003", "Action not pinned to a commit SHA", Severity.MEDIUM, (5,),
         ("SR-3", "SR-11", "SI-7"),
         "Pin third-party actions to a full 40-character commit SHA and let Dependabot or "
         "Renovate update it; tags can be moved by whoever controls the action.",
         "A mutable tag or branch reference lets the action's owner change the code you run.",
         "github-actions", (GH_HARDENING, SCORECARD)),
    Rule("GHA004", "Excessive GITHUB_TOKEN permissions", Severity.MEDIUM, (3,),
         ("AC-6",),
         "Declare permissions: at workflow level with contents: read and grant writes per job "
         "only where needed.",
         "The workflow token has write access it may not need.",
         "github-actions", (GH_HARDENING, SCORECARD)),
    Rule("GHA005", "Self-hosted runner exposed to pull requests", Severity.HIGH, (1, 6),
         ("CM-7", "SC-7"),
         "Use GitHub-hosted or ephemeral, isolated runners for workflows that fork pull "
         "requests can trigger.",
         "Fork pull requests can run code on a persistent self-hosted machine.",
         "github-actions", (GH_HARDENING,)),
    Rule("GHA006", "Remote script piped to a shell", Severity.LOW, (5,),
         ("SI-7", "SR-11"),
         "Download to a file, verify a checksum or signature, then execute.",
         "curl|wget output is executed without integrity verification.",
         "github-actions", (SCORECARD,)),
    Rule("GHA007", "Uses an action compromised in a CISA-tracked supply-chain attack",
         Severity.CRITICAL, (5, 7), ("SR-3", "SR-11", "SI-7", "IR-4"),
         "Remove or replace the action, or pin to a verified safe commit SHA; check runs during the "
         "compromise window and rotate every secret those workflows could read.",
         "The workflow references an action whose releases were hijacked to steal CI/CD secrets.",
         "github-actions", ("https://www.cisa.gov/known-exploited-vulnerabilities-catalog",)),
)

UNTRUSTED = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(issue|pull_request|comment|review|review_comment|discussion|discussion_comment|pages|head_commit|commits|workflow_run)"
    r"[\w.\[\]*]*\.(title|body|message|name|email|label|ref|head_ref|default_branch|head_branch|page_name)"
    r"|github\.head_ref"
    r")\s*\}\}", re.IGNORECASE)
PR_HEAD = re.compile(r"github\.event\.(pull_request\.head\.(sha|ref)|workflow_run\.head_(sha|branch))"
                     r"|github\.head_ref|refs/pull/", re.IGNORECASE)
SHA = re.compile(r"^[0-9a-f]{40}$")
PIPE_SHELL = re.compile(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b")
TRUSTED_OWNERS = ("actions/", "github/")


@dataclass
class Workflow:
    path: str
    data: dict

    @property
    def triggers(self) -> set[str]:
        # PyYAML (YAML 1.1) parses the key `on` as boolean True.
        on = self.data.get("on", self.data.get(True))
        if isinstance(on, str):
            return {on}
        if isinstance(on, list):
            return set(on)
        if isinstance(on, dict):
            return set(on)
        return set()


def load_workflows(paths: list[str]) -> tuple[list[Workflow], list[str]]:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Workflow analysis needs PyYAML: pip install ztlens[yaml]") from exc
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            wf = p / ".github" / "workflows" if (p / ".github").is_dir() else p
            files += sorted(list(wf.glob("*.yml")) + list(wf.glob("*.yaml")))
        else:
            files.append(p)
    out, warnings = [], []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except Exception as exc:
            warnings.append(f"{f}: not valid YAML ({exc.__class__.__name__})")
            continue
        if isinstance(data, dict) and "jobs" in data:
            out.append(Workflow(str(f), data))
    return out, warnings


def _steps(job: dict) -> list[dict]:
    return [s for s in job.get("steps") or [] if isinstance(s, dict)]


def _write_perms(perms: Any) -> list[str]:
    if perms == "write-all":
        return ["write-all"]
    if isinstance(perms, dict):
        return [k for k, v in perms.items() if v == "write"]
    return []


def check_workflow(wf: Workflow, compromised: dict | None = None) -> list[Finding]:
    from .rules import RULES
    from .threatintel import COMPROMISED_ACTIONS
    compromised = {**(compromised or {}), **COMPROMISED_ACTIONS}
    out: list[Finding] = []
    trig = wf.triggers
    privileged = trig & {"pull_request_target", "workflow_run"}
    fork_reachable = trig & {"pull_request", "pull_request_target"}
    jobs = wf.data.get("jobs") or {}

    top = wf.data.get("permissions")
    if top is None and all(isinstance(j, dict) and "permissions" not in j for j in jobs.values()):
        out.append(Finding(RULES["GHA004"], wf.path,
                           "No permissions: block; the token gets the repository default, which "
                           "is read/write on older repositories and organizations",
                           Severity.LOW, ["permissions: (not set)"]))
    elif _write_perms(top):
        sev = Severity.HIGH if top == "write-all" else Severity.MEDIUM
        out.append(Finding(RULES["GHA004"], wf.path,
                           f"Workflow-level token can write: {', '.join(_write_perms(top))}",
                           sev, [f"permissions: {top}"]))

    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        where = f"{wf.path}#{name}"
        runs_on = job.get("runs-on")
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if fork_reachable and any(isinstance(l, str) and "self-hosted" in l for l in labels):
            out.append(Finding(RULES["GHA005"], where,
                               f"Job '{name}' runs on a self-hosted runner and is triggered by "
                               f"{', '.join(sorted(fork_reachable))}", Severity.HIGH,
                               [f"runs-on: {runs_on}"]))
        if job.get("permissions") == "write-all":
            out.append(Finding(RULES["GHA004"], where, f"Job '{name}' uses permissions: write-all",
                               Severity.HIGH, ["permissions: write-all"]))
        uses_job = job.get("uses")
        refs = [uses_job] if isinstance(uses_job, str) else []
        unpinned: list[tuple[str, str]] = []
        for i, step in enumerate(_steps(job)):
            sref = f"{where} step {i + 1}" + (f" ({step['name']})" if step.get("name") else "")
            uses = step.get("uses")
            if isinstance(uses, str):
                refs.append(uses)
                if privileged and uses.split("@")[0] == "actions/checkout":
                    ref = str((step.get("with") or {}).get("ref", ""))
                    if PR_HEAD.search(ref):
                        out.append(Finding(RULES["GHA001"], sref,
                                           f"{', '.join(sorted(privileged))} job checks out "
                                           "the untrusted pull request head", Severity.CRITICAL,
                                           [f"ref: {ref}"]))
            run = step.get("run")
            if isinstance(run, str):
                for m in UNTRUSTED.finditer(run):
                    out.append(Finding(RULES["GHA002"], sref,
                                       f"Untrusted value {m.group(0)} is interpolated into a script",
                                       Severity.HIGH, [m.group(0)]))
                if PIPE_SHELL.search(run):
                    out.append(Finding(RULES["GHA006"], sref,
                                       "Script downloads and pipes code straight into a shell",
                                       Severity.LOW, [PIPE_SHELL.search(run).group(0)]))
            script = (step.get("with") or {}).get("script")
            if isinstance(script, str) and isinstance(uses, str) and "github-script" in uses:
                for m in UNTRUSTED.finditer(script):
                    out.append(Finding(RULES["GHA002"], sref,
                                       f"Untrusted value {m.group(0)} is interpolated into github-script",
                                       Severity.HIGH, [m.group(0)]))
        for ref in refs:
            if ref.startswith("./") or ref.startswith("docker://") or "@" not in ref:
                continue
            action, version = ref.rsplit("@", 1)
            base = "/".join(action.lower().split("/")[:2])
            if base in compromised:
                c = compromised[base]
                pinned = bool(SHA.match(version))
                out.append(Finding(RULES["GHA007"], where,
                                   f"{base} was compromised ({c['cve']}, {c['when']}): {c['what']}",
                                   Severity.HIGH if pinned else Severity.CRITICAL,
                                   [ref, f"KEV: {c['cve']}"] + [f"advisory: {r}" for r in c["refs"]]
                                   + (["pinned to a SHA: verify it predates the compromise"] if pinned else
                                      ["mutable reference: may resolve to a malicious commit"])))
            if not SHA.match(version):
                unpinned.append((action, version))
        if unpinned:
            third = sorted({f"{a}@{v}" for a, v in unpinned if not a.startswith(TRUSTED_OWNERS)})
            first = sorted({f"{a}@{v}" for a, v in unpinned if a.startswith(TRUSTED_OWNERS)})
            n = len(third) + len(first)
            out.append(Finding(RULES["GHA003"], where,
                               f"{n} action reference(s) use mutable tags instead of commit SHAs"
                               + (f", including {len(third)} third-party" if third else ""),
                               Severity.MEDIUM if third else Severity.LOW, third + first))
    return out


def run_gha(workflows: list[Workflow], compromised: dict | None = None) -> list[Finding]:
    findings = [f for wf in workflows for f in check_workflow(wf, compromised)]
    # one pinning finding per action per workflow is enough
    seen, unique = set(), []
    for f in findings:
        key = (f.rule.id, f.principal, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-f.severity.rank, f.rule.id, f.principal))
    return unique
