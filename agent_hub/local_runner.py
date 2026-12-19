"""One-shot local model helper (`agent-hub local exec`) with worktree confinement.

Round 3 (Claude Code, 2026-12-17):
- Confined to a worktree inside `cfg.effective_work_dir` (`~/Services/agent-hub/work/<task>`).
- Talks to the local model through the gpu-gate relay (127.0.0.1:18181): the gate refuses with 503
  while another model task holds the GPU. No gpu-busy.d reservation is created: a reservation makes
  the gate unload the very model this job needs.
- One local job at a time: a private flock under the hub state dir, with a bounded wait.
- Codex runs in its own process group; on timeout the whole group is killed.
- `git diff` runs with every config-driven execution path disabled (fsmonitor, hooks, external diff,
  textconv, pager, global/system config) and new untracked files are listed too.
- Codex `workspace-write` still lets the model READ the whole disk: never point it at secrets.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import time
from typing import Callable
import uuid

from .config import HubConfig, local_codex_argv, validate_local_worktree
from .tmux_backend import BusError, TmuxBackend

SAFE_GIT = [
    "git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "diff.external=",
    "-c", "core.pager=cat", "--no-pager",
]


@contextmanager
def local_job_lock(lock_path: Path, wait_s: float):
    """Exclusive lock (one local job at a time); gives up after wait_s seconds."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(lock_path, "a+", encoding="utf-8")
    deadline = time.monotonic() + max(0.0, wait_s)
    try:
        while True:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BusError(f"another local job is running (waited {wait_s:.0f}s)")
                time.sleep(2.0)
        yield
    finally:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def _run_group(argv: list[str], *, cwd: str, timeout: int) -> subprocess.CompletedProcess:
    """Run argv in a new process group; on timeout kill the whole group."""
    proc = subprocess.Popen(
        argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        raise BusError(f"local exec timed out after {timeout}s") from exc
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def _git_env() -> dict:
    env = dict(os.environ)
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                "GIT_PAGER": "cat", "GIT_EXTERNAL_DIFF": ""})
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return env


def run_local_exec(
    cfg: HubConfig,
    *,
    worktree: str,
    task_file: str,
    timeout: int = 900,
    notify_session: str | None = None,
    backend: TmuxBackend | None = None,
    runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    """Execute one bounded local coding task inside an isolated worktree."""
    cfg.ensure_dirs()
    wt = validate_local_worktree(worktree, cfg.effective_work_dir)
    tf = Path(task_file).expanduser().resolve()
    if not tf.is_file():
        raise BusError(f"task file does not exist: {tf}")
    prompt = tf.read_text(encoding="utf-8").strip()
    if not prompt:
        raise BusError("task file is empty")

    job_id = f"local-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    argv = local_codex_argv(exec_mode=True, base_url=cfg.omlx_url, model=cfg.omlx_model) + ["-C", wt, prompt]
    t = max(10, int(timeout))

    t0 = time.time()
    with local_job_lock(cfg.local_lock_path, cfg.local_lock_wait_s):
        if runner is not None:
            proc = runner(argv, cwd=wt, stdin=subprocess.DEVNULL, capture_output=True, timeout=t, check=False)
        else:
            proc = _run_group(argv, cwd=wt, timeout=t)

    git_run = runner or subprocess.run
    env = _git_env()
    # git runs inside the codex seatbelt too: a repo-local filter driver written by the model stays confined.
    sbx = [] if runner is not None else ["codex", "sandbox", "--"]
    diff_proc = git_run(
        sbx + SAFE_GIT + ["-C", wt, "diff", "--no-ext-diff", "--no-textconv", "HEAD"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False, env=env,
    )
    new_proc = git_run(
        sbx + SAFE_GIT + ["-C", wt, "ls-files", "--others", "--exclude-standard"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False, env=env,
    )

    elapsed = round(time.time() - t0, 2)
    diff_text = (diff_proc.stdout or b"").decode("utf-8", errors="replace")
    new_files = [x for x in (new_proc.stdout or b"").decode("utf-8", errors="replace").splitlines() if x.strip()]
    if new_files:
        diff_text += "\n# New untracked files (contents not included):\n" + "\n".join(f"#   {x}" for x in new_files) + "\n"
    diff_path = cfg.diffs_dir / f"{job_id}.diff"
    diff_path.write_text(diff_text, encoding="utf-8")

    stdout_tail = (proc.stdout or b"").decode("utf-8", errors="replace").strip()[-1200:]
    stderr_tail = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[-600:]
    result = {
        "job_id": job_id,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_s": elapsed,
        "worktree": wt,
        "diff_path": str(diff_path),
        "diff_bytes": len(diff_text.encode("utf-8")),
        "new_files": new_files,
        "summary": stdout_tail or stderr_tail or "(no output)",
    }

    if notify_session:
        b = backend or TmuxBackend(cfg)
        note = (
            f"Local job {job_id} finished (ok={result['ok']}, elapsed={elapsed}s).\n"
            f"Worktree: {wt}\n"
            f"Diff: {diff_path} ({result['diff_bytes']} bytes)\n"
            f"Summary:\n{result['summary'][:600]}"
        )
        b.post_to_inbox(notify_session, note, sender="local-runner")

    return result
