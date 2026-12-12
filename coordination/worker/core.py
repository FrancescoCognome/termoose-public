"""Fail-closed, offline TAB primitives. No Git, network, shell, or Goose calls."""
from __future__ import annotations
import hashlib, json, os, re, stat, tempfile
from contextlib import AbstractContextManager
from datetime import datetime
from pathlib import Path
from typing import Any

MAX_TASK_BYTES = 64 * 1024
MAX_TASK_OUTPUT_BYTES = 1024 * 1024
TASK_ID_RE = re.compile(r"^TAB-[0-9]{8}-[0-9]{3}$")
BASE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
TRANSITIONS = {
    "pending": {"claimed", "blocked", "failed", "cancelled"},
    "claimed": {"running", "blocked", "failed", "cancelled"},
    "running": {"review", "blocked", "failed", "cancelled"},
    "review": {"completed", "blocked", "cancelled"},
    "blocked": set(), "failed": set(), "completed": set(), "cancelled": set(),
}
TOP_LEVEL = {"schema_version","task_id","status","created_at","created_by","assigned_to",
"priority","title","objective","context","source_refs","scope","acceptance_criteria",
"constraints","requested_checks","documentation_targets","base_ref","publication",
"runtime_changes","requires_human_decision","metadata"}
REQUIRED = {"schema_version","task_id","status","created_at","created_by","assigned_to",
"priority","title","objective","scope","acceptance_criteria","constraints","requested_checks"}

class TaskValidationError(ValueError):
    """Invalid task or local-policy violation."""

def _no_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise TaskValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result

def _bounded_string(value, name, minimum, maximum):
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise TaskValidationError(f"{name} must be a string of {minimum}..{maximum} characters")

def _string_list(value, name, minimum=0, maximum=30, item_max=500):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise TaskValidationError(f"{name} must contain {minimum}..{maximum} items")
    for index, item in enumerate(value): _bounded_string(item, f"{name}[{index}]", 1, item_max)

def _safe_relative_path(value, name):
    _bounded_string(value, name, 1, 240)
    if value.startswith(("/", "\\")) or "\\" in value or chr(0) in value:
        raise TaskValidationError(f"{name} must be a safe repository-relative path")
    parts = value.rstrip("/").split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts) or re.match(r"^[A-Za-z]:", value):
        raise TaskValidationError(f"{name} contains an unsafe path segment")

def validate_task(task: Any) -> dict[str, Any]:
    """Validate the v1 task contract plus security invariants."""
    if not isinstance(task, dict): raise TaskValidationError("task root must be a JSON object")
    unknown, missing = set(task)-TOP_LEVEL, REQUIRED-set(task)
    if unknown: raise TaskValidationError(f"unknown properties: {', '.join(sorted(unknown))}")
    if missing: raise TaskValidationError(f"missing properties: {', '.join(sorted(missing))}")
    if task["schema_version"] != "1.0": raise TaskValidationError("unsupported schema_version")
    if not isinstance(task["task_id"], str) or not TASK_ID_RE.fullmatch(task["task_id"]): raise TaskValidationError("invalid task_id")
    if task["status"] != "pending": raise TaskValidationError("only pending tasks may enter intake")
    if task["created_by"] not in {"chatgpt","human"} or task["assigned_to"] != "goose": raise TaskValidationError("invalid origin or assignee")
    if task["priority"] not in {"low","normal","high"}: raise TaskValidationError("invalid priority")
    try:
        created = datetime.fromisoformat(task["created_at"].replace("Z","+00:00"))
        if created.tzinfo is None: raise ValueError("timezone required")
    except (AttributeError, TypeError, ValueError) as exc: raise TaskValidationError("created_at must be offset-aware ISO-8601") from exc
    _bounded_string(task["title"], "title", 5, 120)
    _bounded_string(task["objective"], "objective", 20, 4000)
    for key, maximum, item_max in (("context",20,1000),("source_refs",20,500),("constraints",30,500),("requested_checks",30,64),("documentation_targets",20,240)):
        if key in task: _string_list(task[key], key, maximum=maximum, item_max=item_max)
    if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", check) for check in task["requested_checks"]):
        raise TaskValidationError("requested_checks must contain check identifiers, never command strings")
    scope = task["scope"]
    if not isinstance(scope, dict) or set(scope) != {"include","exclude"}: raise TaskValidationError("scope must contain only include and exclude")
    for key, minimum in (("include",1),("exclude",0)):
        _string_list(scope[key], f"scope.{key}", minimum=minimum, maximum=50, item_max=240)
        if len(set(scope[key])) != len(scope[key]): raise TaskValidationError(f"scope.{key} must be unique")
        for index, path in enumerate(scope[key]): _safe_relative_path(path, f"scope.{key}[{index}]")
    _string_list(task["acceptance_criteria"], "acceptance_criteria", minimum=1, maximum=30, item_max=500)
    if "base_ref" in task and (
        not isinstance(task["base_ref"], str) or not BASE_REF_RE.fullmatch(task["base_ref"])
        or any(part in {"", ".", ".."} for part in task["base_ref"].split("/"))
    ): raise TaskValidationError("invalid base_ref")
    if "publication" in task and task["publication"] != "pull_request": raise TaskValidationError("publication must be pull_request")
    if "runtime_changes" in task and task["runtime_changes"] is not False: raise TaskValidationError("runtime_changes forbidden by local policy")
    if "requires_human_decision" in task and not isinstance(task["requires_human_decision"], bool): raise TaskValidationError("requires_human_decision must be boolean")
    if "metadata" in task:
        metadata = task["metadata"]
        if not isinstance(metadata,dict) or set(metadata)-{"workstream","related_task"}: raise TaskValidationError("unsupported metadata properties")
        if "workstream" in metadata: _bounded_string(metadata["workstream"],"metadata.workstream",1,80)
        if "related_task" in metadata and (not isinstance(metadata["related_task"],str) or not TASK_ID_RE.fullmatch(metadata["related_task"])): raise TaskValidationError("invalid metadata.related_task")
    return task

def load_task(path: str | Path):
    """Read bounded UTF-8 JSON, reject duplicate keys, return task and SHA-256."""
    # Read at most limit + 1 bytes: checking len(read_bytes()) would allocate
    # the entire untrusted file before enforcing the local size limit.
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_TASK_BYTES + 1)
    if len(raw) > MAX_TASK_BYTES: raise TaskValidationError("task exceeds 64 KiB local policy limit")
    try: task = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_pairs)
    except (UnicodeDecodeError,json.JSONDecodeError) as exc: raise TaskValidationError(f"invalid UTF-8 JSON: {exc}") from exc
    validate_task(task)
    return task, hashlib.sha256(raw).hexdigest()

def transition(current: str, target: str) -> str:
    if current not in TRANSITIONS or target not in TRANSITIONS[current]: raise ValueError(f"illegal TAB transition: {current!r} -> {target!r}")
    return target

class WorkerLock(AbstractContextManager):
    """Exclusive local lock; existing locks are never stolen automatically."""
    def __init__(self,path,owner): self.path,self.owner,self._fd=Path(path),owner,None
    def _unlink_if_owned(self):
        if self._fd is None: return
        try:
            owned=os.fstat(self._fd)
            current=os.stat(self.path,follow_symlinks=False)
            if stat.S_ISREG(current.st_mode) and (current.st_dev,current.st_ino)==(owned.st_dev,owned.st_ino):
                self.path.unlink()
        except FileNotFoundError:
            pass
    def __enter__(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        payload=json.dumps({"owner":self.owner,"pid":os.getpid()},sort_keys=True).encode()
        try: self._fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError as exc: raise RuntimeError("worker lock exists; manual recovery required") from exc
        try: os.write(self._fd,payload); os.fsync(self._fd)
        except Exception:
            self._unlink_if_owned()
            os.close(self._fd); self._fd=None
            raise
        return self
    def __exit__(self,exc_type,exc,tb):
        if self._fd is not None:
            self._unlink_if_owned()
            os.close(self._fd); self._fd=None

class StateStore:
    """Atomic local JSON state persistence; no credentials."""
    def __init__(self,path): self.path=Path(path)
    def write(self,state):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        fd,temporary=tempfile.mkstemp(prefix=f".{self.path.name}.",dir=self.path.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                json.dump(state,stream,ensure_ascii=False,sort_keys=True); stream.write("\n"); stream.flush(); os.fsync(stream.fileno())
            os.replace(temporary,self.path)
        except Exception:
            try: os.unlink(temporary)
            except FileNotFoundError: pass
            raise
    def read(self):
        if not self.path.exists(): return None
        value=json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(value,dict): raise ValueError("persisted state must be a JSON object")
        return value
