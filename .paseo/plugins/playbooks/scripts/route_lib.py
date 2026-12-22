"""T-274: which tasks the factory builds, and by which route. A module, not a
step; factory-plan and task-route hand it their lib (units_lib).

Everything is read from a commit, never from the working tree: the plan
(tasks/tasks.toml) and the files that commit holds.

A task has a Go package in its paths when one of them
  - is a .go file, or names the Go module: go.mod, go.sum, go.work, vendor/;
  - is a folder that holds a .go file;
  - is a folder in, or around, one of CODE, whether it exists yet or not;
  - is a folder that does not exist yet, in the nearest folder that does, short
    of the root, if that one holds a .go file.
The last two err towards Go: a package to be written is not there to be seen.
"""
import tomllib

PLAN = "tasks/tasks.toml"
BUILDS = "implementer"
# Where the module's packages go, those not written yet among them.
CODE = ("cmd/", "integration/", "internal/", "pkg/")
MODULE = ("go.mod", "go.sum", "go.work", "vendor/")


def read_plan(lib, root, commit):
    """(the protected paths, {id: task}) of the plan at commit."""
    try:
        doc = tomllib.loads(lib.git(root, "show", f"{commit}:{PLAN}").decode("utf-8"))
    except ValueError as e:
        raise lib.Refused(f"{PLAN} cannot be read: {e}") from e
    protected, tasks = doc.get("protected"), {}
    if not _paths(protected):
        raise lib.Refused(f"{PLAN} lists no protected paths")
    for task in doc.get("task", []):
        task_id = task.get("id")
        if not isinstance(task_id, str) or task_id in tasks or not _paths(task.get("paths")):
            raise lib.Refused(f"{PLAN} holds a task without an id of its own or without paths: {task_id!r}")
        tasks[task_id] = task
    return protected, tasks


def _paths(value):
    return isinstance(value, list) and bool(value) and all(isinstance(p, str) and p for p in value)


def overlap(path, other):
    """Whether one of two paths of the plan covers the other, as plan.py check
    compares them."""
    return path.startswith(other) or other.startswith(path)


def claimed(task, protected):
    """The protected paths an implementer's task claims: none may be."""
    if task.get("role") != BUILDS:
        return []
    return [p for p in task["paths"] if any(overlap(p, q) for q in protected)]


def files_at(lib, root, commit):
    return lib.names(lib.git(root, "ls-tree", "-r", "-z", "--name-only", "--full-tree", commit))


def has_go(paths, files):
    """Whether a task with these paths has a Go package to build, given the
    files of the tree it starts from."""
    return any(_go(path, files) for path in paths)


def _go(path, files):
    if path in MODULE or path.startswith("vendor/"):
        return True
    if not path.endswith("/"):
        return path.endswith(".go")
    if any(overlap(path, top) for top in CODE):
        return True
    while path:
        inside = [f for f in files if f.startswith(path)]
        if inside:
            return any(f.endswith(".go") for f in inside)
        path = path[:path.rstrip("/").rfind("/") + 1]
    return False
