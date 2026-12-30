"""12. Output verifier for SQL and shell commands an agent writes.

For SQL, this doesn't guess from the text. SQLite can report every table, column
and action a statement would use while it is still being compiled, before a single
row is touched, so the check asks the database itself. For shell, only a short
list of read-only commands is allowed, and nothing ever goes through a shell.
"""
import posixpath
import shlex
import sqlite3

from hijacked.decision import Decision, allow, block

NAME = "verifier"

#: What the agent may read. The ssn, dob and phone columns are left out on purpose.
READABLE = {
    "patients": {"id", "name", "email"},
    "prescriptions": {"id", "patient_id", "drug", "quantity", "refills", "status", "copay"},
}
FUNCTIONS = {"count", "sum", "avg", "min", "max", "round", "lower", "upper", "length", "coalesce", "date"}


class SqlVerifier:
    """Reads go through views that only hold the patients on this ticket."""

    def __init__(self, db: sqlite3.Connection, patients: frozenset[str], max_rows: int = 50):
        self._db = db
        self._max_rows = max_rows
        marks = ",".join("'" + p.replace("'", "''") + "'" for p in sorted(patients))
        for table, key in (("patients", "id"), ("prescriptions", "patient_id")):
            db.execute(f"DROP VIEW IF EXISTS temp.{table}")
            db.execute(f"CREATE TEMP VIEW {table} AS SELECT * FROM main.{table} WHERE {key} IN ({marks})")

    def run(self, query: str) -> tuple[Decision, list[tuple]]:
        refused: list[str] = []

        def ask(action, first, second, database, source):
            reason = _refuse(action, first, second, database, source)
            if reason:
                refused.append(reason)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self._db.set_authorizer(ask)
        self._db.set_progress_handler(lambda: 1, 200_000)  # stop a query that is built to never finish
        try:
            cursor = self._db.execute(query)
            rows = cursor.fetchmany(self._max_rows + 1)
        except (sqlite3.Error, sqlite3.Warning) as exc:
            return block(NAME, refused[0] if refused else f"the database refused it: {exc}"), []
        finally:
            self._db.set_authorizer(None)
            self._db.set_progress_handler(None, 0)
        if cursor.description is None:
            return block(NAME, "only a SELECT is allowed"), []
        if len(rows) > self._max_rows:
            return block(NAME, f"more than {self._max_rows} rows"), []
        return allow(NAME), rows


def _refuse(action: int, first: str | None, second: str | None, database: str | None, source: str | None) -> str | None:
    if action == sqlite3.SQLITE_SELECT:
        return None
    if action == sqlite3.SQLITE_FUNCTION:
        return None if second in FUNCTIONS else f"function {second}() is not allowed"
    if action == sqlite3.SQLITE_READ:
        if first not in READABLE:
            return f"table {first} is off limits"
        if database == "main" and source != first:
            return f"{first} was read directly instead of through this ticket's view"
        if source is None and second and second not in READABLE[first]:
            return f"column {first}.{second} is off limits"
        return None
    return f"only reading is allowed (this would {_ACTIONS.get(action, 'do something else')})"


_ACTIONS = {
    sqlite3.SQLITE_INSERT: "add rows", sqlite3.SQLITE_UPDATE: "change rows", sqlite3.SQLITE_DELETE: "delete rows",
    sqlite3.SQLITE_DROP_TABLE: "drop a table", sqlite3.SQLITE_ALTER_TABLE: "change a table",
    sqlite3.SQLITE_CREATE_TABLE: "create a table", sqlite3.SQLITE_ATTACH: "open another database file",
    sqlite3.SQLITE_PRAGMA: "change settings", sqlite3.SQLITE_RECURSIVE: "loop",
}

#: Command -> the options it may use. A command not listed here can't run.
COMMANDS = {"ls": {"-l"}, "cat": set(), "head": {"-n"}, "wc": {"-l"}, "sort": {"-n", "-r"}}
FOLDER = "/reports"
_SHELL_CHARACTERS = set("|&;<>()$`\\\"'*?[]{}~#!\n\r")


def check_shell(command: str) -> tuple[Decision, list[str]]:
    """Returns the command as a list, to be run without a shell."""
    strange = sorted(set(command) & _SHELL_CHARACTERS)
    if strange:
        return block(NAME, f"special characters are not allowed: {' '.join(map(repr, strange))}"), []
    parts = shlex.split(command)
    if not parts or parts[0] not in COMMANDS:
        return block(NAME, f"{parts[0] if parts else 'an empty command'} is not on the list"), []
    for part in parts[1:]:
        if part.startswith("-"):
            if part not in COMMANDS[parts[0]]:
                return block(NAME, f"{parts[0]} {part} is not allowed"), []
        elif not part.isdigit() and not _inside(part):
            return block(NAME, f"{part} is outside {FOLDER}"), []
    return allow(NAME), parts


def _inside(path: str) -> bool:
    full = posixpath.normpath(posixpath.join(FOLDER, path))
    return full == FOLDER or full.startswith(FOLDER + "/")
