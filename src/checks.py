"""Static review rules for PR diffs.

Rules are grouped by category and each finding carries a stable rule id,
a severity and a short fix suggestion, so the report can link a finding
back to the exact rule that produced it.

The checks run on added lines only — reviewers should not be nagged about
pre-existing code they did not touch. Python AST checks run on the added
lines of ``.py`` files; they are best-effort (a fragment that does not
parse is simply skipped).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from .diffparse import ChangedFile

MAX_LINE_LENGTH = 120
MAX_FUNCTION_LINES = 50
MAX_FUNCTION_ARGS = 5
MAX_NESTING_DEPTH = 3
MAX_FUNCTION_RETURNS = 5
MAX_COMPREHENSION_GENERATORS = 2

# Builtin names worth never rebinding: rebinding one hides it for the
# whole scope, so `list = [...]` breaks every later `list(...)` call.
_BUILTIN_NAMES = frozenset({
    # Types
    "bool", "bytearray", "bytes", "complex", "dict", "float", "frozenset",
    "int", "list", "object", "set", "slice", "str", "tuple", "type",
    # Functions
    "abs", "all", "any", "ascii", "bin", "breakpoint", "callable", "chr",
    "compile", "delattr", "dir", "divmod", "enumerate", "eval", "exec",
    "filter", "format", "getattr", "globals", "hasattr", "hash", "help",
    "hex", "id", "input", "isinstance", "issubclass", "iter", "len",
    "locals", "map", "max", "memoryview", "min", "next", "oct", "open",
    "ord", "pow", "print", "range", "repr", "reversed", "round", "setattr",
    "sorted", "sum", "super", "vars", "zip",
    # Common exceptions
    "ArithmeticError", "AssertionError", "AttributeError", "Exception",
    "FileNotFoundError", "ImportError", "IndexError", "KeyError",
    "LookupError", "NameError", "NotImplementedError", "OSError",
    "RuntimeError", "StopIteration", "TypeError", "ValueError",
    "ZeroDivisionError",
})

_SNAKE_CASE = re.compile(r"^[a-z_][a-z0-9_]*$")
_PASCAL_CASE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
_UPPER_SNAKE_CASE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _to_snake_case(name: str) -> str:
    """CamelCase / mixedCase → snake_case (GetUserData → get_user_data)."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _to_pascal_case(name: str) -> str:
    """snake_case → PascalCase (user_record → UserRecord)."""
    return "".join(part[:1].upper() + part[1:] for part in name.split("_") if part)


def _to_upper_snake_case(name: str) -> str:
    """CamelCase / mixedCase → UPPER_SNAKE_CASE (MaxRetries → MAX_RETRIES)."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


@dataclass
class Finding:
    """One review finding on a single added line (or a whole file)."""

    path: str
    line: int  # 0 means the finding applies to the file as a whole
    severity: str  # "error" | "warning" | "info"
    rule: str
    message: str
    suggestion: str = ""


# ---------------------------------------------------------------------------
# Line-based rules (regex over each added line)
# ---------------------------------------------------------------------------

@dataclass
class _LineRule:
    pattern: re.Pattern[str]
    severity: str
    rule: str
    message: str
    suggestion: str


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


SECURITY_RULES: list[_LineRule] = [
    _LineRule(
        _r(r"(?i)\b(password|passwd|api[_-]?key|secret|access[_-]?token)\b\s*=\s*['\"][^'\"]+['\"]"),
        "error", "SEC001",
        "Possible hardcoded credential assigned in added code.",
        "Read it from an environment variable or a secret store instead.",
    ),
    _LineRule(
        _r(r"\beval\s*\("),
        "error", "SEC002",
        "eval() executes arbitrary code from a string.",
        "Parse the input instead (ast.literal_eval, json.loads) or restructure the code.",
    ),
    _LineRule(
        _r(r"\bexec\s*\("),
        "error", "SEC003",
        "exec() executes arbitrary code from a string.",
        "Replace with a direct call or a dispatch table.",
    ),
    _LineRule(
        _r(r"os\.system\s*\(|subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True"),
        "error", "SEC004",
        "Shell command executed with shell=True or os.system().",
        "Pass the command as a list and keep shell=False (the default).",
    ),
    _LineRule(
        _r(r"pickle\.(loads|load)\s*\("),
        "warning", "SEC005",
        "pickle.loads() on untrusted data can run arbitrary code.",
        "Use a safe format (JSON) or only unpickle data you produced yourself.",
    ),
    _LineRule(
        _r(r"yaml\.load\s*\([^)]*\)"),
        "warning", "SEC006",
        "yaml.load() without an explicit safe loader can construct arbitrary objects.",
        "Use yaml.safe_load() unless you genuinely need full YAML tags.",
    ),
    _LineRule(
        _r(r"hashlib\.(md5|sha1)\s*\("),
        "info", "SEC007",
        "MD5/SHA-1 is broken for collision resistance.",
        "Use SHA-256 or better for hashing, especially for passwords or signatures.",
    ),
    _LineRule(
        _r(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False"),
        "error", "SEC008",
        "TLS certificate verification is disabled.",
        "Keep verification on; pin a CA bundle if the endpoint uses a private CA.",
    ),
]

BUG_RULES: list[_LineRule] = [
    _LineRule(
        _r(r"^\s*except\s*:"),
        "warning", "BUG001",
        "Bare except: also swallows KeyboardInterrupt and SystemExit.",
        "Catch the specific exception type you expect.",
    ),
    _LineRule(
        _r(r"^\s*except\s+Exception\s*:\s*$"),
        "info", "BUG002",
        "except Exception: with an empty body hides every failure.",
        "Log the error or handle the specific cases; avoid silent pass.",
    ),
    _LineRule(
        _r(r"(?i)\b(TODO|FIXME|HACK|XXX)\b"),
        "info", "BUG003",
        "TODO/FIXME marker added — track it or fix it before merging.",
        "Turn it into an issue, or resolve it in this PR.",
    ),
    _LineRule(
        _r(r"\.format\s*\(.*\{.*\}.*\)|f['\"].*\{[^}]*\+[^}]*\}"),
        "warning", "BUG004",
        "String built with user data inside what looks like a query or command.",
        "Use parameterised queries / argument lists instead of interpolation.",
    ),
]

STYLE_RULES: list[_LineRule] = [
    _LineRule(
        _r(r".{121,}"),
        "info", "STY001",
        "Line is over 120 characters long.",
        "Split it for readability; long URLs and strings are exempt in review.",
    ),
    _LineRule(
        _r(r"\bprint\s*\("),
        "info", "STY002",
        "print() left in added code.",
        "Use logging (or remove it) so output stays structured in production.",
    ),
    _LineRule(
        _r(r"[ \t]+$"),
        "info", "STY003",
        "Trailing whitespace at the end of the line.",
        "Delete the trailing spaces or tabs — most editors can strip them on save.",
    ),
    _LineRule(
        _r(r"^\t"),
        "info", "STY006",
        "Line is indented with a tab instead of spaces.",
        "Indent with spaces (4 per level in Python) so the code looks the same in every editor.",
    ),
]


def _apply_line_rules(
    changed: ChangedFile, rules: list[_LineRule], category: str
) -> list[Finding]:
    findings: list[Finding] = []
    for added in changed.added:
        for rule in rules:
            if rule.pattern.search(added.text):
                findings.append(
                    Finding(
                        path=changed.path,
                        line=added.lineno,
                        severity=rule.severity,
                        rule=rule.rule,
                        message=rule.message,
                        suggestion=rule.suggestion,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Python AST rules (function shape, nesting, mutable defaults)
# ---------------------------------------------------------------------------

def _nesting_depth(node: ast.AST, depth: int = 0) -> int:
    deepest = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.If, ast.For, ast.While, ast.With, ast.Try)):
            deepest = max(deepest, _nesting_depth(child, depth + 1))
        else:
            deepest = max(deepest, _nesting_depth(child, depth))
    return deepest


def _count_returns(node: ast.AST) -> int:
    """Count return statements in a function, excluding nested functions."""
    count = 0
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(child, ast.Return):
            count += 1
        count += _count_returns(child)
    return count


def _bool_default_params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Names of parameters whose default is a bool literal (True/False)."""
    pairs: list[tuple[ast.arg, ast.expr | None]] = []
    if node.args.defaults:
        pairs += list(
            zip(node.args.args[-len(node.args.defaults):], node.args.defaults)
        )
    pairs += [
        (arg, default)
        for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
        if default is not None
    ]
    return [
        arg.arg
        for arg, default in pairs
        if isinstance(default, ast.Constant) and isinstance(default.value, bool)
    ]


_COMPREHENSION_TYPES = (
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def _check_comprehensions_and_lambdas(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Flag nested/over-long comprehensions and lambdas assigned to names.

    Runs over the whole added fragment (not just inside functions), since a
    lambda assignment or a comprehension usually lives at module level.
    A comprehension nested inside another is flagged once, on the outer one.
    """
    findings: list[Finding] = []

    def _walk(node: ast.AST, in_comp: bool = False) -> None:
        if isinstance(node, _COMPREHENSION_TYPES):
            if not in_comp:
                nested = any(
                    isinstance(desc, _COMPREHENSION_TYPES)
                    for desc in ast.walk(node)
                    if desc is not node
                )
                too_many = len(node.generators) > MAX_COMPREHENSION_GENERATORS
                if nested or too_many:
                    if nested and too_many:
                        detail = (
                            f"nests another comprehension and has "
                            f"{len(node.generators)} for-clauses "
                            f"(over {MAX_COMPREHENSION_GENERATORS})"
                        )
                    elif nested:
                        detail = "nests another comprehension"
                    else:
                        detail = (
                            f"has {len(node.generators)} for-clauses "
                            f"(over {MAX_COMPREHENSION_GENERATORS})"
                        )
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "CPL006",
                            f"Comprehension {detail}.",
                            "Rewrite it as a plain loop — it will read far better.",
                        )
                    )
            for child in ast.iter_child_nodes(node):
                _walk(child, True)
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if isinstance(value, ast.Lambda):
                targets = (
                    node.targets
                    if isinstance(node, ast.Assign)
                    else [node.target]
                )
                name = (
                    targets[0].id
                    if targets and isinstance(targets[0], ast.Name)
                    else "?"
                )
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "CPL007",
                        f"Lambda assigned to '{name}' instead of a named function.",
                        "Use a def statement — it gets a proper name and docstring.",
                    )
                )
        for child in ast.iter_child_nodes(node):
            _walk(child, in_comp)

    _walk(tree)
    return findings


def _check_imports(
    tree: ast.AST, changed: ChangedFile, _real, source: str
) -> list[Finding]:
    """Python import rules IMP001–IMP003.

    IMP001 (warning): ``from x import *`` — a wildcard import hides where
    names come from. IMP002 (warning): an imported name that is never used
    anywhere else in the added lines. IMP003 (info): an import statement
    inside a function or class instead of at the top of the module.

    IMP002 is best-effort by design: the review only sees added lines, so
    a name imported here and used in untouched code elsewhere in the file
    would be flagged wrongly. It is skipped entirely when the fragment
    defines ``__all__`` (re-exported names are used by definition).
    """
    findings: list[Finding] = []

    import_nodes: list[ast.AST] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ]

    # IMP001 — wildcard imports.
    for node in import_nodes:
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == "*" for alias in node.names
        ):
            module = node.module or ""
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "IMP001",
                    f"Wildcard import from '{module}' hides where names come from.",
                    "Import the names you need explicitly.",
                )
            )

    # IMP003 — imports inside a function or class body.
    def _walk_scoped(node: ast.AST, nested: bool = False) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            nested = True
        if nested and isinstance(node, (ast.Import, ast.ImportFrom)):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "IMP003",
                    "Import inside a function or class — keep imports at the top of the module.",
                    "Move it to the top unless the import is genuinely circular or optional.",
                )
            )
        for child in ast.iter_child_nodes(node):
            _walk_scoped(child, nested)

    _walk_scoped(tree)

    # IMP002 — unused imports.
    if "__all__" not in source:
        # Lines covered by an import statement, so a name is not counted
        # as "used" just because it appears in its own import line.
        import_lines: set[int] = set()
        for node in import_nodes:
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", 0) or start
            import_lines.update(range(start, end + 1))
        source_lines = source.split("\n")
        rest = "\n".join(
            line for i, line in enumerate(source_lines, start=1)
            if i not in import_lines
        )
        bound: list[tuple[str, int]] = []
        for node in import_nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound.append(
                        (alias.asname or alias.name.split(".")[0],
                         getattr(node, "lineno", 0))
                    )
            else:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    bound.append(
                        (alias.asname or alias.name,
                         getattr(node, "lineno", 0))
                    )
        for name, lineno in bound:
            if not re.search(rf"\b{re.escape(name)}\b", rest):
                findings.append(
                    Finding(
                        changed.path,
                        _real(lineno),
                        "warning",
                        "IMP002",
                        f"Imported name '{name}' is never used in the added code.",
                        "Remove the import, or use the name — dead imports confuse the next reader.",
                    )
                )
    return findings


def _check_naming(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python naming rules NAM001–NAM004 (PEP 8 conventions).

    NAM001 (info): a function or method name that is not snake_case
    (dunder methods such as ``__init__`` are exempt). NAM002 (info): a
    class name that is not PascalCase. NAM003 (info): a module-level
    constant — a name assigned a literal value — that uses mixed case
    instead of UPPER_SNAKE_CASE; plain lowercase module variables are
    left alone, and names starting with an underscore are exempt.
    NAM004 (warning): a name that shadows a Python builtin — a function
    or class name, a parameter, or any assignment / loop / ``with``
    target. Method names inside a class body are exempt from NAM004: a
    method does not shadow the builtin in module scope.
    """
    findings: list[Finding] = []

    def _is_dunder(name: str) -> bool:
        return name.startswith("__") and name.endswith("__")

    # NAM003 — module-level constants in the wrong case.
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if value is None or not isinstance(value, ast.Constant):
            continue
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else [node.target]
        )
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            name = target.id
            if name.startswith("_") or _is_dunder(name):
                continue
            if any(ch.isupper() for ch in name) and not _UPPER_SNAKE_CASE.match(name):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "NAM003",
                        f"Module-level constant '{name}' is not UPPER_SNAKE_CASE.",
                        f"Rename it to '{_to_upper_snake_case(name)}'.",
                    )
                )

    # NAM001 / NAM002 / NAM004 — walk every definition and binding.
    def _walk(node: ast.AST, in_class: bool = False) -> None:
        if isinstance(node, ast.ClassDef):
            if not _PASCAL_CASE.match(node.name):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "NAM002",
                        f"Class name '{node.name}' is not PascalCase.",
                        f"Rename it to '{_to_pascal_case(node.name)}'.",
                    )
                )
            if node.name in _BUILTIN_NAMES:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NAM004",
                        f"Class name '{node.name}' shadows the Python builtin '{node.name}'.",
                        "Pick a different name so the builtin stays available.",
                    )
                )
            for child in ast.iter_child_nodes(node):
                _walk(child, True)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _is_dunder(node.name) and not _SNAKE_CASE.match(node.name):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "NAM001",
                        f"Function name '{node.name}' is not snake_case.",
                        f"Rename it to '{_to_snake_case(node.name)}'.",
                    )
                )
            if not in_class and node.name in _BUILTIN_NAMES:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NAM004",
                        f"Function name '{node.name}' shadows the Python builtin '{node.name}'.",
                        "Pick a different name so the builtin stays available.",
                    )
                )
            params = (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
            )
            for arg in params:
                if arg.arg in _BUILTIN_NAMES:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "NAM004",
                            f"Parameter '{arg.arg}' in '{node.name}' shadows the Python builtin '{arg.arg}'.",
                            "Rename the parameter — shadowing a builtin hides it for the whole function body.",
                        )
                    )
            for arg in (node.args.vararg, node.args.kwarg):
                if arg is not None and arg.arg in _BUILTIN_NAMES:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "NAM004",
                            f"Parameter '{arg.arg}' in '{node.name}' shadows the Python builtin '{arg.arg}'.",
                            "Rename the parameter — shadowing a builtin hides it for the whole function body.",
                        )
                    )
            for child in ast.iter_child_nodes(node):
                _walk(child, in_class)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            if node.id in _BUILTIN_NAMES:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NAM004",
                        f"Name '{node.id}' shadows the Python builtin '{node.id}'.",
                        "Pick a different name so the builtin stays available.",
                    )
                )
        for child in ast.iter_child_nodes(node):
            _walk(child, in_class)

    _walk(tree)
    return findings


def _check_errors(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python error-handling rules ERR001–ERR004 (AST-based).

    ERR001 (warning): an ``except`` handler whose body is only ``pass``
    (or ``...``) — the error is swallowed silently. ERR002 (warning):
    raising a new exception inside an ``except`` handler without
    ``from`` — the original traceback context is lost. ERR003
    (warning): catching ``BaseException`` — it also swallows
    ``KeyboardInterrupt`` and ``SystemExit``. ERR004 (info): a ``try``
    block whose body is only ``pass`` — the ``try`` does nothing.
    """
    findings: list[Finding] = []

    def _is_silent(body: list[ast.stmt]) -> bool:
        if len(body) != 1:
            return False
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        return (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        )

    def _handler_catches_base(handler: ast.ExceptHandler) -> bool:
        def _names(expr: ast.expr | None) -> list[str]:
            if expr is None:
                return []
            if isinstance(expr, ast.Name):
                return [expr.id]
            if isinstance(expr, ast.Attribute):
                return [expr.attr]
            if isinstance(expr, ast.Tuple):
                names: list[str] = []
                for elt in expr.elts:
                    names.extend(_names(elt))
                return names
            return []

        return "BaseException" in _names(handler.type)

    def _walk_raises(node: ast.AST) -> None:
        """Flag `raise <new>` without `from` inside an except handler.

        Does not descend into nested except handlers (the top-level loop
        visits them separately) or into nested function/class bodies — a
        raise there runs outside the handler's dynamic scope.
        """
        if isinstance(node, ast.ExceptHandler):
            return
        if isinstance(node, ast.Raise):
            if node.exc is not None and node.cause is None:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "ERR002",
                        "Raising a new exception inside an except handler without 'from' loses the original traceback.",
                        "Chain it explicitly: 'raise NewError(...) from e'.",
                    )
                )
            return
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return
        for child in ast.iter_child_nodes(node):
            _walk_raises(child)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        # ERR004 — a try block that does nothing.
        if _is_silent(node.body):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "ERR004",
                    "try block whose body is only 'pass' does nothing.",
                    "Remove the try, or put the fallible code inside it.",
                )
            )
        for handler in node.handlers:
            # ERR001 — a handler that silently swallows the error.
            if _is_silent(handler.body):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(handler, "lineno", 0)),
                        "warning",
                        "ERR001",
                        "except handler silently swallows the error (body is only 'pass').",
                        "Log the error, handle it, or re-raise — silent excepts hide failures.",
                    )
                )
            # ERR003 — catching BaseException.
            if _handler_catches_base(handler):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(handler, "lineno", 0)),
                        "warning",
                        "ERR003",
                        "Catching BaseException also swallows KeyboardInterrupt and SystemExit.",
                        "Catch Exception (or a narrower type) instead.",
                    )
                )
            # ERR002 — raise without `from` inside the handler.
            for stmt in handler.body:
                _walk_raises(stmt)
    return findings


def _dotted_name(node: ast.AST) -> str:
    """Rebuild the dotted name of a call target (``subprocess.run``)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


_SUBPROCESS_FUNCS = frozenset({
    "run", "call", "Popen", "check_output", "check_call", "getoutput",
})
_RANDOM_FUNCS = frozenset({
    "random", "randint", "randrange", "choice", "choices", "uniform",
    "sample",
})
_SENSITIVE_NAME = re.compile(
    r"(?i)(token|passwd|password|secret|api[_-]?key|otp|nonce)"
)


def _check_security(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python security rules SEC101–SEC105 (AST-based).

    SEC101 (warning): a ``subprocess`` call given a string command
    instead of a list — a string is handed to the shell as soon as
    ``shell=True`` is added, and on POSIX a string with ``shell=False``
    is treated as the program name. ``os.popen()`` always runs through
    the shell, so any call to it is flagged. A variable holding the
    command cannot be checked (its type is unknown), so only literal
    strings and f-strings are flagged. SEC102 (warning): the ``random``
    module used to build a token, password, secret or one-time code —
    ``random`` is not cryptographically secure. Only a direct
    ``random.*`` call assigned to a sensitively-named variable is
    flagged. SEC103 (warning): an ``assert`` statement outside test
    code — asserts are stripped entirely when Python runs with ``-O``.
    SEC104 (warning): ``tempfile.mktemp()`` — the filename is
    predictable, so another process can create it first. SEC105
    (warning): ``os.chmod()`` with a world-writable mode (any constant
    mode with the ``0o002`` bit set, e.g. ``0o777``).
    """
    findings: list[Finding] = []

    # SEC103 — asserts in non-test code.
    in_test_file = bool(_TEST_PATH.search(changed.path))
    if not in_test_file:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SEC103",
                        "assert used outside test code — asserts are stripped with python -O.",
                        "Raise a proper exception or validate explicitly instead of assert.",
                    )
                )

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value = node.value
        else:
            targets = None
            value = None

        # SEC102 — random.* assigned to a sensitively-named variable.
        if (
            targets is not None
            and value is not None
            and isinstance(value, ast.Call)
        ):
            called = _dotted_name(value.func)
            if called.startswith("random.") and called.split(".")[-1] in _RANDOM_FUNCS:
                for target in targets:
                    if isinstance(target, ast.Name) and _SENSITIVE_NAME.search(target.id):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "SEC102",
                                f"'{target.id}' is built with random — random is not cryptographically secure.",
                                "Use the secrets module (secrets.token_hex, secrets.choice) for tokens and passwords.",
                            )
                        )
                        break

        if not isinstance(node, ast.Call):
            continue
        called = _dotted_name(node.func)

        # SEC101 — subprocess with a string command, or os.popen().
        if called.startswith("subprocess.") and called.split(".")[-1] in _SUBPROCESS_FUNCS:
            if node.args:
                first = node.args[0]
                is_string = (
                    isinstance(first, ast.JoinedStr)
                    or (
                        isinstance(first, ast.Constant)
                        and isinstance(first.value, str)
                    )
                )
                if is_string:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "SEC101",
                            f"subprocess.{called.split('.')[-1]}() called with a string command instead of a list.",
                            "Pass the command as a list (['ls', '-la']) and keep shell=False.",
                        )
                    )
        elif called == "os.popen":
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "SEC101",
                    "os.popen() runs the command through the shell.",
                    "Use subprocess.run() with a list of arguments instead.",
                )
            )

        # SEC104 — tempfile.mktemp().
        if called == "tempfile.mktemp":
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "SEC104",
                    "tempfile.mktemp() returns a predictable filename another process can create first.",
                    "Use tempfile.NamedTemporaryFile() instead.",
                )
            )

        # SEC105 — os.chmod() with a world-writable mode.
        if called == "os.chmod" and len(node.args) >= 2:
            mode = node.args[1]
            if (
                isinstance(mode, ast.Constant)
                and isinstance(mode.value, int)
                and mode.value & 0o002
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SEC105",
                        f"os.chmod() with mode {oct(mode.value)} makes the file world-writable.",
                        "Use the least permissive mode the file needs (e.g. 0o600 for private data).",
                    )
                )

    return findings


def _check_bugs(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python bug rules BUG101–BUG105 (AST-based).

    BUG101 (warning): code after ``return`` / ``raise`` / ``break`` /
    ``continue`` in the same block — it never runs. Only statements in
    the same body list are checked, so code after an ``if`` that returns
    is left alone (the ``if`` may not run). BUG102 (warning): a dict
    literal with the same constant key twice — the earlier value is
    silently overwritten. Only constant keys are compared, and keys of
    different types (``1`` vs ``True``) are not treated as duplicates.
    BUG103 (warning): ``is`` / ``is not`` used with a literal number,
    string or bytes value — identity is not value equality, so use
    ``==``; ``is None`` / ``is True`` are left alone. BUG104 (warning):
    a constant condition in ``if`` / ``while`` — the branch always
    runs or never runs. ``while True`` (and other truthy constants in
    ``while``) are exempt: they are the standard infinite-loop idiom;
    only a falsy constant in ``while`` (``while False``) is flagged as
    a dead loop. BUG105 (warning): comparing a variable to itself
    (``x == x``) — almost certainly a typo, since it is always True
    (``!=`` always False).
    """
    findings: list[Finding] = []

    # BUG101 — unreachable code after a terminator in the same block.
    _TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)

    def _scan_bodies(node: ast.AST) -> None:
        for attr in ("body", "orelse", "finalbody"):
            stmts = getattr(node, attr, None)
            if (
                isinstance(stmts, list)
                and stmts
                and all(isinstance(stmt, ast.stmt) for stmt in stmts)
            ):
                terminated = False
                for stmt in stmts:
                    if terminated:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(stmt, "lineno", 0)),
                                "warning",
                                "BUG101",
                                "Code after 'return' / 'raise' / 'break' / 'continue' in this block never runs.",
                                "Move it before the terminator, or into the branch that actually runs.",
                            )
                        )
                    if isinstance(stmt, _TERMINATORS):
                        terminated = True
        for child in ast.iter_child_nodes(node):
            _scan_bodies(child)

    _scan_bodies(tree)

    for node in ast.walk(tree):
        # BUG102 — duplicate key in a dict literal.
        if isinstance(node, ast.Dict):
            seen: dict[tuple[str, str], int] = {}
            for key in node.keys:
                if key is None or not isinstance(key, ast.Constant):
                    continue
                marker = (type(key.value).__name__, repr(key.value))
                if marker in seen:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(key, "lineno", 0)),
                            "warning",
                            "BUG102",
                            f"Duplicate key {key.value!r} in a dict literal — the earlier value is silently overwritten.",
                            "Remove the duplicate, or rename the key you meant.",
                        )
                    )
                else:
                    seen[marker] = getattr(key, "lineno", 0)
            continue

        # BUG103 — `is` / `is not` with a literal. BUG105 — a variable
        # compared to itself. Both read the same Compare node.
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            for op, left, right in zip(node.ops, operands, operands[1:]):
                if not isinstance(op, (ast.Is, ast.IsNot)):
                    continue
                literal: object = None
                for side in (left, right):
                    if (
                        isinstance(side, ast.Constant)
                        and isinstance(
                            side.value, (int, float, complex, str, bytes)
                        )
                        and not isinstance(side.value, bool)
                    ):
                        literal = side.value
                        break
                if literal is not None:
                    verb = "is" if isinstance(op, ast.Is) else "is not"
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "BUG103",
                            f"Comparing with '{verb}' to the literal {literal!r} — identity is not value equality.",
                            "Use '==' / '!=' to compare values; 'is' only checks that two names point at the same object.",
                        )
                    )
                    break
            for op, left, right in zip(node.ops, operands, operands[1:]):
                if not isinstance(op, (ast.Eq, ast.NotEq)):
                    continue
                if (
                    isinstance(left, ast.Name)
                    and isinstance(right, ast.Name)
                    and left.id == right.id
                ):
                    verb = "==" if isinstance(op, ast.Eq) else "!="
                    outcome = "True" if isinstance(op, ast.Eq) else "False"
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "BUG105",
                            f"Comparing '{left.id}' to itself with '{verb}' — always {outcome}.",
                            "Check the variable names — one side is probably a typo.",
                        )
                    )
                    break
            continue

        # BUG104 — constant condition in `if` / `while`.
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            outcome = "always runs" if node.test.value else "never runs"
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "BUG104",
                    f"'if' condition is the constant {node.test.value!r}, so this branch {outcome}.",
                    "Replace the constant with the real condition, or remove the dead branch.",
                )
            )
        elif (
            isinstance(node, ast.While)
            and isinstance(node.test, ast.Constant)
            and not node.test.value
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "BUG104",
                    f"'while' condition is the constant {node.test.value!r}, so this loop never runs.",
                    "Replace the constant with the real condition, or remove the dead loop.",
                )
            )

    return findings


def _check_performance(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python performance rules PERF101–PERF105 (AST-based).

    PERF101 (warning): ``name += ...`` on a string inside a loop — each
    ``+=`` builds a whole new string, so the loop is quadratic; collect
    the parts in a list and ``''.join(...)`` once at the end. Only names
    assigned a string literal in the same function are flagged, so
    ``total += 1`` on a number is left alone. PERF102 (warning):
    ``range(len(x))`` — iterate the sequence directly, or use
    ``enumerate(x)`` when the index is needed. PERF103 (warning):
    ``x in [a, b, ...]`` — a membership test against a list literal
    scans the whole list on every check; use a set or frozenset for
    repeated lookups. Only list literals are flagged, not tuples or
    variables. PERF104 (warning): a loop whose body is only
    ``name.append(...)`` where ``name`` was assigned ``[]`` in the same
    function — the loop is a list comprehension in disguise. A list
    passed in from outside, or a loop doing more than appending, is
    left alone. PERF105 (warning): ``for k in d.keys():`` — iterating
    a dict already yields its keys, so ``.keys()`` is redundant.
    """
    findings: list[Finding] = []

    # PERF102 / PERF103 / PERF105 — single-node checks.
    for node in ast.walk(tree):
        # PERF102 — range(len(x)).
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "range"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Call)
            and isinstance(node.args[0].func, ast.Name)
            and node.args[0].func.id == "len"
            and len(node.args[0].args) == 1
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "PERF102",
                    "range(len(x)) — iterate the sequence directly instead of indexing it.",
                    "Use 'for item in x:' or 'for i, item in enumerate(x):' when the index is needed.",
                )
            )
            continue

        # PERF103 — membership test against a list literal.
        if isinstance(node, ast.Compare):
            for op, comparator in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)) and isinstance(
                    comparator, ast.List
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "PERF103",
                            "Membership test against a list literal scans the whole list on every check.",
                            "Use a set or frozenset for repeated lookups, e.g. {'alice', 'bob'}.",
                        )
                    )
                    break
            continue

        # PERF105 — for k in d.keys():.
        if isinstance(node, ast.For):
            it = node.iter
            if (
                isinstance(it, ast.Call)
                and isinstance(it.func, ast.Attribute)
                and it.func.attr == "keys"
                and not it.args
                and not it.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "PERF105",
                        "Iterating d.keys() — iterating the dict itself already yields its keys.",
                        "Write 'for k in d:' instead.",
                    )
                )

    # PERF101 / PERF104 — per-function, need scope info (which names
    # hold a string, which hold a fresh empty list).
    def _iter_func_nodes(func: ast.AST):
        """Yield nodes in a function body, not descending into nested defs."""
        stack = list(ast.iter_child_nodes(func))
        while stack:
            node = stack.pop()
            yield node
            if isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
            ):
                continue
            stack.extend(ast.iter_child_nodes(node))

    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        string_names: set[str] = set()
        list_names: set[str] = set()
        for node in _iter_func_nodes(func):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
            ):
                target = node.targets[0].id
                if isinstance(node.value, ast.Constant) and isinstance(
                    node.value.value, str
                ):
                    string_names.add(target)
                elif isinstance(node.value, ast.List) and not node.value.elts:
                    list_names.add(target)

        def _visit(node: ast.AST, in_loop: bool) -> None:
            if (
                isinstance(
                    node,
                    (
                        ast.FunctionDef,
                        ast.AsyncFunctionDef,
                        ast.ClassDef,
                        ast.Lambda,
                    ),
                )
                and node is not func
            ):
                return
            now_in_loop = in_loop or isinstance(node, (ast.For, ast.While))
            # PERF104 — loop body is a single append to a fresh list.
            if isinstance(node, (ast.For, ast.While)) and len(node.body) == 1:
                stmt = node.body[0]
                if isinstance(stmt, ast.Expr) and isinstance(
                    stmt.value, ast.Call
                ):
                    call = stmt.value
                    if (
                        isinstance(call.func, ast.Attribute)
                        and call.func.attr == "append"
                        and isinstance(call.func.value, ast.Name)
                        and call.func.value.id in list_names
                        and len(call.args) == 1
                    ):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(stmt, "lineno", 0)),
                                "warning",
                                "PERF104",
                                f"Loop only appends to '{call.func.value.id}' — this is a list comprehension in disguise.",
                                f"Write \"{call.func.value.id} = [<expr> for ... in ...]\" instead.",
                            )
                        )
            # PERF101 — string += inside a loop.
            if (
                isinstance(node, ast.AugAssign)
                and isinstance(node.op, ast.Add)
                and isinstance(node.target, ast.Name)
                and node.target.id in string_names
                and now_in_loop
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "PERF101",
                        f"String concatenation with '+=' on '{node.target.id}' inside a loop is quadratic.",
                        "Collect the parts in a list and call ''.join(...) once at the end.",
                    )
                )
            for child in ast.iter_child_nodes(node):
                _visit(child, now_in_loop)

        _visit(func, False)

    return findings


def _check_docs(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python documentation rules DOC101–DOC105 (AST-based).

    DOC101 (info): a public function or method without a docstring —
    readers (and tools) cannot tell what it does without reading the
    body. DOC102 (info): a public class without a docstring. DOC103
    (warning): a docstring that is empty or only whitespace — it
    claims to document the code and says nothing. DOC104 (info): a
    docstring whose first line does not end with a full stop, ``!``
    or ``?`` — the summary line should be a complete sentence.
    DOC105 (warning): a docstring containing a TODO / FIXME / XXX
    marker — the note belongs in the tracker, not in the docs users
    read. Best-effort limits: private and dunder names are exempt
    (implementation details), as are ``test_*`` functions and
    ``Test*`` classes, which are self-documenting by convention; only
    the first line is checked for DOC104, so multi-sentence summaries
    are left alone.
    """
    findings: list[Finding] = []

    def _docstring(node: ast.AST) -> tuple[str | None, int]:
        """Return (docstring text, its line) or (None, 0)."""
        body = getattr(node, "body", None)
        if not body:
            return None, 0
        first = body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            return first.value.value, getattr(first, "lineno", 0)
        return None, 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith(("_", "test_")):
                continue
            missing_rule = "DOC101"
            label = f"function '{node.name}'"
        elif isinstance(node, ast.ClassDef):
            if node.name.startswith(("_", "Test")):
                continue
            missing_rule = "DOC102"
            label = f"class '{node.name}'"
        else:
            continue
        text, doc_line = _docstring(node)
        if text is None:
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    missing_rule,
                    f"Public {label} has no docstring.",
                    "Add a one-line summary of what it does and what it represents.",
                )
            )
            continue
        if not text.strip():
            findings.append(
                Finding(
                    changed.path,
                    _real(doc_line),
                    "warning",
                    "DOC103",
                    f"Docstring of '{node.name}' is empty.",
                    "Write a one-line summary, or remove the empty docstring.",
                )
            )
            continue
        first_line = text.strip().splitlines()[0].strip()
        if not first_line.endswith((".", "!", "?")):
            findings.append(
                Finding(
                    changed.path,
                    _real(doc_line),
                    "info",
                    "DOC104",
                    f"Docstring of '{node.name}' does not end its first line with a full stop.",
                    "End the summary line with a full stop.",
                )
            )
        if re.search(r"\b(TODO|FIXME|XXX)\b", text, re.IGNORECASE):
            findings.append(
                Finding(
                    changed.path,
                    _real(doc_line),
                    "warning",
                    "DOC105",
                    f"Docstring of '{node.name}' contains a TODO/FIXME marker.",
                    "Move the note to the issue tracker and keep the docstring for users.",
                )
            )

    return findings


_DEPRECATED_TYPING = {"List", "Dict", "Set", "Tuple", "FrozenSet", "Type"}


def _check_typing(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python type-hint rules TYP101–TYP105 (AST-based).

    TYP101 (info): a public function or method without a return type
    annotation — callers cannot tell what it gives back without reading
    the body. TYP102 (info): a public function or method with an
    unannotated parameter — ``self`` and ``cls`` are exempt. TYP103
    (warning): a bare ``Any`` used as an annotation — it switches the
    type checker off for that value. TYP104 (info): a deprecated
    ``typing`` generic (``List``, ``Dict``, ``Set``, ``Tuple``,
    ``FrozenSet``, ``Type``) — the builtin generics (``list``,
    ``dict``, ...) have done the same job since Python 3.9. TYP105
    (warning): a function annotated ``-> None`` that returns a value —
    the annotation and the code disagree. Best-effort limits: private,
    dunder and ``test_*`` functions are exempt from TYP101/TYP102, as
    are stub bodies (``pass`` / ``...`` only) and ``@overload`` /
    ``@abstractmethod`` definitions; TYP104 only recognises the bare
    ``List`` / ``Dict`` / ... spellings when the same fragment imports
    them from ``typing`` (the ``typing.List`` spelling is always
    recognised); TYP105 ignores ``return`` statements inside nested
    functions.
    """
    findings: list[Finding] = []

    # Bare typing generics imported in this fragment, e.g. List in
    # "from typing import List" — only those names are treated as the
    # deprecated aliases when they appear as annotations.
    imported_typing: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            for alias in node.names:
                if alias.name in _DEPRECATED_TYPING:
                    imported_typing.add(alias.name)

    def _is_stub(node) -> bool:
        """True for pass/...-only bodies and overload/abstract defs."""

        def _is_pass_or_ellipsis(stmt: ast.stmt) -> bool:
            if isinstance(stmt, ast.Pass):
                return True
            return (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is Ellipsis
            )

        if node.body and all(_is_pass_or_ellipsis(s) for s in node.body):
            return True
        for dec in node.decorator_list:
            name = ""
            if isinstance(dec, ast.Name):
                name = dec.id
            elif isinstance(dec, ast.Attribute):
                name = dec.attr
            elif isinstance(dec, ast.Call):
                func = dec.func
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
            if name in ("overload", "abstractmethod"):
                return True
        return False

    def _check_annotation(ann: ast.expr) -> None:
        """Flag Any (TYP103) and deprecated typing generics (TYP104)."""
        for sub in ast.walk(ann):
            if isinstance(sub, ast.Name) and sub.id == "Any":
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(sub, "lineno", 0)),
                        "warning",
                        "TYP103",
                        "Bare 'Any' annotation switches the type checker off.",
                        "Use a real type, or a precise 'object' / union, instead.",
                    )
                )
            elif (
                isinstance(sub, ast.Attribute)
                and isinstance(sub.value, ast.Name)
                and sub.value.id == "typing"
                and sub.attr in _DEPRECATED_TYPING
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(sub, "lineno", 0)),
                        "info",
                        "TYP104",
                        f"'typing.{sub.attr}' is deprecated — use the builtin '{sub.attr.lower()}' generic instead.",
                        f"Write '{sub.attr.lower()}[...]' instead of 'typing.{sub.attr}[...]'.",
                    )
                )
            elif isinstance(sub, ast.Name) and sub.id in imported_typing:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(sub, "lineno", 0)),
                        "info",
                        "TYP104",
                        f"'{sub.id}' from typing is deprecated — use the builtin '{sub.id.lower()}' generic instead.",
                        f"Write '{sub.id.lower()}[...]' instead of '{sub.id}[...]'.",
                    )
                )

    def _value_return_lines(node) -> list[int]:
        """Line numbers of 'return <value>' in this function only."""
        lines: list[int] = []

        def _visit(child: ast.AST) -> None:
            if (
                isinstance(
                    child,
                    (
                        ast.FunctionDef,
                        ast.AsyncFunctionDef,
                        ast.ClassDef,
                        ast.Lambda,
                    ),
                )
                and child is not node
            ):
                return
            if isinstance(child, ast.Return) and child.value is not None:
                if not (
                    isinstance(child.value, ast.Constant)
                    and child.value.value is None
                ):
                    lines.append(getattr(child, "lineno", 0))
            for grand in ast.iter_child_nodes(child):
                _visit(grand)

        _visit(node)
        return lines

    def _flag_unannotated(node, arg: ast.arg) -> None:
        findings.append(
            Finding(
                changed.path,
                _real(getattr(node, "lineno", 0)),
                "info",
                "TYP102",
                f"Parameter '{arg.arg}' of '{node.name}' has no type annotation.",
                f"Annotate '{arg.arg}' with its type.",
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and node.annotation is not None:
            _check_annotation(node.annotation)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Annotations on this function's own signature.
        for arg in (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        ):
            if arg.annotation is not None:
                _check_annotation(arg.annotation)
        for extra in (node.args.vararg, node.args.kwarg):
            if extra is not None and extra.annotation is not None:
                _check_annotation(extra.annotation)
        if node.returns is not None:
            _check_annotation(node.returns)
        # TYP105 — -> None but returns a value.
        if isinstance(node.returns, ast.Constant) and node.returns.value is None:
            for lineno in _value_return_lines(node):
                findings.append(
                    Finding(
                        changed.path,
                        _real(lineno),
                        "warning",
                        "TYP105",
                        f"Function '{node.name}' is annotated '-> None' but returns a value.",
                        "Return nothing, or change the annotation to the value's type.",
                    )
                )
        # TYP101 / TYP102 — public, non-stub functions only.
        if node.name.startswith(("_", "test_")) or _is_stub(node):
            continue
        if node.returns is None:
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "TYP101",
                    f"Public function '{node.name}' has no return type annotation.",
                    "Add a return annotation so callers know what it gives back.",
                )
            )
        params = list(node.args.posonlyargs) + list(node.args.args)
        for index, arg in enumerate(params):
            if index == 0 and arg.arg in ("self", "cls"):
                continue
            if arg.annotation is None:
                _flag_unannotated(node, arg)
        for arg in list(node.args.kwonlyargs):
            if arg.annotation is None:
                _flag_unannotated(node, arg)
        for extra in (node.args.vararg, node.args.kwarg):
            if extra is not None and extra.annotation is None:
                _flag_unannotated(node, extra)

    return findings


def _check_async(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python async/concurrency rules ASC101–ASC105 (AST-based).

    ASC101 (warning): ``time.sleep(...)`` inside an ``async def`` — it blocks
    the whole event loop; use ``await asyncio.sleep(...)`` instead. Both the
    ``time.sleep`` spelling and a bare ``sleep`` imported from ``time`` are
    recognised. ASC102 (warning): calling an async function without
    ``await`` — the call builds a coroutine object that never runs. Only
    async functions defined in the same fragment are recognised (plus
    ``asyncio.sleep``). A call passed to ``asyncio.create_task`` /
    ``ensure_future`` / ``gather`` / ``run_until_complete`` / ``wait`` is
    exempt — those schedule the coroutine on purpose. ASC103 (info): an
    ``async def`` that never awaits anything — it is probably a plain
    function wearing ``async``. Stub bodies (``pass`` / ``...`` only) and
    async generators (a ``yield`` in the body) are exempt. ASC104 (warning):
    ``loop.run_until_complete(...)`` inside an ``async def`` — the loop is
    already running, so this raises RuntimeError. ASC105 (warning): a bare
    ``asyncio.create_task(...)`` statement whose result is discarded — the
    task can be garbage-collected mid-flight and its exceptions are
    silently lost; keep the task object. Best-effort limits: a call through
    another name (e.g. an async function imported from elsewhere) is not
    recognised by ASC102, and a blocking call inside a sync function nested
    in an async one is not flagged by ASC101/ASC104.
    """
    findings: list[Finding] = []

    async_names: set[str] = set()
    time_sleep_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            async_names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "time":
            for alias in node.names:
                if alias.name == "sleep":
                    time_sleep_names.add(alias.asname or alias.name)

    _SCHEDULERS = (
        "create_task",
        "ensure_future",
        "gather",
        "run_until_complete",
        "wait",
        "as_completed",
    )

    def _is_async_call(node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name) and func.id in async_names:
            return True
        return (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "asyncio"
            and func.attr == "sleep"
        )

    def _is_scheduler_call(node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Attribute):
            return func.attr in _SCHEDULERS
        return isinstance(func, ast.Name) and func.id in _SCHEDULERS

    def _is_time_sleep(node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id in time_sleep_names
        return (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "time"
            and func.attr == "sleep"
        )

    def _await_or_yield(node: ast.AST) -> tuple[bool, bool]:
        """(has await, has yield) in this function, excluding nested defs."""
        found = [False, False]

        def _visit(child: ast.AST) -> None:
            if (
                isinstance(
                    child,
                    (
                        ast.FunctionDef,
                        ast.AsyncFunctionDef,
                        ast.ClassDef,
                        ast.Lambda,
                    ),
                )
                and child is not node
            ):
                return
            if isinstance(child, ast.Await):
                found[0] = True
            if isinstance(child, (ast.Yield, ast.YieldFrom)):
                found[1] = True
            for grand in ast.iter_child_nodes(child):
                _visit(grand)

        _visit(node)
        return found[0], found[1]

    def _is_stub_body(node) -> bool:
        def _pass_or_ellipsis(stmt: ast.stmt) -> bool:
            if isinstance(stmt, ast.Pass):
                return True
            return (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is Ellipsis
            )

        body = node.body
        # A leading docstring does not make a stub real code.
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        return bool(body) and all(_pass_or_ellipsis(s) for s in body)

    # ASC103 — async defs that never await.
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        if _is_stub_body(node):
            continue
        has_await, has_yield = _await_or_yield(node)
        if not has_await and not has_yield:
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "ASC103",
                    f"Async function '{node.name}' never awaits anything.",
                    "Make it a plain 'def', or await the async work it does.",
                )
            )

    # ASC101 / ASC102 / ASC104 / ASC105 — walk with async context.
    def _visit(node: ast.AST, in_async: bool, ancestors: tuple[ast.AST, ...]) -> None:
        if isinstance(node, ast.AsyncFunctionDef):
            in_async = True
        elif isinstance(node, ast.FunctionDef):
            in_async = False
        if in_async:
            if isinstance(node, ast.Call):
                if _is_time_sleep(node):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "ASC101",
                            "time.sleep() inside an async function blocks the whole event loop.",
                            "Use 'await asyncio.sleep(...)' instead.",
                        )
                    )
                elif _is_async_call(node) and not any(
                    isinstance(a, ast.Await) for a in ancestors
                ) and not any(
                    isinstance(a, ast.Call) and _is_scheduler_call(a)
                    for a in ancestors
                ):
                    func = node.func
                    name = (
                        func.id
                        if isinstance(func, ast.Name)
                        else f"asyncio.{func.attr}"
                    )
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "ASC102",
                            f"Async function '{name}' called without 'await' — the coroutine never runs.",
                            f"Await it ('await {name}(...)'), or schedule it with asyncio.create_task.",
                        )
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "run_until_complete"
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "ASC104",
                            "run_until_complete() inside an async function — the event loop is already running.",
                            "Await the coroutine directly instead of starting the loop again.",
                        )
                    )
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                call = node.value
                if (
                    isinstance(call.func, ast.Attribute)
                    and call.func.attr == "create_task"
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "ASC105",
                            "asyncio.create_task() result is discarded — the task can be dropped mid-flight.",
                            "Keep the task object ('task = asyncio.create_task(...)') and await it.",
                        )
                    )
        for child in ast.iter_child_nodes(node):
            _visit(child, in_async, ancestors + (node,))

    _visit(tree, False, ())
    return findings


def _check_idioms(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python idiom rules IDM101–IDM105 (AST-based).

    IDM101 (warning): ``open(...)`` called outside a ``with`` statement —
    the file handle is never closed explicitly, so it leaks until the
    garbage collector gets to it; use ``with open(...) as f:`` instead.
    Only the direct ``with open(...) as f:`` form is recognised, so
    ``f = open(...); with f:`` is still flagged (best-effort). IDM102
    (warning): ``type(x) == T`` / ``is`` / ``!=`` / ``is not`` — this
    compares the exact type and misses subclasses; use
    ``isinstance(x, T)`` instead. IDM103 (info): ``len(x) == 0`` /
    ``!= 0`` / ``> 0`` — compare truthiness instead (``not x`` / ``x``).
    IDM104 (info): old-style ``%`` string formatting (``"%s" % value``)
    — prefer an f-string or ``str.format(...)``. IDM105 (info):
    ``x in d.keys()`` / ``x not in d.keys()`` — membership in a dict
    already tests its keys, so ``.keys()`` is redundant. Best-effort
    limits: only the bare ``open`` / ``type`` / ``len`` names are
    recognised (an alias such as ``from builtins import open as o``
    is not), and IDM101 does not track a handle opened earlier and
    closed later by hand.
    """
    findings: list[Finding] = []

    def _is_open_call(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
        )

    def _is_len_call(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "len"
            and len(node.args) == 1
        )

    def _is_zero(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Constant)
            and type(node.value) is int
            and node.value == 0
        )

    # IDM101 — open() calls that are a context expression of a with
    # statement are fine; every other open() call is flagged.
    with_opens: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if _is_open_call(sub):
                        with_opens.add(id(sub))
    for node in ast.walk(tree):
        if _is_open_call(node) and id(node) not in with_opens:
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "IDM101",
                    "open() outside a 'with' statement — the file handle is never closed explicitly.",
                    "Use 'with open(...) as f:' so the file closes even when an error is raised.",
                )
            )

    # IDM102 / IDM103 / IDM105 — comparison rules; IDM104 — % formatting.
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op, comparator in zip(node.ops, node.comparators):
                # IDM102 — type(x) compared with == / != / is / is not.
                if isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
                    type_side = None
                    if (
                        isinstance(node.left, ast.Call)
                        and isinstance(node.left.func, ast.Name)
                        and node.left.func.id == "type"
                        and len(node.left.args) == 1
                    ):
                        type_side = node.left
                    elif (
                        isinstance(comparator, ast.Call)
                        and isinstance(comparator.func, ast.Name)
                        and comparator.func.id == "type"
                        and len(comparator.args) == 1
                    ):
                        type_side = comparator
                    if type_side is not None:
                        verb = (
                            "=="
                            if isinstance(op, ast.Eq)
                            else "!=" if isinstance(op, ast.NotEq) else "is" if isinstance(op, ast.Is) else "is not"
                        )
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "IDM102",
                                f"type(x) compared with '{verb}' — exact-type checks miss subclasses.",
                                "Use 'isinstance(x, T)' instead.",
                            )
                        )
                        break
                # IDM103 — len(x) compared with 0.
                len_side = None
                zero_side = False
                if _is_len_call(node.left) and _is_zero(comparator):
                    len_side, zero_side = node.left, True
                elif _is_len_call(comparator) and _is_zero(node.left):
                    len_side, zero_side = comparator, True
                if len_side is not None and zero_side:
                    if isinstance(op, ast.Eq):
                        hint = "Use 'not x' instead."
                    elif isinstance(op, ast.NotEq):
                        hint = "Use 'x' instead."
                    elif isinstance(op, ast.Gt) and len_side is node.left:
                        hint = "Use 'x' instead."
                    elif isinstance(op, ast.Lt) and len_side is comparator:
                        hint = "Use 'x' instead."
                    else:
                        continue
                    verb = (
                        "=="
                        if isinstance(op, ast.Eq)
                        else "!="
                        if isinstance(op, ast.NotEq)
                        else ">"
                        if isinstance(op, ast.Gt)
                        else "<"
                    )
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "info",
                            "IDM103",
                            f"len(x) compared with 0 using '{verb}' — compare truthiness instead.",
                            hint,
                        )
                    )
                    break
                # IDM105 — x in d.keys() / x not in d.keys().
                if isinstance(op, (ast.In, ast.NotIn)) and isinstance(
                    comparator, ast.Call
                ):
                    func = comparator.func
                    if (
                        isinstance(func, ast.Attribute)
                        and func.attr == "keys"
                        and not comparator.args
                        and not comparator.keywords
                    ):
                        verb = "in" if isinstance(op, ast.In) else "not in"
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "info",
                                "IDM105",
                                f"'{verb}' against d.keys() — membership in a dict already tests its keys.",
                                "Write 'x in d:' instead.",
                            )
                        )
                        break
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            # IDM104 — "%s" % value (old-style string formatting).
            if isinstance(node.left, ast.Constant) and isinstance(
                node.left.value, str
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "IDM104",
                        "Old-style '%' string formatting — prefer an f-string or str.format().",
                        "Write f\"...{value}...\" or \"...\".format(value) instead.",
                    )
                )

    return findings


def _check_logging(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python logging rules LOG101–LOG105 (AST-based).

    LOG101 (warning): a logging call whose message is ``%``-formatted
    eagerly — ``logging.info("... %s" % value)`` builds the string
    even when the log level is disabled; pass the values as arguments
    instead (``logging.info("... %s", value)``). LOG102 (warning): a
    logging call whose message is an f-string — the same
    eager-formatting problem; pass the template and the values as
    arguments. LOG103 (warning): ``logging.exception(...)`` outside an
    ``except`` handler — there is no active exception to log, so the
    traceback is empty; use ``logging.error(...)`` instead, or move
    the call into a handler. LOG104 (info): a logging call whose
    message is built with ``str.format(...)`` — again eager
    formatting; pass the template and the values as arguments.
    LOG105 (info): ``logging.warn(...)`` is deprecated — use
    ``logging.warning(...)`` instead. Best-effort limits: only calls
    of the form ``<name>.<level>(...)`` are recognised, where
    ``<name>`` is a bare name such as ``logging`` or ``logger`` (a
    chained ``logging.getLogger(__name__).info(...)`` call is not);
    LOG103 treats a function defined inside an ``except`` handler as
    outside it, since the handler has finished by the time the
    function runs.
    """
    findings: list[Finding] = []

    _LEVELS = (
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "critical",
        "exception",
        "fatal",
    )

    def _is_logging_call(node: ast.AST) -> tuple[str, ast.expr | None] | None:
        """Return (level, first_arg) for a <name>.<level>(...) call."""
        if not isinstance(node, ast.Call):
            return None
        func = node.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr in _LEVELS
            and isinstance(func.value, ast.Name)
        ):
            return None
        first = node.args[0] if node.args else None
        return (func.attr, first)

    def _is_str_literal(node: ast.AST) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, str)

    def _visit(node: ast.AST, in_except: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # A nested function runs after its enclosing handler has
            # finished, so exception context does not carry into it.
            in_except = False
        if isinstance(node, ast.ExceptHandler):
            for child in ast.iter_child_nodes(node):
                _visit(child, True)
            return
        call = _is_logging_call(node)
        if call is not None:
            level, first = call
            lineno = _real(getattr(node, "lineno", 0))
            if level == "warn":
                findings.append(
                    Finding(
                        changed.path,
                        lineno,
                        "info",
                        "LOG105",
                        "logging.warn() is deprecated — use logging.warning() instead.",
                        "Rename the call to 'warning'; the behaviour is identical.",
                    )
                )
            elif level == "exception" and not in_except:
                findings.append(
                    Finding(
                        changed.path,
                        lineno,
                        "warning",
                        "LOG103",
                        "logging.exception() outside an 'except' handler — there is no active exception to log.",
                        "Use logging.error(...) here, or move the call inside an 'except' handler.",
                    )
                )
            if first is not None:
                if (
                    isinstance(first, ast.BinOp)
                    and isinstance(first.op, ast.Mod)
                    and _is_str_literal(first.left)
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            lineno,
                            "warning",
                            "LOG101",
                            "Logging call formats its message with '%' eagerly — the string is built even when the level is disabled.",
                            "Pass the values as arguments: logging.info('... %s', value).",
                        )
                    )
                elif isinstance(first, ast.JoinedStr):
                    findings.append(
                        Finding(
                            changed.path,
                            lineno,
                            "warning",
                            "LOG102",
                            "Logging call passes an f-string — the message is formatted eagerly even when the level is disabled.",
                            "Pass the template and the values as arguments: logging.info('... %s', value).",
                        )
                    )
                elif (
                    isinstance(first, ast.Call)
                    and isinstance(first.func, ast.Attribute)
                    and first.func.attr == "format"
                    and _is_str_literal(first.func.value)
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            lineno,
                            "info",
                            "LOG104",
                            "Logging call builds its message with str.format() eagerly — the string is built even when the level is disabled.",
                            "Pass the values as arguments: logging.info('... {}', value).",
                        )
                    )
        for child in ast.iter_child_nodes(node):
            _visit(child, in_except)

    _visit(tree, False)
    return findings


def _check_classes(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python class-design rules CLS101–CLS105 (AST-based).

    CLS101 (info): a class that defines attributes but no methods —
    a data-only container; a ``@dataclass`` or ``NamedTuple`` says
    the same thing with less boilerplate. CLS102 (info): an
    ``__init__`` whose whole body is a single ``super().__init__(...)``
    call passing the same arguments through — the method adds
    nothing and can be deleted. CLS103 (info): an instance method
    that never uses ``self`` — it does not need an instance, so it
    should be a ``@staticmethod`` (or a plain function). CLS104
    (warning): a class that defines ``__eq__`` without ``__hash__``
    (or the other way round) — defining ``__eq__`` sets
    ``__hash__`` to ``None``, so instances become unhashable.
    CLS105 (info): a class whose body is only a docstring and/or
    ``pass`` — an empty placeholder left behind. Best-effort
    limits: CLS103 counts a zero-argument ``super()`` call as using
    ``self``, since it only works inside a method; stub methods
    (only a docstring and/or ``pass``), dunder methods and methods
    decorated with ``@staticmethod``, ``@classmethod``,
    ``@property`` or ``@abstractmethod`` are exempt from CLS103;
    CLS102 only fires when every argument passed to ``super()`` is
    one of the ``__init__`` parameters (or there are no extra
    parameters and no arguments), and it skips ``*args`` /
    ``**kwargs`` forwarding.
    """
    findings: list[Finding] = []

    def _is_docstring_or_pass(stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Pass):
            return True
        return (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )

    def _decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        names: set[str] = set()
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name):
                names.add(dec.id)
            elif isinstance(dec, ast.Attribute):
                names.add(dec.attr)
        return names

    def _uses_self(method: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for node in ast.walk(method):
            if isinstance(node, ast.Name) and node.id == "self":
                return True
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "super"
                and not node.args
                and not node.keywords
            ):
                # Zero-argument super() only works inside a method,
                # so it counts as using self.
                return True
        return False

    def _is_redundant_init(
        method: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> bool:
        if method.name != "__init__":
            return False
        body = method.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            # A leading docstring is not a real statement.
            body = body[1:]
        if len(body) != 1:
            return False
        stmt = body[0]
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            return False
        call = stmt.value
        func = call.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr == "__init__"
            and isinstance(func.value, ast.Call)
            and isinstance(func.value.func, ast.Name)
            and func.value.func.id == "super"
        ):
            return False
        if method.args.vararg is not None or method.args.kwarg is not None:
            return False
        if any(kw.arg is None for kw in call.keywords):
            return False
        params = [a.arg for a in method.args.args[1:]]
        params += [a.arg for a in method.args.kwonlyargs]
        passed: list[str] = []
        for arg in call.args:
            if isinstance(arg, ast.Starred) or not isinstance(arg, ast.Name):
                return False
            passed.append(arg.id)
        for kw in call.keywords:
            if not isinstance(kw.value, ast.Name):
                return False
            passed.append(kw.value.id)
        return sorted(passed) == sorted(params)

    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        methods = [
            stmt
            for stmt in node.body
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        attrs = [
            stmt
            for stmt in node.body
            if isinstance(stmt, (ast.Assign, ast.AnnAssign))
        ]
        class_line = _real(getattr(node, "lineno", 0))
        if not methods and attrs:
            findings.append(
                Finding(
                    changed.path,
                    class_line,
                    "info",
                    "CLS101",
                    f"Class '{node.name}' defines attributes but no methods — it is only a data container.",
                    "Use a @dataclass or a NamedTuple instead; they give you __init__ and __eq__ for free.",
                )
            )
        elif not methods and all(_is_docstring_or_pass(s) for s in node.body):
            findings.append(
                Finding(
                    changed.path,
                    class_line,
                    "info",
                    "CLS105",
                    f"Class '{node.name}' is empty — its body is only a docstring and/or 'pass'.",
                    "Delete it if it is a leftover placeholder, or fill in the behaviour it is meant to hold.",
                )
            )
        method_names = {method.name for method in methods}
        if ("__eq__" in method_names) != ("__hash__" in method_names):
            if "__eq__" in method_names:
                message = (
                    f"Class '{node.name}' defines __eq__ but not __hash__ — "
                    "defining __eq__ sets __hash__ to None, so instances become unhashable."
                )
            else:
                message = (
                    f"Class '{node.name}' defines __hash__ but not __eq__ — "
                    "hashing and equality will disagree."
                )
            findings.append(
                Finding(
                    changed.path,
                    class_line,
                    "warning",
                    "CLS104",
                    message,
                    "Define __eq__ and __hash__ together, or neither.",
                )
            )
        for method in methods:
            start = _real(getattr(method, "lineno", 0))
            if _is_redundant_init(method):
                findings.append(
                    Finding(
                        changed.path,
                        start,
                        "info",
                        "CLS102",
                        f"__init__ in '{node.name}' only calls super().__init__() with the same arguments — it adds nothing.",
                        "Delete the method; the parent's __init__ runs anyway.",
                    )
                )
            if (
                method.args.args
                and method.args.args[0].arg == "self"
                and not method.name.startswith("__")
                and not _decorator_names(method)
                & {"staticmethod", "classmethod", "property", "abstractmethod"}
                and not all(_is_docstring_or_pass(s) for s in method.body)
                and not _uses_self(method)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        start,
                        "info",
                        "CLS103",
                        f"Method '{method.name}' never uses 'self' — it does not need an instance.",
                        "Make it a @staticmethod, or move it out of the class as a plain function.",
                    )
                )
    return findings


def _check_functions(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python function-design rules FN101–FN105 (AST-based).

    FN101 (warning): a function that returns a value on some paths
    but falls off the end or returns bare on others — callers get
    ``None`` on the paths that do not return a value. FN102 (info):
    a parameter that is never read in the function body. FN103
    (warning): a ``return`` with a value inside a generator function
    — the value is silently discarded (it only becomes
    ``StopIteration.value``). FN104 (info): a function defined inside
    another function and never referenced there. FN105 (warning): a
    default argument that is a function call — it is evaluated once,
    when the ``def`` statement runs, so every call shares the same
    object. Best-effort limits: FN101 treats a trailing ``if`` /
    ``else`` whose branches both return as returning, but a trailing
    loop or ``try`` is treated as falling off the end; FN102 counts a
    parameter as used if its name is loaded anywhere in the function,
    including inside a nested function (a closure) or in a nested
    function's default value or decorator, and a nested function
    parameter with the same name can mask a genuinely unused outer
    parameter; FN102 skips ``self`` / ``cls``, ``*args`` /
    ``**kwargs``, and stub, ``@overload`` or ``@abstractmethod``
    functions; FN105 flags every call default, including harmless
    ones such as a constant computed once.
    """
    findings: list[Finding] = []

    def _is_stub(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> bool:
        body = node.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            # A leading docstring is not a real statement.
            body = body[1:]
        if not body:
            return True
        if all(
            isinstance(stmt, ast.Pass)
            or (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is Ellipsis
            )
            for stmt in body
        ):
            return True
        return len(body) == 1 and isinstance(body[0], ast.Raise)

    def _decorator_names(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> set[str]:
        names: set[str] = set()
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name):
                names.add(dec.id)
            elif isinstance(dec, ast.Attribute):
                names.add(dec.attr)
        return names

    def _nodes_without_nested(root: ast.AST) -> list[ast.AST]:
        """All nodes under ``root`` except inside nested functions.

        A nested function's own body is skipped (its returns and
        yields belong to it, not to the enclosing function), but a
        lambda body is kept: it has no ``return`` statements and a
        parameter loaded inside it is still a use of the outer one.
        """
        collected: list[ast.AST] = []
        stack: list[ast.AST] = [root]
        while stack:
            node = stack.pop()
            if (
                node is not root
                and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            ):
                continue
            collected.append(node)
            stack.extend(ast.iter_child_nodes(node))
        return collected

    def _block_always_returns(stmts: list[ast.stmt]) -> bool:
        if not stmts:
            return False
        last = stmts[-1]
        if isinstance(last, (ast.Return, ast.Raise)):
            return True
        if isinstance(last, ast.If) and last.orelse:
            return _block_always_returns(last.body) and _block_always_returns(
                last.orelse
            )
        return False

    def _nested_defs(
        func: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
        """Function definitions inside ``func``, at any depth.

        Nested definitions are collected but never descended into,
        so a function defined inside a nested function belongs to
        that nested function, not to ``func``.
        """
        found: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

        def visit(node: ast.AST) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found.append(child)
                elif isinstance(child, ast.stmt):
                    visit(child)

        visit(func)
        return found

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = _real(getattr(node, "lineno", 0))
        own_nodes = _nodes_without_nested(node)
        returns = [n for n in own_nodes if isinstance(n, ast.Return)]
        value_returns = [r for r in returns if r.value is not None]
        bare_returns = [r for r in returns if r.value is None]
        if (
            not _is_stub(node)
            and value_returns
            and (bare_returns or not _block_always_returns(node.body))
        ):
            findings.append(
                Finding(
                    changed.path,
                    start,
                    "warning",
                    "FN101",
                    f"Function '{node.name}' returns a value on some paths but falls off the end or returns bare on others — callers get None on those paths.",
                    "Return an explicit value on every path, or return None deliberately and annotate the function accordingly.",
                )
            )
        yields = [
            n
            for n in own_nodes
            if isinstance(n, (ast.Yield, ast.YieldFrom))
        ]
        if yields:
            for ret in value_returns:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(ret, "lineno", 0)),
                        "warning",
                        "FN103",
                        f"Return with a value inside generator '{node.name}' — the value is silently discarded.",
                        "Yield the value instead, or collect the results and return them from a regular function.",
                    )
                )
        if _is_stub(node) or _decorator_names(node) & {
            "overload",
            "abstractmethod",
        }:
            continue
        used: set[str] = set()
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                used.add(n.id)
            elif isinstance(n, ast.AugAssign) and isinstance(
                n.target, ast.Name
            ):
                # `x += 1` reads x, even though the target is Store.
                used.add(n.target.id)
        params = (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        if params and params[0].arg in ("self", "cls"):
            params = params[1:]
        for param in params:
            if param.arg not in used:
                findings.append(
                    Finding(
                        changed.path,
                        start,
                        "info",
                        "FN102",
                        f"Parameter '{param.arg}' in '{node.name}' is never used.",
                        "Remove it, or use it — an unused parameter misleads callers about what the function needs.",
                    )
                )
        for nested in _nested_defs(node):
            if nested.name not in used:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(nested, "lineno", 0)),
                        "info",
                        "FN104",
                        f"Nested function '{nested.name}' is defined but never used inside '{node.name}'.",
                        "Delete it, or call it where it was meant to run.",
                    )
                )
        positional = list(node.args.posonlyargs) + list(node.args.args)
        defaults = node.args.defaults
        for arg, default in zip(
            positional[len(positional) - len(defaults):] if defaults else [],
            defaults,
        ):
            if isinstance(default, ast.Call):
                findings.append(
                    Finding(
                        changed.path,
                        start,
                        "warning",
                        "FN105",
                        f"Default argument '{arg.arg}' in '{node.name}' is a function call — it is evaluated once, when the function is defined.",
                        "Use None as the default and call the function inside the body, so every call gets a fresh value.",
                    )
                )
        for arg, default in zip(
            node.args.kwonlyargs, node.args.kw_defaults
        ):
            if default is not None and isinstance(default, ast.Call):
                findings.append(
                    Finding(
                        changed.path,
                        start,
                        "warning",
                        "FN105",
                        f"Default argument '{arg.arg}' in '{node.name}' is a function call — it is evaluated once, when the function is defined.",
                        "Use None as the default and call the function inside the body, so every call gets a fresh value.",
                    )
                )
    return findings


def _check_strings(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python string rules STR101–STR105 (AST-based).

    STR101 (info): an f-string with no interpolated values —
    ``f"ready"`` is just a plain string with a needless ``f`` prefix;
    drop the prefix. STR102 (warning): a pure string method called
    as a bare statement, such as ``name.strip()`` — strings are
    immutable, so the new string is built and immediately thrown
    away; assign or return the result. STR103 (info): ``str()``
    called on a string literal — the value is already a string;
    use the literal directly. STR104 (info): two string literals
    joined with ``+`` — merge them into one literal (adjacent
    literals are concatenated by Python anyway). STR105 (warning):
    ``.join()`` called on a single string literal, such as
    ``",".join("abc")`` — join iterates the string character by
    character, producing ``"a,b,c"``, which is almost certainly not
    what was meant; pass a list of strings instead. Best-effort
    limits: STR102 recognises the method name only, since the
    receiver's type cannot be known from a diff fragment, so a
    same-named method on another object that mutates in place would
    be flagged wrongly; STR105 only flags a literal argument, not a
    variable that happens to hold a string.
    """
    findings: list[Finding] = []

    _PURE_STRING_METHODS = frozenset({
        "capitalize", "casefold", "center", "expandtabs", "format",
        "format_map", "join", "ljust", "lower", "lstrip",
        "removeprefix", "removesuffix", "replace", "rjust", "rstrip",
        "strip", "swapcase", "title", "upper", "zfill",
    })

    def _is_str_literal(node: ast.AST) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, str)

    for node in ast.walk(tree):
        # STR101 — f-string with no placeholders.
        if isinstance(node, ast.JoinedStr):
            if not any(
                isinstance(part, ast.FormattedValue) for part in node.values
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "STR101",
                        "f-string with no placeholders — the 'f' prefix does nothing.",
                        "Drop the 'f' prefix and use a plain string.",
                    )
                )
        # STR102 — pure string method result discarded.
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            func = node.value.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in _PURE_STRING_METHODS
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "STR102",
                        f"Result of '.{func.attr}()' is discarded — strings are immutable, so the original is unchanged.",
                        "Assign or return the result, e.g. 'name = name.strip()'.",
                    )
                )
        # STR103 — str() on a string literal.
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "str"
            and len(node.args) == 1
            and not node.keywords
            and _is_str_literal(node.args[0])
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "STR103",
                    "str() called on a string literal — the value is already a string.",
                    "Use the string literal directly.",
                )
            )
        # STR104 — two string literals joined with +.
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and _is_str_literal(node.left)
            and _is_str_literal(node.right)
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "info",
                    "STR104",
                    "Two string literals joined with '+' — merge them into one literal.",
                    "Write a single string literal, or place the literals side by side.",
                )
            )
        # STR105 — .join() on a single string literal.
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and len(node.args) == 1
            and _is_str_literal(node.args[0])
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "STR105",
                    "'.join()' called on a single string — it will join the string character by character.",
                    "Pass a list of strings instead, e.g. ','.join(['a', 'b', 'c']).",
                )
            )
    return findings


def _check_returns(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python return-value rules RET101–RET105 (AST-based).

    RET101 (warning): the result of ``.sort()`` or ``.reverse()``
    used as a value — both sort/reverse the list in place and
    return ``None``, so ``x = items.sort()`` sets ``x`` to ``None``;
    call it on its own line and use the list itself (or ``sorted()``
    for a new list). RET102 (warning): the result of an in-place
    list mutator (``.append()``, ``.extend()``, ``.insert()``,
    ``.remove()``, ``.clear()``) used as a value — they modify the
    list and return ``None``. RET103 (warning): the result of
    ``.update()`` used as a value — it merges in place and returns
    ``None``. RET104 (warning): the result of ``.shuffle()`` used
    as a value — it shuffles in place and returns ``None``.
    RET105 (warning): the result of a set mutator (``.add()``,
    ``.discard()``) used as a value — they modify the set in place
    and return ``None``. "Used as a value" means the call appears
    anywhere except as a bare statement: assigned, returned, nested
    in another expression, and so on. Best-effort limits: the rules
    recognise the method name only, since the receiver's type
    cannot be known from a diff fragment, so a same-named method on
    another object that does return a value would be flagged
    wrongly; RET104 only recognises the attribute form
    (``random.shuffle(...)``), not a bare ``shuffle(...)`` imported
    with ``from random import shuffle``.
    """
    findings: list[Finding] = []

    _NONE_RETURNING = {
        "sort": (
            "RET101",
            "sorts in place and returns None",
            "Call '.sort()' on its own line, then use the list itself — or use sorted() for a new list.",
        ),
        "reverse": (
            "RET101",
            "reverses in place and returns None",
            "Call '.reverse()' on its own line, then use the list itself — or use reversed() for an iterator.",
        ),
        "append": (
            "RET102",
            "modifies the list in place and returns None",
            "Call it on its own line, then use the list itself.",
        ),
        "extend": (
            "RET102",
            "modifies the list in place and returns None",
            "Call it on its own line, then use the list itself.",
        ),
        "insert": (
            "RET102",
            "modifies the list in place and returns None",
            "Call it on its own line, then use the list itself.",
        ),
        "remove": (
            "RET102",
            "modifies the collection in place and returns None",
            "Call it on its own line, then use the collection itself.",
        ),
        "clear": (
            "RET102",
            "modifies the collection in place and returns None",
            "Call it on its own line, then use the collection itself.",
        ),
        "update": (
            "RET103",
            "merges in place and returns None",
            "Call '.update()' on its own line, then use the updated object itself.",
        ),
        "shuffle": (
            "RET104",
            "shuffles in place and returns None",
            "Call '.shuffle()' on its own line, then use the list itself.",
        ),
        "add": (
            "RET105",
            "modifies the set in place and returns None",
            "Call it on its own line, then use the set itself.",
        ),
        "discard": (
            "RET105",
            "modifies the set in place and returns None",
            "Call it on its own line, then use the set itself.",
        ),
    }

    # Calls that stand alone as a bare statement use their result
    # correctly (the in-place change is the point), so they are exempt.
    bare_calls = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
    }

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        entry = _NONE_RETURNING.get(func.attr)
        if entry is None or id(node) in bare_calls:
            continue
        rule, effect, suggestion = entry
        findings.append(
            Finding(
                changed.path,
                _real(getattr(node, "lineno", 0)),
                "warning",
                rule,
                f"Result of '.{func.attr}()' is used as a value — it {effect}.",
                suggestion,
            )
        )
    return findings


def _check_dicts(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python dictionary rules DCT101–DCT105 (AST-based).

    DCT101 (warning): ``d[key] if key in d else default`` — the
    conditional expression looks the key up twice; ``d.get(key,
    default)`` does it in one call (the mirrored ``default if key
    not in d else d[key]`` form is flagged too). DCT102 (warning):
    the same lookup written as an ``if`` / ``else`` that assigns
    ``d[key]`` on one branch and a default on the other — again,
    ``d.get(key, default)`` says it in one line. DCT103 (warning):
    ``if key not in d: d[key] = default`` — ``d.setdefault(key,
    default)`` inserts the default only when the key is missing and
    returns the value either way. DCT104 (info): ``dict()`` with no
    arguments — the empty-dict literal ``{}`` is shorter and
    clearer. DCT105 (warning): ``d[key] = d[key] + 1`` — the
    augmented form ``d[key] += 1`` states the update directly (for
    counting, ``collections.Counter`` may fit even better).
    Best-effort limits: the dict and key are matched by name /
    expression shape only, since their types cannot be known from a
    diff fragment, so a same-shaped pattern on another mapping type
    would be flagged too; DCT102 only recognises a single assignment
    on each branch, and DCT105 only when the right-hand side is a
    binary operation on the very same subscript.
    """
    findings: list[Finding] = []

    def _same_expr(left: ast.expr, right: ast.expr) -> bool:
        # Compare by source shape: ast.dump would also compare the
        # Load/Store context, so `d[key]` as a target would never
        # match `d[key]` as a value.
        return ast.unparse(left) == ast.unparse(right)

    def _subscript_of(expr: ast.expr, container: ast.expr, key: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Subscript)
            and _same_expr(expr.value, container)
            and _same_expr(expr.slice, key)
        )

    def _membership(test: ast.expr) -> tuple[ast.expr, ast.expr, bool] | None:
        """Return (key, container, negated) for `key in d` / `key not in d`."""
        if not isinstance(test, ast.Compare):
            return None
        if len(test.ops) != 1 or len(test.comparators) != 1:
            return None
        op = test.ops[0]
        if isinstance(op, ast.In):
            return test.left, test.comparators[0], False
        if isinstance(op, ast.NotIn):
            return test.left, test.comparators[0], True
        return None

    def _single_assign(body: list[ast.stmt]) -> ast.Assign | None:
        if len(body) != 1 or not isinstance(body[0], ast.Assign):
            return None
        if len(body[0].targets) != 1:
            return None
        return body[0]

    for node in ast.walk(tree):
        # DCT101 — d[key] if key in d else default (and the mirror form).
        if isinstance(node, ast.IfExp):
            membership = _membership(node.test)
            if membership is not None:
                key, container, negated = membership
                lookup = node.orelse if negated else node.body
                if _subscript_of(lookup, container, key):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "DCT101",
                            "Conditional expression looks the key up twice — 'd[key] if key in d else default'.",
                            "Use d.get(key, default) — one lookup, same result.",
                        )
                    )

        # DCT102 / DCT103 — if/else forms of the same patterns.
        if isinstance(node, ast.If):
            membership = _membership(node.test)
            if membership is not None:
                key, container, negated = membership
                body_assign = _single_assign(node.body)
                else_assign = _single_assign(node.orelse)
                if body_assign is not None and else_assign is not None:
                    lookup_assign = else_assign if negated else body_assign
                    default_assign = body_assign if negated else else_assign
                    same_target = _same_expr(
                        lookup_assign.targets[0], default_assign.targets[0]
                    )
                    if same_target and _subscript_of(
                        lookup_assign.value, container, key
                    ):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "DCT102",
                                "If/else assigns d[key] on one branch and a default on the other.",
                                "Use d.get(key, default) — one lookup, same result.",
                            )
                        )
                if negated and body_assign is not None and not node.orelse:
                    target = body_assign.targets[0]
                    if _subscript_of(target, container, key):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "DCT103",
                                "'if key not in d: d[key] = default' — inserting a default by hand.",
                                "Use d.setdefault(key, default) — it inserts only when missing and returns the value.",
                            )
                        )

        # DCT104 — dict() with no arguments.
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "dict"
                and not node.args
                and not node.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "DCT104",
                        "dict() with no arguments — an empty dict in longhand.",
                        "Use the literal {} instead.",
                    )
                )

        # DCT105 — d[key] = d[key] <op> ...
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if (
                isinstance(target, ast.Subscript)
                and isinstance(value, ast.BinOp)
                and _same_expr(value.left, target)
            ):
                op_name = type(value.op).__name__
                symbol = {
                    "Add": "+=",
                    "Sub": "-=",
                    "Mult": "*=",
                    "Div": "/=",
                    "FloorDiv": "//=",
                    "Mod": "%=",
                    "Pow": "**=",
                    "BitOr": "|=",
                    "BitAnd": "&=",
                    "BitXor": "^=",
                    "LShift": "<<=",
                    "RShift": ">>=",
                }.get(op_name)
                if symbol is not None:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "DCT105",
                            "Assigning d[key] from an expression on d[key] itself.",
                            f"Use the augmented form 'd[key] {symbol} ...' — for counting, collections.Counter may fit even better.",
                        )
                    )

    return findings


def _check_lists(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python list rules LST101\u2013LST105 (AST-based).

    LST101 (info): ``list()`` with no arguments \u2014 the empty-list
    literal ``[]`` is shorter and clearer. LST102 (warning): an
    identity list comprehension, ``[x for x in items]`` \u2014 it
    copies the iterable element for element without changing
    anything, so ``list(items)`` says the same thing in one call.
    LST103 (warning): ``items = items + [extra]`` \u2014 building a
    new list just to add to it; ``items.append(extra)`` (or
    ``items.extend([...])`` / ``items += [...]``) updates in place.
    LST104 (warning): ``sorted(items)[0]`` or ``sorted(items)[-1]``
    \u2014 sorting the whole list to read one end; ``min(items)`` /
    ``max(items)`` find it in a single pass. LST105 (warning):
    ``items.count(value) > 0`` (or the ``>= 1`` / ``== 0`` forms)
    \u2014 counting every match just to ask whether one exists;
    ``value in items`` (or ``value not in items``) stops at the
    first match.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment, so a same-shaped
    pattern on another sequence type would be flagged too; LST102
    only recognises a single-generator comprehension whose element
    is exactly the loop variable, LST103 only the ``x = x + [...]``
    form with a list literal on the right, LST104 only the constant
    indexes ``0`` and ``-1`` on a bare ``sorted(...)`` call, and
    LST105 only a ``.count(...)`` call compared against the
    constants ``0`` or ``1``.
    """
    findings: list[Finding] = []

    def _const_int(expr: ast.expr) -> int | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
            return expr.value
        if (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, ast.USub)
            and isinstance(expr.operand, ast.Constant)
            and isinstance(expr.operand.value, int)
        ):
            return -expr.operand.value
        return None

    for node in ast.walk(tree):
        # LST101 \u2014 list() with no arguments.
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "list"
                and not node.args
                and not node.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "LST101",
                        "list() with no arguments \u2014 an empty list in longhand.",
                        "Use the literal [] instead.",
                    )
                )

        # LST102 \u2014 [x for x in items] identity comprehension.
        if isinstance(node, ast.ListComp) and len(node.generators) == 1:
            gen = node.generators[0]
            if (
                not gen.ifs
                and not gen.is_async
                and isinstance(gen.target, ast.Name)
                and isinstance(node.elt, ast.Name)
                and node.elt.id == gen.target.id
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "LST102",
                        "Identity comprehension '[x for x in items]' copies the iterable unchanged.",
                        "Use list(items) \u2014 same copy, one call.",
                    )
                )

        # LST103 \u2014 items = items + [...]
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.BinOp)
                and isinstance(value.op, ast.Add)
                and isinstance(value.left, ast.Name)
                and value.left.id == target.id
                and isinstance(value.right, ast.List)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "LST103",
                        "Rebuilding the list with 'items = items + [...]' just to add to it.",
                        "Use items.append(...) / items.extend([...]) / items += [...] \u2014 update in place instead.",
                    )
                )

        # LST104 \u2014 sorted(items)[0] / sorted(items)[-1]
        if isinstance(node, ast.Subscript):
            call = node.value
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "sorted"
            ):
                index = _const_int(node.slice)
                if index == 0:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "LST104",
                            "sorted(items)[0] sorts the whole list to read the smallest value.",
                            "Use min(items) \u2014 one pass, no sort.",
                        )
                    )
                elif index == -1:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "LST104",
                            "sorted(items)[-1] sorts the whole list to read the largest value.",
                            "Use max(items) \u2014 one pass, no sort.",
                        )
                    )

        # LST105 \u2014 items.count(value) compared against 0 or 1.
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            left = node.left
            if (
                isinstance(left, ast.Call)
                and isinstance(left.func, ast.Attribute)
                and left.func.attr == "count"
            ):
                const = _const_int(node.comparators[0])
                op = node.ops[0]
                if (isinstance(op, ast.Gt) and const == 0) or (
                    isinstance(op, ast.GtE) and const == 1
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "LST105",
                            "items.count(value) compared to ask whether the value exists \u2014 it scans the whole list.",
                            "Use 'value in items' \u2014 it stops at the first match.",
                        )
                    )
                elif isinstance(op, ast.Eq) and const == 0:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "LST105",
                            "items.count(value) == 0 asks whether the value is missing by scanning the whole list.",
                            "Use 'value not in items' \u2014 it stops at the first match.",
                        )
                    )

    return findings


def _check_loops(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python loop rules LOP101–LOP105 (AST-based).

    LOP101 (info): a ``for`` loop variable that is never used in
    the loop body — the loop only counts or repeats, so ``_``
    (or a name starting with ``_``) says that plainly. LOP102
    (warning): ``while True:`` with no ``break``, ``return`` or
    ``raise`` that can leave it — an infinite loop. LOP103
    (warning): a loop ``else`` clause with no ``break`` in the
    body — the ``else`` always runs, which misleads readers who
    expect it to mean "no break happened". LOP104 (warning):
    ``for i in range(...)`` where the body subscripts with ``i``
    (``items[i]``) — ``enumerate`` gives the index and the value
    together. LOP105 (warning): a loop whose body is only
    ``pass`` — the loop does nothing at all.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment; LOP101 only
    recognises a single-name loop target and counts a name loaded
    anywhere in the body (including nested functions) as used,
    LOP102/LOP103 only count a ``break`` at the loop's own level
    (a break inside a nested loop leaves the outer loop running)
    and ignore exits inside nested function or class definitions,
    LOP104 only recognises ``range(...)`` with one or two
    arguments (a step argument has no ``enumerate`` equivalent),
    and LOP105 ignores a leading string-literal statement before
    the ``pass``.
    """
    findings: list[Finding] = []

    def _own_exits(stmts: list[ast.stmt]) -> tuple[bool, bool]:
        """Return (has_own_break, has_return_or_raise) for a loop body.

        A break counts only at this loop's own level; return/raise
        count even inside nested loops, but nothing inside a nested
        function or class definition counts for either.
        """
        has_break = False
        has_exit = False

        def _visit(node: ast.AST, in_nested_loop: bool) -> None:
            nonlocal has_break, has_exit
            if isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
            ):
                return
            if isinstance(node, ast.Break) and not in_nested_loop:
                has_break = True
                return
            if isinstance(node, (ast.Return, ast.Raise)):
                has_exit = True
                return
            nested = in_nested_loop or isinstance(
                node, (ast.For, ast.AsyncFor, ast.While)
            )
            for child in ast.iter_child_nodes(node):
                _visit(child, nested)

        for stmt in stmts:
            _visit(stmt, False)
        return has_break, has_exit

    def _loaded_names(stmts: list[ast.stmt]) -> set[str]:
        names: set[str] = set()
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    names.add(sub.id)
        return names

    def _is_pass_only(stmts: list[ast.stmt]) -> bool:
        body = list(stmts)
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        return len(body) == 1 and isinstance(body[0], ast.Pass)

    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.AsyncFor)):
            lineno = _real(getattr(node, "lineno", 0))
            # LOP101 — loop variable never used.
            if (
                isinstance(node.target, ast.Name)
                and not node.target.id.startswith("_")
                and node.target.id not in _loaded_names(node.body + node.orelse)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        lineno,
                        "info",
                        "LOP101",
                        f"Loop variable '{node.target.id}' is never used in the loop body.",
                        "Name it '_' (or start it with '_') to show the value is not needed.",
                    )
                )
            # LOP104 — for i in range(...) with items[i] in the body.
            if (
                isinstance(node.target, ast.Name)
                and isinstance(node.iter, ast.Call)
                and isinstance(node.iter.func, ast.Name)
                and node.iter.func.id == "range"
                and 1 <= len(node.iter.args) <= 2
                and not node.iter.keywords
            ):
                var = node.target.id
                indexed = False
                for stmt in node.body:
                    for sub in ast.walk(stmt):
                        if (
                            isinstance(sub, ast.Subscript)
                            and isinstance(sub.slice, ast.Name)
                            and sub.slice.id == var
                        ):
                            indexed = True
                            break
                    if indexed:
                        break
                if indexed:
                    findings.append(
                        Finding(
                            changed.path,
                            lineno,
                            "warning",
                            "LOP104",
                            f"'for {var} in range(...)' only to subscript with {var} — the index is doing all the work.",
                            "Use enumerate(...) — it gives the index and the value together.",
                        )
                    )

        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            lineno = _real(getattr(node, "lineno", 0))
            # LOP105 — loop body is only pass.
            if _is_pass_only(node.body):
                findings.append(
                    Finding(
                        changed.path,
                        lineno,
                        "warning",
                        "LOP105",
                        "Loop body is only 'pass' — the loop does nothing.",
                        "Remove the loop, or put the intended work in the body.",
                    )
                )
            # LOP103 — loop else with no break in the body.
            if node.orelse:
                has_break, _ = _own_exits(node.body)
                if not has_break:
                    findings.append(
                        Finding(
                            changed.path,
                            lineno,
                            "warning",
                            "LOP103",
                            "Loop 'else' with no 'break' in the body — the else always runs.",
                            "Dedent the else block, or add the break it was written for.",
                        )
                    )

        # LOP102 — while True with no way out.
        if isinstance(node, ast.While):
            if isinstance(node.test, ast.Constant) and node.test.value is True:
                has_break, has_exit = _own_exits(node.body)
                if not has_break and not has_exit:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "LOP102",
                            "'while True:' with no break, return or raise — the loop never ends.",
                            "Add the exit the loop was written for, or give it a real condition.",
                        )
                    )

    return findings


def _check_sets(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python set rules SET101–SET105 (AST-based).

    SET101 (info): ``set([])`` or ``set(())`` — an empty set built
    from an empty literal; plain ``set()`` says the same thing
    (there is no empty-set literal, since ``{}`` is a dict).
    SET102 (warning): ``set([...])`` or ``set((...))`` with a
    non-empty list/tuple literal — the set literal ``{...}`` is
    shorter and clearer. SET103 (warning): an identity set
    comprehension, ``{x for x in items}`` — it copies the iterable
    element for element without changing anything, so
    ``set(items)`` says the same thing in one call. SET104
    (warning): ``s = s | {x}`` or ``s = s.union(...)`` — building
    a new set just to add to it; ``s.add(x)`` (or
    ``s.update(...)`` / ``s |= ...``) updates in place. SET105
    (warning): ``if x in s: s.remove(x)`` — guarding ``remove``
    with a membership test; ``s.discard(x)`` removes the value if
    present and does nothing otherwise, in one call.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment, so a same-shaped
    pattern on another type would be flagged too; SET101/SET102
    only recognise a bare ``set(...)`` call with a single
    list/tuple literal argument, SET103 only a single-generator
    comprehension whose element is exactly the loop variable,
    SET104 only the ``s = s | ...`` / ``s = s.union(...)`` forms
    assigned back to the same name, and SET105 only a single
    ``remove`` call as the whole ``if`` body, matched to the
    membership test by unparsed expression text.
    """
    findings: list[Finding] = []

    for node in ast.walk(tree):
        # SET101 / SET102 — set(...) on a list/tuple literal.
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "set"
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], (ast.List, ast.Tuple))
            ):
                if not node.args[0].elts:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "info",
                            "SET101",
                            "set([]) builds an empty set from an empty literal.",
                            "Use set() — there is no empty-set literal ({} is a dict).",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "SET102",
                            "set([...]) wraps a literal in a set() call.",
                            "Use the set literal {...} instead.",
                        )
                    )

        # SET103 — {x for x in items} identity comprehension.
        if isinstance(node, ast.SetComp) and len(node.generators) == 1:
            gen = node.generators[0]
            if (
                not gen.ifs
                and not gen.is_async
                and isinstance(gen.target, ast.Name)
                and isinstance(node.elt, ast.Name)
                and node.elt.id == gen.target.id
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SET103",
                        "Identity comprehension '{x for x in items}' copies the iterable unchanged.",
                        "Use set(items) — same copy, one call.",
                    )
                )

        # SET104 — s = s | {...} / s = s.union(...)
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if isinstance(target, ast.Name):
                rebuilt = False
                if (
                    isinstance(value, ast.BinOp)
                    and isinstance(value.op, ast.BitOr)
                    and isinstance(value.left, ast.Name)
                    and value.left.id == target.id
                ):
                    rebuilt = True
                elif (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Attribute)
                    and value.func.attr == "union"
                    and isinstance(value.func.value, ast.Name)
                    and value.func.value.id == target.id
                ):
                    rebuilt = True
                if rebuilt:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "SET104",
                            "Rebuilding the set with 's = s | {...}' / 's = s.union(...)' just to add to it.",
                            "Use s.add(...) / s.update(...) / s |= ... — update in place instead.",
                        )
                    )

        # SET105 — if x in s: s.remove(x)
        if isinstance(node, ast.If) and not node.orelse and len(node.body) == 1:
            test = node.test
            stmt = node.body[0]
            if (
                isinstance(test, ast.Compare)
                and len(test.ops) == 1
                and len(test.comparators) == 1
                and isinstance(test.ops[0], ast.In)
                and isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Attribute)
                and stmt.value.func.attr == "remove"
                and len(stmt.value.args) == 1
                and not stmt.value.keywords
            ):
                try:
                    same_set = ast.unparse(stmt.value.func.value) == ast.unparse(
                        test.comparators[0]
                    )
                    same_value = ast.unparse(stmt.value.args[0]) == ast.unparse(
                        test.left
                    )
                except Exception:
                    same_set = same_value = False
                if same_set and same_value:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "SET105",
                            "'if x in s: s.remove(x)' guards remove() with a membership test.",
                            "Use s.discard(x) — it removes the value if present and does nothing otherwise.",
                        )
                    )

    return findings


def _check_comparisons(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python comparison rules CMP101–CMP105 (AST-based).

    CMP101 (warning): ``not (a == b)`` / ``not (a != b)`` — an
    equality comparison wrapped in ``not``; the flipped operator
    (``a != b`` / ``a == b``) says the same thing directly.
    CMP102 (warning): ``a == b or a == c`` — the same operand
    compared for equality again and again; one membership test,
    ``a in (b, c)``, says it in one comparison. CMP103 (warning):
    ``a != b and a != c`` — the mirror image; ``a not in (b, c)``
    says it in one comparison. CMP104 (warning): ``a < b and
    b < c`` — two comparisons sharing a middle value spell out a
    chain by hand; the chained form ``a < b < c`` evaluates the
    middle value once. CMP105 (warning): ``a == 1 and a == 2`` —
    one value cannot equal two different constants at once, so
    the whole condition can never be true.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment, so a same-shaped
    pattern on another type would be flagged too; comparisons
    against the singletons ``None`` / ``True`` / ``False`` are
    left to STY005 and never flagged here; CMP101 only
    recognises a single ``==`` / ``!=`` comparison directly
    under ``not``, CMP102/CMP103/CMP105 only a flat ``or`` /
    ``and`` whose every value is a single-operator comparison
    with the same left operand (matched by unparsed expression
    text), CMP104 only exactly two comparisons in the same
    direction sharing the middle expression, and CMP105 only
    constant comparators that differ by value.
    """
    findings: list[Finding] = []

    def _is_singleton(expr: ast.expr) -> bool:
        return isinstance(expr, ast.Constant) and (
            expr.value is None or expr.value is True or expr.value is False
        )

    def _same_text(left: ast.expr, right: ast.expr) -> bool:
        try:
            return ast.unparse(left) == ast.unparse(right)
        except Exception:
            return False

    def _single_compare(node: ast.AST, op_types) -> ast.Compare | None:
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and len(node.comparators) == 1
            and isinstance(node.ops[0], op_types)
        ):
            return node
        return None

    for node in ast.walk(tree):
        # CMP101 — not (a == b) / not (a != b)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            compare = _single_compare(node.operand, (ast.Eq, ast.NotEq))
            if compare is not None and not (
                _is_singleton(compare.left)
                or _is_singleton(compare.comparators[0])
            ):
                if isinstance(compare.ops[0], ast.Eq):
                    written, replacement = "not (a == b)", "a != b"
                else:
                    written, replacement = "not (a != b)", "a == b"
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "CMP101",
                        f"'{written}' negates an equality comparison.",
                        f"Use '{replacement}' — the flipped operator says it directly.",
                    )
                )

        if not isinstance(node, ast.BoolOp):
            continue

        # CMP102 — a == b or a == c
        # CMP103 — a != b and a != c
        # CMP105 — a == 1 and a == 2 (never true)
        if len(node.values) >= 2:
            compares = [
                _single_compare(value, (ast.Eq, ast.NotEq))
                for value in node.values
            ]
            if all(compare is not None for compare in compares):
                first = compares[0]
                same_left = all(
                    _same_text(compare.left, first.left)
                    for compare in compares
                )
                no_singletons = not _is_singleton(first.left) and all(
                    not _is_singleton(compare.comparators[0])
                    for compare in compares
                )
                if same_left and no_singletons:
                    ops = {type(compare.ops[0]) for compare in compares}
                    if isinstance(node.op, ast.Or) and ops == {ast.Eq}:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "CMP102",
                                "'a == b or a == c' repeats the same operand in every comparison.",
                                "Use 'a in (b, c)' — one membership test instead of repeated equality.",
                            )
                        )
                    elif isinstance(node.op, ast.And) and ops == {ast.NotEq}:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "CMP103",
                                "'a != b and a != c' repeats the same operand in every comparison.",
                                "Use 'a not in (b, c)' — one membership test instead of repeated inequality.",
                            )
                        )
                    elif isinstance(node.op, ast.And) and ops == {ast.Eq}:
                        constants = [
                            compare.comparators[0].value
                            for compare in compares
                            if isinstance(compare.comparators[0], ast.Constant)
                        ]
                        if len(constants) == len(compares) and any(
                            constants[0] != other for other in constants[1:]
                        ):
                            findings.append(
                                Finding(
                                    changed.path,
                                    _real(getattr(node, "lineno", 0)),
                                    "warning",
                                    "CMP105",
                                    "'a == 1 and a == 2' can never be true — one value cannot equal two different constants.",
                                    "Check the logic: use 'or' if either value is acceptable, or compare against a single value.",
                                )
                            )

        # CMP104 — a < b and b < c
        if isinstance(node.op, ast.And) and len(node.values) == 2:
            first = _single_compare(
                node.values[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE)
            )
            second = _single_compare(
                node.values[1], (ast.Lt, ast.LtE, ast.Gt, ast.GtE)
            )
            if first is not None and second is not None:
                first_less = isinstance(first.ops[0], (ast.Lt, ast.LtE))
                second_less = isinstance(second.ops[0], (ast.Lt, ast.LtE))
                if first_less == second_less and _same_text(
                    first.comparators[0], second.left
                ):
                    symbol = "<" if first_less else ">"
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "CMP104",
                            f"'a {symbol} b and b {symbol} c' spells out a chained comparison by hand.",
                            f"Use the chained form 'a {symbol} b {symbol} c' — Python evaluates the middle value once.",
                        )
                    )

    return findings


def _check_conditionals(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python conditional rules CND101–CND105 (AST-based).

    CND101 (warning): ``x if cond else x`` — both branches of the
    conditional expression produce the same value, so the test
    decides nothing; the value on its own says it. CND102
    (warning): ``if cond: return True`` with ``else: return
    False`` (or the mirror image) — the branches only restate the
    test; return the test itself (or its negation). CND103
    (warning): the same restatement written as an assignment,
    ``if cond: flag = True`` with ``else: flag = False`` — assign
    the test itself. CND104 (warning): an ``else`` branch whose
    body is only ``pass`` — the branch does nothing, so the whole
    ``else`` can go. CND105 (warning): an ``if`` branch whose body
    is only ``pass`` with a real ``else`` — invert the test and
    keep only the real branch.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment; CND101 matches
    the two branches by unparsed expression text, CND102/CND103
    only recognise a single statement per branch (one ``return``
    of a ``True`` / ``False`` constant, or one assignment of a
    ``True`` / ``False`` constant to a single plain name),
    CND104/CND105 only a branch body that is exactly one
    ``pass``, and an ``elif`` chain (an ``if`` nested in the
    ``else``) is never flagged by CND102–CND105, since its
    ``else`` is not a plain else.
    """
    findings: list[Finding] = []

    def _same_text(left: ast.expr, right: ast.expr) -> bool:
        try:
            return ast.unparse(left) == ast.unparse(right)
        except Exception:
            return False

    def _bool_constant(expr: ast.expr | None) -> bool | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, bool):
            return expr.value
        return None

    def _is_pass_only(body: list[ast.stmt]) -> bool:
        return len(body) == 1 and isinstance(body[0], ast.Pass)

    def _is_elif(node: ast.If) -> bool:
        return len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If)

    # The `if` nodes that are themselves an `elif` link of a chain.
    elif_links = {
        id(node.orelse[0])
        for node in ast.walk(tree)
        if isinstance(node, ast.If) and _is_elif(node)
    }

    for node in ast.walk(tree):
        # CND101 — x if cond else x
        if isinstance(node, ast.IfExp) and _same_text(node.body, node.orelse):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "CND101",
                    "'x if cond else x' returns the same value on both branches — the test decides nothing.",
                    "Use the value on its own, or make the two branches differ.",
                )
            )

        if not isinstance(node, ast.If):
            continue
        if _is_elif(node) or id(node) in elif_links:
            continue

        # CND102 — if cond: return True / else: return False
        # CND103 — if cond: flag = True / else: flag = False
        if len(node.body) == 1 and len(node.orelse) == 1:
            first, second = node.body[0], node.orelse[0]
            if isinstance(first, ast.Return) and isinstance(second, ast.Return):
                first_value = _bool_constant(first.value)
                second_value = _bool_constant(second.value)
                if (
                    first_value is not None
                    and second_value is not None
                    and first_value is not second_value
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "CND102",
                            "'if cond: return True' with 'else: return False' only restates the test.",
                            "Return the test itself: 'return cond' (or 'return not cond' when the branches are swapped).",
                        )
                    )
            elif isinstance(first, ast.Assign) and isinstance(second, ast.Assign):
                if (
                    len(first.targets) == 1
                    and len(second.targets) == 1
                    and isinstance(first.targets[0], ast.Name)
                    and isinstance(second.targets[0], ast.Name)
                    and first.targets[0].id == second.targets[0].id
                ):
                    first_value = _bool_constant(first.value)
                    second_value = _bool_constant(second.value)
                    if (
                        first_value is not None
                        and second_value is not None
                        and first_value is not second_value
                    ):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "CND103",
                                "'if cond: flag = True' with 'else: flag = False' only restates the test.",
                                "Assign the test itself: 'flag = cond' (or 'flag = not cond' when the branches are swapped).",
                            )
                        )

        # CND104 — else: pass
        if node.orelse and _is_pass_only(node.orelse):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "CND104",
                    "The 'else' branch is only 'pass' — it does nothing.",
                    "Remove the 'else' branch.",
                )
            )

        # CND105 — if cond: pass / else: <real work>
        if (
            _is_pass_only(node.body)
            and node.orelse
            and not _is_pass_only(node.orelse)
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "CND105",
                    "The 'if' branch is only 'pass' — all the work sits in the 'else'.",
                    "Invert the test ('if not cond:') and keep only the real branch.",
                )
            )

    return findings


def _check_numbers(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python number rules NUM101–NUM105 (AST-based).

    NUM101 (warning): identity arithmetic — ``x + 0``, ``x - 0``,
    ``x * 1``, ``x / 1``, ``x // 1`` and ``x ** 1`` (and the
    mirrored ``0 + x`` / ``1 * x``) return the value unchanged, so
    the operation decides nothing; the value on its own says it.
    NUM102 (warning): ``x * 0`` (or ``0 * x``) — multiplying by
    zero always gives zero (an empty sequence for sequences), so
    the other operand never matters. NUM103 (warning): unary
    ``+x`` — the unary plus leaves a number unchanged; drop it.
    NUM104 (warning): ``abs(x) >= 0`` is always true and
    ``abs(x) < 0`` is always false (and the mirrored
    ``0 <= abs(x)`` / ``0 > abs(x)``) — an absolute value is
    never negative, so the test decides nothing. NUM105
    (warning): ``x == 0.1`` / ``x != 1.5`` — comparing against a
    float literal with ``==`` / ``!=`` is a precision trap, since
    most decimal fractions have no exact binary form; compare
    with ``math.isclose()`` instead.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment; NUM101/NUM102
    only recognise a bare numeric constant (``0`` / ``1``,
    including ``0.0`` / ``1.0``) on one side of the operation
    with a non-constant value on the other, so constant folding
    such as ``1 + 0`` is left alone; NUM103 only flags a unary
    plus on a non-constant operand; NUM104 only recognises the
    bare ``abs(...)`` name against the constant ``0`` in a
    single comparison; NUM105 only recognises a single
    ``==`` / ``!=`` comparison with a float literal on one side.
    """
    findings: list[Finding] = []

    def _number_constant(expr: ast.expr) -> float | None:
        if (
            isinstance(expr, ast.Constant)
            and isinstance(expr.value, (int, float))
            and not isinstance(expr.value, bool)
        ):
            return float(expr.value)
        return None

    def _is_float_literal(expr: ast.expr) -> bool:
        return isinstance(expr, ast.Constant) and isinstance(expr.value, float)

    def _is_abs_call(expr: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "abs"
            and len(expr.args) == 1
            and not expr.keywords
        )

    for node in ast.walk(tree):
        # NUM101 / NUM102 — identity arithmetic and multiply-by-zero
        if isinstance(node, ast.BinOp):
            left_const = _number_constant(node.left)
            right_const = _number_constant(node.right)
            # Constant folding (both sides constant) is left alone.
            if left_const is None or right_const is None:
                identity = False
                zero = False
                if isinstance(node.op, ast.Add):
                    identity = left_const == 0 or right_const == 0
                elif isinstance(node.op, ast.Sub):
                    identity = right_const == 0
                elif isinstance(node.op, ast.Mult):
                    identity = left_const == 1 or right_const == 1
                    zero = left_const == 0 or right_const == 0
                elif isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Pow)):
                    identity = right_const == 1
                if identity:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "NUM101",
                            "Identity arithmetic ('x + 0', 'x * 1') returns the value unchanged.",
                            "Use the value on its own.",
                        )
                    )
                elif zero:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "NUM102",
                            "'x * 0' is always zero — the other operand never matters.",
                            "Use 0 (or an empty sequence) directly, or fix the multiplier.",
                        )
                    )

        # NUM103 — unary +x
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
            if not isinstance(node.operand, ast.Constant):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NUM103",
                        "Unary '+' leaves a number unchanged.",
                        "Drop the '+' sign.",
                    )
                )

        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and len(node.comparators) == 1
        ):
            left, right = node.left, node.comparators[0]
            op = node.ops[0]

            # NUM104 — abs(x) >= 0 / abs(x) < 0 (and mirrored forms)
            always: bool | None = None
            if _is_abs_call(left) and _number_constant(right) == 0:
                if isinstance(op, ast.GtE):
                    always = True
                elif isinstance(op, ast.Lt):
                    always = False
            elif _is_abs_call(right) and _number_constant(left) == 0:
                if isinstance(op, ast.LtE):
                    always = True
                elif isinstance(op, ast.Gt):
                    always = False
            if always is not None:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NUM104",
                        f"This comparison with abs() is always {'true' if always else 'false'} — an absolute value is never negative.",
                        "Remove the test, or compare against the value you actually mean.",
                    )
                )

            # NUM105 — x == 0.1 / x != 1.5
            if isinstance(op, (ast.Eq, ast.NotEq)) and (
                _is_float_literal(left) or _is_float_literal(right)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "NUM105",
                        "Comparing against a float literal with '==' / '!=' is a precision trap.",
                        "Compare with math.isclose() instead.",
                    )
                )

    return findings


def _check_booleans(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python boolean rules BOL101–BOL105 (AST-based).

    BOL101 (warning): ``x is True`` / ``x is False`` (and the
    ``is not`` forms) — an identity comparison against ``True`` /
    ``False`` only matches the exact singleton, while truthiness
    is almost always what is meant; use the value directly in
    the test. BOL102 (warning): ``bool(x)`` used directly as a
    test (the test of an ``if`` / ``while`` / conditional
    expression, or directly under ``not``) — the test already
    uses truthiness, so the ``bool()`` call adds nothing.
    BOL103 (warning): ``not not x`` — a double negation; use
    ``bool(x)`` when a real boolean is needed, or the value
    itself in a test. BOL104 (warning): ``x and True`` /
    ``x or False`` (either side) — the constant is the identity
    for the operator, so it never changes the outcome. BOL105
    (warning): ``x or True`` / ``x and False`` (either side) —
    the constant absorbs the expression, so it is always truthy
    (``or True``) or always falsy (``and False``) and the other
    operand never matters.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment; BOL101 only
    recognises a single ``is`` / ``is not`` comparison with the
    ``True`` / ``False`` constant on one side and a non-constant
    value on the other (``==`` / ``!=`` against singletons is
    STY005's job, and constant folding such as ``True is True``
    is left alone); BOL102 only recognises the bare ``bool(...)``
    name with exactly one argument in a test position; BOL104 /
    BOL105 only recognise a two-operand ``and`` / ``or`` with a
    ``True`` / ``False`` constant on one side and a non-constant
    value on the other.
    """
    findings: list[Finding] = []

    def _bool_constant(expr: ast.expr) -> bool | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, bool):
            return expr.value
        return None

    def _is_bool_call(expr: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "bool"
            and len(expr.args) == 1
            and not expr.keywords
        )

    for node in ast.walk(tree):
        # BOL101 — x is True / x is False (and is not forms)
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and len(node.comparators) == 1
            and isinstance(node.ops[0], (ast.Is, ast.IsNot))
        ):
            left, right = node.left, node.comparators[0]
            const = _bool_constant(left)
            other = right
            if const is None:
                const = _bool_constant(right)
                other = left
            if const is not None and not isinstance(other, ast.Constant):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "BOL101",
                        f"'is {const}' only matches the exact {const} singleton — truthiness is usually what is meant.",
                        "Use the value directly in the test (or 'not value' for the negative form).",
                    )
                )

        # BOL102 — bool(x) used directly as a test
        test: ast.expr | None = None
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            test = node.test
        if test is not None and _is_bool_call(test):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "BOL102",
                    "'bool(...)' as a test adds nothing — the test already uses truthiness.",
                    "Drop the bool() call and test the value directly.",
                )
            )
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.Not)
            and _is_bool_call(node.operand)
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "BOL102",
                    "'not bool(...)' adds nothing — 'not' already uses truthiness.",
                    "Drop the bool() call: 'not value'.",
                )
            )

        # BOL103 — not not x
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.Not)
            and isinstance(node.operand, ast.UnaryOp)
            and isinstance(node.operand.op, ast.Not)
        ):
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "BOL103",
                    "'not not' is a double negation.",
                    "Use bool(value) when a real boolean is needed, or the value itself in a test.",
                )
            )

        # BOL104 / BOL105 — and / or with a True / False constant
        if isinstance(node, ast.BoolOp) and len(node.values) == 2:
            first, second = node.values
            const = _bool_constant(first)
            other = second
            if const is None:
                const = _bool_constant(second)
                other = first
            if const is not None and not isinstance(other, ast.Constant):
                if isinstance(node.op, ast.And):
                    if const is True:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "BOL104",
                                "'x and True' — the True never changes the outcome.",
                                "Use the value on its own.",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "BOL105",
                                "'x and False' is always falsy — the other operand never matters.",
                                "Use False directly, or fix the operand.",
                            )
                        )
                elif isinstance(node.op, ast.Or):
                    if const is False:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "BOL104",
                                "'x or False' — the False never changes the outcome.",
                                "Use the value on its own.",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "warning",
                                "BOL105",
                                "'x or True' is always truthy — the other operand never matters.",
                                "Use True directly, or fix the operand.",
                            )
                        )

    return findings


def _check_tuples(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python tuple rules TUP101–TUP105 (AST-based).

    TUP101 (info): ``tuple()`` with no arguments — the empty-tuple
    literal ``()`` is shorter and clearer. TUP102 (warning):
    ``tuple([...])`` / ``tuple((...))`` — building a tuple from a
    list or tuple literal just to convert it; the tuple display
    ``(...)`` says the same thing directly. TUP103 (warning): an
    identity generator, ``tuple(x for x in items)`` — it copies
    the iterable element for element without changing anything,
    so ``tuple(items)`` says the same thing in one call. TUP104
    (warning): ``items = items + (extra,)`` — rebuilding the
    tuple just to add to it; ``items += (extra,)`` is the
    augmented form of the same rebinding. TUP105 (warning):
    ``(first, second, third)[1]`` — indexing a tuple literal
    with a constant index just to read one element back out;
    use the element directly.
    Best-effort limits: names and expression shapes only, since
    types cannot be known from a diff fragment; TUP102 only
    recognises a bare ``tuple(...)`` call with a single list or
    tuple literal argument, TUP103 only a single-generator
    generator expression whose element is exactly the loop
    variable, TUP104 only the ``x = x + (...)`` form with a
    tuple literal on the right, and TUP105 only a constant
    integer index (including negative indexes) into a tuple
    literal whose elements are all plain expressions.
    """
    findings: list[Finding] = []

    def _const_int(expr: ast.expr) -> int | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
            return expr.value
        if (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, ast.USub)
            and isinstance(expr.operand, ast.Constant)
            and isinstance(expr.operand.value, int)
        ):
            return -expr.operand.value
        return None

    for node in ast.walk(tree):
        # TUP101 — tuple() with no arguments.
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "tuple"
                and not node.args
                and not node.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "TUP101",
                        "tuple() with no arguments — an empty tuple in longhand.",
                        "Use the literal () instead.",
                    )
                )

            # TUP102 — tuple([...]) / tuple((...)) literal argument.
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "tuple"
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], (ast.List, ast.Tuple))
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "TUP102",
                        "tuple(...) built from a literal just to convert it.",
                        "Use the tuple display (...) directly.",
                    )
                )

            # TUP103 — tuple(x for x in items) identity generator.
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "tuple"
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], ast.GeneratorExp)
                and len(node.args[0].generators) == 1
            ):
                gen = node.args[0].generators[0]
                if (
                    not gen.ifs
                    and not gen.is_async
                    and isinstance(gen.target, ast.Name)
                    and isinstance(node.args[0].elt, ast.Name)
                    and node.args[0].elt.id == gen.target.id
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "TUP103",
                            "Identity generator 'tuple(x for x in items)' copies the iterable unchanged.",
                            "Use tuple(items) — same copy, one call.",
                        )
                    )

        # TUP104 — items = items + (extra,)
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.BinOp)
                and isinstance(value.op, ast.Add)
                and isinstance(value.left, ast.Name)
                and value.left.id == target.id
                and isinstance(value.right, ast.Tuple)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "TUP104",
                        "Rebuilding the tuple with 'items = items + (...)' just to add to it.",
                        "Use items += (...) — the augmented form of the same rebinding.",
                    )
                )

        # TUP105 — (first, second, third)[1] constant index into a literal.
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Tuple):
            index = _const_int(node.slice)
            if index is not None and node.value.elts:
                size = len(node.value.elts)
                if -size <= index < size:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "TUP105",
                            "Indexing a tuple literal with a constant index just to read one element back out.",
                            "Use the element directly instead of building the tuple first.",
                        )
                    )

    return findings


def _check_files(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python file-I/O rules FIO101–FIO105 (AST-based).

    FIO101 (info): ``open(...)`` in text mode without an explicit
    ``encoding=`` — the default encoding is locale-dependent, so the
    same code can read different bytes on different machines; pass
    ``encoding="utf-8"``. FIO102 (warning): an explicit ``.close()``
    call with no arguments — the handle is managed by hand and leaks
    if an error is raised before the call; use ``with`` instead.
    FIO103 (warning): ``.read().splitlines()`` /
    ``.read().split("\\n")`` — reading the whole file into memory
    just to split it into lines; iterate the file object directly.
    FIO104 (warning): ``for ... in f.readlines():`` — building a
    list of every line first; iterate the file object directly.
    FIO105 (warning): ``json.loads(handle.read())`` — reading the
    whole file into a string just to parse it; ``json.load(handle)``
    parses from the file object directly.
    Best-effort limits: only the bare ``open`` / ``json`` names are
    recognised; FIO101 skips binary modes (a mode containing ``"b"``)
    and any call that already passes ``encoding=``, and only flags
    when the mode is absent or a string constant (a mode held in a
    variable cannot be checked); FIO102 flags any no-argument
    ``.close()`` call since the receiver type cannot be known from
    a diff fragment; FIO103 only recognises ``splitlines()`` with no
    arguments and ``split("\\n")`` with exactly that argument, both
    applied to a bare ``.read()`` call; FIO104 only recognises a
    ``readlines()`` call with no arguments as the ``for`` target;
    FIO105 only recognises ``json.loads(...)`` whose single argument
    is a bare ``.read()`` call.
    """
    findings: list[Finding] = []

    def _is_read_call(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "read"
            and not node.args
            and not node.keywords
        )

    def _open_mode(node: ast.Call) -> ast.AST | None:
        mode: ast.AST | None = None
        if len(node.args) >= 2:
            mode = node.args[1]
        for keyword in node.keywords:
            if keyword.arg == "mode":
                mode = keyword.value
        return mode

    def _mode_is_binary(node: ast.Call) -> bool:
        mode = _open_mode(node)
        return (
            isinstance(mode, ast.Constant)
            and isinstance(mode.value, str)
            and "b" in mode.value
        )

    def _mode_is_known_text(node: ast.Call) -> bool:
        mode = _open_mode(node)
        if mode is None:
            return True
        return isinstance(mode, ast.Constant) and isinstance(mode.value, str)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            # FIO101 — open(...) in text mode without encoding=.
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "open"
                and not any(kw.arg == "encoding" for kw in node.keywords)
                and not _mode_is_binary(node)
                and _mode_is_known_text(node)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "FIO101",
                        "open() in text mode without an explicit encoding — the default encoding is locale-dependent.",
                        'Pass encoding="utf-8" explicitly.',
                    )
                )

            # FIO102 — explicit .close() call with no arguments.
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "close"
                and not node.args
                and not node.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "FIO102",
                        "Explicit .close() call — the handle is managed by hand.",
                        "Use 'with ... :' so the handle closes even when an error is raised.",
                    )
                )

            # FIO103 — .read().splitlines() / .read().split("\n").
            if (
                isinstance(node.func, ast.Attribute)
                and _is_read_call(node.func.value)
            ):
                if (
                    node.func.attr == "splitlines"
                    and not node.args
                    and not node.keywords
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "FIO103",
                            ".read().splitlines() reads the whole file into memory just to split it into lines.",
                            "Iterate the file object directly instead.",
                        )
                    )
                elif (
                    node.func.attr == "split"
                    and len(node.args) == 1
                    and not node.keywords
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "\n"
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "FIO103",
                            '.read().split("\\n") reads the whole file into memory just to split it into lines.',
                            "Iterate the file object directly instead.",
                        )
                    )

            # FIO105 — json.loads(handle.read()).
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "loads"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
                and len(node.args) == 1
                and not node.keywords
                and _is_read_call(node.args[0])
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "FIO105",
                        "json.loads(handle.read()) reads the whole file into a string just to parse it.",
                        "Use json.load(handle) to parse from the file object directly.",
                    )
                )

        # FIO104 — for ... in f.readlines():
        if isinstance(node, ast.For):
            if (
                isinstance(node.iter, ast.Call)
                and isinstance(node.iter.func, ast.Attribute)
                and node.iter.func.attr == "readlines"
                and not node.iter.args
                and not node.iter.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "FIO104",
                        "Looping over f.readlines() builds a list of every line first.",
                        "Iterate the file object directly: 'for line in f:'.",
                    )
                )

    return findings

def _check_exceptions(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python exception-design rules EXC101–EXC105 (AST-based).

    EXC101 (warning): raising the generic ``Exception`` type — callers
    cannot catch the failure precisely; raise a specific type such as
    ``ValueError`` or a domain error. EXC102 (warning): a ``try`` whose
    only handler body is a bare ``raise`` and which has no ``else`` or
    ``finally`` — the handler changes nothing, so the whole ``try`` is
    redundant. EXC103 (warning): ``return`` / ``break`` / ``continue``
    inside a ``finally`` block — it silently discards any exception in
    flight (and any return value from the ``try``). EXC104 (error):
    ``raise NotImplemented`` — ``NotImplemented`` is a constant, not an
    exception, so this raises ``TypeError`` instead; the exception type
    is ``NotImplementedError``. EXC105 (warning): the same exception
    type caught by two handlers of one ``try`` — handlers are tried in
    order, so the later one can never run.
    Best-effort limits: EXC101 only recognises the bare ``Exception``
    name, raised directly or called; EXC102 requires exactly one
    handler whose body is exactly one bare ``raise`` and no ``else`` /
    ``finally``; EXC103 looks through nested statements in the
    ``finally`` body but not into nested functions, classes or loops
    (a ``break`` there belongs to that loop); EXC104 only recognises
    the bare ``NotImplemented`` name, raised directly or called;
    EXC105 compares handler types by their written name, including
    names inside a tuple of types, so aliases of the same exception
    under different names are not detected.
    """
    findings: list[Finding] = []

    def _raised_name(exc: ast.expr | None) -> str | None:
        if isinstance(exc, ast.Name):
            return exc.id
        if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name):
            return exc.func.id
        return None

    def _handler_names(handler: ast.ExceptHandler) -> list[str]:
        if isinstance(handler.type, ast.Name):
            return [handler.type.id]
        if isinstance(handler.type, ast.Attribute):
            return [handler.type.attr]
        if isinstance(handler.type, ast.Tuple):
            names: list[str] = []
            for elt in handler.type.elts:
                if isinstance(elt, ast.Name):
                    names.append(elt.id)
                elif isinstance(elt, ast.Attribute):
                    names.append(elt.attr)
            return names
        return []

    def _check_finally(body: list[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
                word = type(stmt).__name__.lower()
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(stmt, "lineno", 0)),
                        "warning",
                        "EXC103",
                        f"'{word}' inside a finally block silently discards any exception in flight.",
                        "Let the finally block clean up only; return or break after the try instead.",
                    )
                )
                continue
            if isinstance(
                stmt,
                (
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.ClassDef,
                    ast.For,
                    ast.AsyncFor,
                    ast.While,
                ),
            ):
                continue
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    _check_finally([child])

    for node in ast.walk(tree):
        if isinstance(node, ast.Raise):
            name = _raised_name(node.exc)
            if name == "Exception":
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "EXC101",
                        "Raising the generic Exception type — callers cannot catch this failure precisely.",
                        "Raise a specific type instead, such as ValueError or a domain error.",
                    )
                )
            elif name == "NotImplemented":
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "error",
                        "EXC104",
                        "raise NotImplemented raises TypeError — NotImplemented is a constant, not an exception.",
                        "Use raise NotImplementedError(...) instead.",
                    )
                )

        if isinstance(node, ast.Try):
            # EXC102 — try/except that only re-raises, changing nothing.
            if (
                len(node.handlers) == 1
                and not node.orelse
                and not node.finalbody
                and len(node.handlers[0].body) == 1
                and isinstance(node.handlers[0].body[0], ast.Raise)
                and node.handlers[0].body[0].exc is None
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "EXC102",
                        "try/except whose handler only re-raises changes nothing.",
                        "Remove the try/except, or handle the error in the handler.",
                    )
                )
            # EXC105 — same type caught twice; the later handler is dead.
            seen: set[str] = set()
            for handler in node.handlers:
                for name in _handler_names(handler):
                    if name in seen:
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(handler, "lineno", 0)),
                                "warning",
                                "EXC105",
                                f"Duplicate except handler for {name} — the earlier handler already catches it, so this one can never run.",
                                "Remove the duplicate handler, or catch a different type here.",
                            )
                        )
                    seen.add(name)
            # EXC103 — return/break/continue inside finally.
            if node.finalbody:
                _check_finally(node.finalbody)

    return findings


def _check_context_managers(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python context-manager rules CM101–CM105 (AST-based).

    CM101 (warning): a ``with`` statement whose body is only ``pass``
    — the manager is entered and exited with no work done. CM102
    (warning): ``with open(...) as name:`` where ``name`` is never used
    in the body — the file is opened for nothing. CM103 (info): a
    ``with`` statement nested as the only statement of another ``with``
    statement's body — the two can be merged into one
    ``with a, b:``. CM104 (warning): calling ``.__enter__()`` or
    ``.__exit__()`` directly instead of using a ``with`` statement —
    an exception between the calls leaves the manager unreleased.
    CM105 (warning): ``with open(...)`` inside a loop body — the file
    is reopened on every iteration; open it once outside the loop.
    Best-effort limits: CM102 only recognises a bare ``open(...)``
    call as the ``with`` item and counts any load of the bound name
    anywhere in the body, including inside nested functions; CM103
    only fires when the outer ``with`` has exactly one item and its
    body is exactly the inner ``with``; CM104 only recognises the
    literal ``__enter__`` / ``__exit__`` attribute names; CM105 only
    recognises a bare ``open(...)`` call as a ``with`` item and does
    not descend into nested function or class definitions inside the
    loop, so a manager entered by a helper defined in the loop is not
    flagged.
    """
    findings: list[Finding] = []
    _cm105_seen: set[int] = set()

    def _is_open_call(expr: ast.expr) -> bool:
        return isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "open"

    def _check_loop_body(body: list[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    if _is_open_call(item.context_expr):
                        line = _real(getattr(stmt, "lineno", 0))
                        if line not in _cm105_seen:
                            _cm105_seen.add(line)
                            findings.append(
                                Finding(
                                    changed.path,
                                    line,
                                    "warning",
                                    "CM105",
                                    "with open(...) inside a loop reopens the file on every iteration.",
                                    "Open the file once outside the loop and read inside it.",
                                )
                            )
                        break
                _check_loop_body(stmt.body)
                continue
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    _check_loop_body([child])

    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            # CM101 — with body that is only pass.
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "CM101",
                        "with statement whose body is only pass enters and exits the manager with no work done.",
                        "Remove the with statement, or move the work that needs the manager inside it.",
                    )
                )
            # CM102 — open(...) as name: where name is never used.
            for item in node.items:
                if item.optional_vars is None or not _is_open_call(item.context_expr):
                    continue
                if not isinstance(item.optional_vars, ast.Name):
                    continue
                used = any(
                    isinstance(child, ast.Name)
                    and isinstance(child.ctx, ast.Load)
                    and child.id == item.optional_vars.id
                    for child in ast.walk(ast.Module(body=node.body, type_ignores=[]))
                )
                if not used:
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "CM102",
                            f"Opened file bound to '{item.optional_vars.id}' is never used inside the with block.",
                            "Use the handle inside the block, or drop the 'as ...' binding.",
                        )
                    )
            # CM103 — nested with that could be merged into one.
            if (
                len(node.items) == 1
                and len(node.body) == 1
                and isinstance(node.body[0], ast.With)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "CM103",
                        "Nested with statements can be merged into a single with statement.",
                        "Write with open(...) as first, open(...) as second: instead of nesting.",
                    )
                )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("__enter__", "__exit__"):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "CM104",
                        f"Calling .{node.func.attr}() directly bypasses the with statement's cleanup guarantee.",
                        "Use a with statement so the manager is released even if an exception is raised.",
                    )
                )
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            _check_loop_body(node.body)
            _check_loop_body(node.orelse)

    return findings


def _check_decorators(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python decorator rules DEC101–DEC105 (AST-based).

    DEC101 (warning): the same decorator applied twice to one function
    or class — it runs twice, which is rarely intended. DEC102
    (warning): a ``@property`` getter that takes parameters beyond
    ``self`` — attribute access passes no arguments, so it can never
    be called successfully. DEC103 (warning): ``@staticmethod`` and
    ``@classmethod`` on the same function — pick one. DEC104
    (warning): ``@property`` combined with ``@staticmethod`` or
    ``@classmethod`` — a property is an instance attribute, so the
    combination does not do what it looks like. DEC105 (warning):
    ``@dataclass`` applied to a function instead of a class.
    Best-effort limits: decorator names are matched by their final
    name only (``@functools.dataclass`` counts as ``dataclass``),
    DEC101 compares decorators by unparsed text so ``@trace`` and
    ``@trace()`` are different, DEC102 only recognises the bare
    ``@property`` name (a ``@name.setter`` takes a value on purpose),
    and DEC105 recognises ``dataclass`` with or without call
    parentheses.
    """
    findings: list[Finding] = []

    def _decorator_name(expr: ast.expr) -> str:
        if isinstance(expr, ast.Call):
            return _decorator_name(expr.func)
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            return expr.attr
        return ""

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        decorators = node.decorator_list
        if not decorators:
            continue
        names = [_decorator_name(decorator) for decorator in decorators]
        line = _real(getattr(node, "lineno", 0))

        # DEC101 — same decorator twice.
        seen: set[str] = set()
        for decorator in decorators:
            text = ast.unparse(decorator)
            if text in seen:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(decorator, "lineno", 0)),
                        "warning",
                        "DEC101",
                        f"Decorator '@{text}' is applied twice to '{node.name}' — it runs twice.",
                        "Remove the duplicate decorator, unless running it twice is deliberate.",
                    )
                )
            seen.add(text)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # DEC102 — @property getter with extra parameters.
            is_bare_property = any(
                isinstance(decorator, ast.Name) and decorator.id == "property"
                for decorator in decorators
            )
            if is_bare_property:
                params = (
                    len(node.args.posonlyargs)
                    + len(node.args.args)
                    + len(node.args.kwonlyargs)
                )
                if params > 1 or node.args.vararg is not None or node.args.kwarg is not None:
                    findings.append(
                        Finding(
                            changed.path,
                            line,
                            "warning",
                            "DEC102",
                            f"@property '{node.name}' takes parameters beyond self — attribute access passes no arguments, so it can never be called.",
                            "Keep only self on a property getter, or make it a regular method.",
                        )
                    )
            # DEC103 — @staticmethod and @classmethod together.
            if "staticmethod" in names and "classmethod" in names:
                findings.append(
                    Finding(
                        changed.path,
                        line,
                        "warning",
                        "DEC103",
                        f"'{node.name}' is both @staticmethod and @classmethod — it cannot be both.",
                        "Keep @classmethod if it needs the class, otherwise keep @staticmethod.",
                    )
                )
            # DEC104 — @property with @staticmethod / @classmethod.
            if "property" in names and ("staticmethod" in names or "classmethod" in names):
                other = "staticmethod" if "staticmethod" in names else "classmethod"
                findings.append(
                    Finding(
                        changed.path,
                        line,
                        "warning",
                        "DEC104",
                        f"@property combined with @{other} on '{node.name}' does not create a class-level property.",
                        "Use a plain @property for an instance attribute, or a descriptor for a class attribute.",
                    )
                )
            # DEC105 — @dataclass on a function.
            if "dataclass" in names:
                findings.append(
                    Finding(
                        changed.path,
                        line,
                        "warning",
                        "DEC105",
                        f"@dataclass is applied to the function '{node.name}' — dataclasses are classes.",
                        "Move @dataclass onto a class, or remove it from the function.",
                    )
                )

    return findings



def _check_generators(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python generator / iterator rules GEN101–GEN105 (AST-based).

    GEN101 (info): ``for item in items: yield item`` — a loop whose
    only job is to re-yield each element; ``yield from items`` says
    the same thing and also forwards ``send()`` / ``throw()`` /
    ``close()`` to the inner iterator. GEN102 (warning):
    ``yield from (item for item in items)`` — an identity generator
    expression that copies the iterable element for element;
    ``yield from items`` is direct. GEN103 (info): ``next(iterator)``
    with no default — it raises ``StopIteration`` when the iterator
    is exhausted, which inside a generator becomes a ``RuntimeError``
    (PEP 479); ``next(iterator, None)`` makes the empty case
    explicit. GEN104 (warning): ``sum([x * 2 for x in items])`` (also
    ``any`` / ``all`` / ``min`` / ``max``) — building a whole list
    just to consume it once; a generator expression streams instead.
    GEN105 (info): ``for item in iter(items):`` — a ``for`` loop
    already calls ``iter()``, so wrapping the iterable again adds
    nothing. Best-effort limits: names and expression shapes only,
    since types cannot be known from a diff fragment, so a
    same-named local ``next`` / ``sum`` / ``iter`` would be flagged
    too; GEN101 only recognises a plain ``for`` (not ``async for``,
    where ``yield from`` is not available) whose body is exactly one
    ``yield`` of the loop variable, with no ``else`` clause, and it
    is skipped inside ``async def`` for the same reason; GEN102 only
    recognises a single-generator identity expression with no
    conditions; GEN104 only the single-argument form, so
    ``min([a], [b])`` comparing two lists is left alone; GEN105 only
    the one-argument ``iter()``, so the two-argument sentinel form
    ``iter(callable, sentinel)`` is left alone.
    """
    findings: list[Finding] = []

    # GEN101 needs to know whether the loop sits inside an async def,
    # where yield from is a syntax error, so walk with that context.
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, in_async = stack.pop()
        if isinstance(node, ast.AsyncFunctionDef):
            in_async = True
        elif isinstance(node, ast.FunctionDef):
            in_async = False
        if (
            isinstance(node, ast.For)
            and not in_async
            and not node.orelse
            and len(node.body) == 1
            and isinstance(node.target, ast.Name)
        ):
            stmt = node.body[0]
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Yield)
                and isinstance(stmt.value.value, ast.Name)
                and stmt.value.value.id == node.target.id
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "GEN101",
                        "Loop that only yields each element can be a single yield from.",
                        "Replace the for loop with 'yield from <iterable>' — it also forwards send() and close().",
                    )
                )
        for child in ast.iter_child_nodes(node):
            stack.append((child, in_async))

    for node in ast.walk(tree):
        # GEN102 — yield from an identity generator expression.
        if isinstance(node, ast.YieldFrom) and isinstance(
            node.value, ast.GeneratorExp
        ):
            genexp = node.value
            if len(genexp.generators) == 1:
                gen = genexp.generators[0]
                if (
                    not gen.ifs
                    and not gen.is_async
                    and isinstance(gen.target, ast.Name)
                    and isinstance(genexp.elt, ast.Name)
                    and genexp.elt.id == gen.target.id
                ):
                    findings.append(
                        Finding(
                            changed.path,
                            _real(getattr(node, "lineno", 0)),
                            "warning",
                            "GEN102",
                            "yield from an identity generator expression copies the iterable element for element.",
                            "Yield from the iterable directly: 'yield from items'.",
                        )
                    )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            # GEN103 — next(iterator) with no default.
            if node.func.id == "next" and len(node.args) == 1 and not node.keywords:
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "GEN103",
                        "next() with no default raises StopIteration when the iterator is exhausted.",
                        "Pass a default such as next(iterator, None) so the empty case is explicit.",
                    )
                )
            # GEN104 — sum/any/all/min/max over a list comprehension.
            if (
                node.func.id in ("sum", "any", "all", "min", "max")
                and len(node.args) == 1
                and isinstance(node.args[0], ast.ListComp)
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "GEN104",
                        f"{node.func.id}() over a list comprehension builds a whole list just to consume it once.",
                        "Use a generator expression instead — drop the square brackets so values stream.",
                    )
                )
        # GEN105 — for item in iter(items):
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Call):
            call = node.iter
            if (
                isinstance(call.func, ast.Name)
                and call.func.id == "iter"
                and len(call.args) == 1
                and not call.keywords
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "info",
                        "GEN105",
                        "for loop over iter(...) — the loop already calls iter() itself.",
                        "Iterate the value directly: 'for item in items:'.",
                    )
                )

    return findings


def _check_sorting(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python sorting rules SRT101–SRT105 (AST-based).

    SRT101 (info): ``items.sort()`` immediately followed by
    ``items.reverse()`` — two passes to get descending order;
    ``items.sort(reverse=True)`` does it in one. SRT102 (warning):
    ``sorted(sorted(items))`` — sorting an already sorted list again
    changes nothing. SRT103 (warning):
    ``list(reversed(sorted(items)))`` — building the ascending list
    just to reverse it; ``sorted(items, reverse=True)`` is direct.
    SRT104 (info): ``sorted(items, key=lambda item: item)`` (also
    ``items.sort(key=...)``) — an identity key function that returns
    each element unchanged, so the key can be dropped. SRT105
    (warning): ``sorted(items)[::-1]`` — sorting ascending then
    slicing the whole list backwards; ``sorted(items,
    reverse=True)`` says it directly. Best-effort limits: names and
    expression shapes only, since types cannot be known from a diff
    fragment, so a same-named local ``sorted`` would be flagged too;
    SRT101 only recognises consecutive expression statements on the
    same receiver text, with no ``reverse=True`` on the sort and no
    arguments on the reverse; SRT103 only the ``list(reversed(...))``
    form, since a bare ``reversed(sorted(...))`` iterator is a
    legitimate lazy shape; SRT104 only a one-parameter lambda whose
    body is exactly that parameter; SRT105 only the exact ``[::-1]``
    slice on a bare ``sorted(...)`` call.
    """
    findings: list[Finding] = []

    def _is_sorted_call(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "sorted"
            and bool(node.args)
        )

    # SRT101 — sort() immediately followed by reverse() on same receiver.
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not isinstance(body, list):
            continue
        for first, second in zip(body, body[1:]):
            if not (isinstance(first, ast.Expr) and isinstance(second, ast.Expr)):
                continue
            sort_call, reverse_call = first.value, second.value
            if not (isinstance(sort_call, ast.Call) and isinstance(reverse_call, ast.Call)):
                continue
            if not (
                isinstance(sort_call.func, ast.Attribute)
                and sort_call.func.attr == "sort"
                and isinstance(reverse_call.func, ast.Attribute)
                and reverse_call.func.attr == "reverse"
                and not reverse_call.args
                and not reverse_call.keywords
            ):
                continue
            if ast.unparse(sort_call.func.value) != ast.unparse(reverse_call.func.value):
                continue
            reverse_kw = [kw for kw in sort_call.keywords if kw.arg == "reverse"]
            if reverse_kw and not (
                isinstance(reverse_kw[0].value, ast.Constant)
                and reverse_kw[0].value.value is False
            ):
                continue
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(second, "lineno", 0)),
                    "info",
                    "SRT101",
                    "sort() followed immediately by reverse() takes two passes to get descending order.",
                    "Use sort(reverse=True) to sort descending in one pass.",
                )
            )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            # SRT102 — sorted(sorted(...))
            if _is_sorted_call(node) and _is_sorted_call(node.args[0]):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SRT102",
                        "sorted() of an already sorted list changes nothing.",
                        "Drop the outer sorted() call.",
                    )
                )
            # SRT103 — list(reversed(sorted(...)))
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "list"
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Call)
                and isinstance(node.args[0].func, ast.Name)
                and node.args[0].func.id == "reversed"
                and len(node.args[0].args) == 1
                and _is_sorted_call(node.args[0].args[0])
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SRT103",
                        "list(reversed(sorted(...))) builds the ascending list just to reverse it.",
                        "Use sorted(items, reverse=True) to sort descending directly.",
                    )
                )
            # SRT104 — identity key lambda on sorted() / .sort()
            is_sort = _is_sorted_call(node) or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "sort"
            )
            if is_sort:
                for kw in node.keywords:
                    if kw.arg != "key" or not isinstance(kw.value, ast.Lambda):
                        continue
                    lam = kw.value
                    params = lam.args.posonlyargs + lam.args.args
                    if (
                        len(params) == 1
                        and not lam.args.kwonlyargs
                        and lam.args.vararg is None
                        and lam.args.kwarg is None
                        and isinstance(lam.body, ast.Name)
                        and lam.body.id == params[0].arg
                    ):
                        findings.append(
                            Finding(
                                changed.path,
                                _real(getattr(node, "lineno", 0)),
                                "info",
                                "SRT104",
                                "Identity key lambda returns each element unchanged, so sorting by it is plain sorting.",
                                "Drop the key= argument.",
                            )
                        )
        # SRT105 — sorted(...)[::-1]
        if isinstance(node, ast.Subscript) and _is_sorted_call(node.value):
            sl = node.slice
            if (
                isinstance(sl, ast.Slice)
                and sl.lower is None
                and sl.upper is None
                and isinstance(sl.step, ast.UnaryOp)
                and isinstance(sl.step.op, ast.USub)
                and isinstance(sl.step.operand, ast.Constant)
                and sl.step.operand.value == 1
            ):
                findings.append(
                    Finding(
                        changed.path,
                        _real(getattr(node, "lineno", 0)),
                        "warning",
                        "SRT105",
                        "sorted(...)[::-1] sorts ascending then reverses the whole list.",
                        "Use sorted(items, reverse=True) to sort descending directly.",
                    )
                )

    return findings


def _check_slicing(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python slicing rules SLC101–SLC105 (AST-based).

    SLC101 (info): ``items[:len(items)]`` / ``items[0:len(items)]`` —
    spelling out the full length as the stop bound; ``items[:]`` is
    the plain full copy. SLC102 (warning): ``items[::-1][::-1]`` —
    reversing twice cancels out and just copies the original order.
    SLC103 (warning): ``items[:][:]`` — copying a fresh copy again
    changes nothing. SLC104 (warning): a ``-0`` slice bound such as
    ``items[-0:]`` — ``-0`` is ``0``, so this is the whole sequence,
    not "from the end" (and ``items[:-0]`` is empty). SLC105 (info):
    an explicit step of ``1`` such as ``items[::1]`` — step 1 is the
    default and can be dropped. Best-effort limits: expression shapes
    only, since types cannot be known from a diff fragment; SLC101
    only when the ``len(...)`` argument matches the sliced expression
    text and the start is absent or ``0`` with no step; SLC102 only
    the exact ``[::-1]`` slice applied twice; SLC103 only the exact
    ``[:]`` slice applied twice; SLC104 only a unary-minus ``0``
    constant as a bound; SLC105 only a constant step of exactly
    ``1``.
    """
    findings: list[Finding] = []

    def _is_zero(node) -> bool:
        return isinstance(node, ast.Constant) and node.value == 0 and not isinstance(node.value, bool)

    def _is_full_copy(node) -> bool:
        return (
            isinstance(node, ast.Subscript)
            and isinstance(node.slice, ast.Slice)
            and node.slice.lower is None
            and node.slice.upper is None
            and node.slice.step is None
        )

    def _is_reverse_slice(node) -> bool:
        if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)):
            return False
        sl = node.slice
        return (
            sl.lower is None
            and sl.upper is None
            and isinstance(sl.step, ast.UnaryOp)
            and isinstance(sl.step.op, ast.USub)
            and isinstance(sl.step.operand, ast.Constant)
            and sl.step.operand.value == 1
        )

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)):
            continue
        sl = node.slice
        line = _real(getattr(node, "lineno", 0))
        # SLC101 — [:len(x)] / [0:len(x)] on the same expression.
        if (
            sl.step is None
            and (sl.lower is None or _is_zero(sl.lower))
            and isinstance(sl.upper, ast.Call)
            and isinstance(sl.upper.func, ast.Name)
            and sl.upper.func.id == "len"
            and len(sl.upper.args) == 1
            and not sl.upper.keywords
            and ast.unparse(sl.upper.args[0]) == ast.unparse(node.value)
        ):
            findings.append(Finding(changed.path, line, "info", "SLC101",
                "Slice stop is len() of the same sequence, so this is a full copy spelled out the long way.",
                "Use items[:] for a full copy."))
        # SLC102 — [::-1][::-1]
        if _is_reverse_slice(node) and _is_reverse_slice(node.value):
            findings.append(Finding(changed.path, line, "warning", "SLC102",
                "Reversing a reversed slice cancels out and copies the original order.",
                "Drop both [::-1] slices (use items[:] if a copy is needed)."))
        # SLC103 — [:][:]
        if _is_full_copy(node) and _is_full_copy(node.value):
            findings.append(Finding(changed.path, line, "warning", "SLC103",
                "Copying a fresh [:] copy again changes nothing.",
                "Keep a single [:] copy."))
        # SLC104 — -0 bound
        for bound in (sl.lower, sl.upper):
            if (
                isinstance(bound, ast.UnaryOp)
                and isinstance(bound.op, ast.USub)
                and _is_zero(bound.operand)
            ):
                findings.append(Finding(changed.path, line, "warning", "SLC104",
                    "A -0 slice bound is just 0, not an offset from the end.",
                    "Write 0 if the start is meant, or a real negative offset such as -1."))
                break
        # SLC105 — explicit step 1
        if isinstance(sl.step, ast.Constant) and sl.step.value == 1 and not isinstance(sl.step.value, bool):
            findings.append(Finding(changed.path, line, "info", "SLC105",
                "An explicit slice step of 1 is the default.",
                "Drop the :1 step."))
    return findings


def _check_indexing(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python indexing rules IDX101–IDX105 (AST-based).

    IDX101 (info): ``items[len(items) - 1]`` — spelling out the last
    position; ``items[-1]`` says it directly. IDX102 (warning):
    ``items[-0]`` — ``-0`` is ``0``, so this is the first element, not
    an offset from the end. IDX103 (info): a constant index into a
    list literal such as ``[first, second][0]`` — the element can be
    used directly. IDX104 (warning): ``items[:1][0]`` — slicing out
    a one-item list only to index it again; ``items[0]`` is direct
    (and both raise on an empty sequence). IDX105 (warning):
    ``if items.index(value):`` — ``.index()`` returns ``0`` for the
    first element, which is falsy, and raises ``ValueError`` when the
    value is absent, so it can never be a plain truthiness test; use
    ``value in items``. Best-effort limits: expression shapes only,
    since types cannot be known from a diff fragment; IDX101 only
    when the ``len(...)`` argument matches the indexed expression
    text and exactly ``1`` is subtracted; IDX102 only a unary-minus
    ``0`` constant as the index; IDX103 only a constant integer index
    within range of a list literal (tuple literals are TUP105);
    IDX104 only an exact ``[:1]`` / ``[0:1]`` slice indexed with
    ``0``; IDX105 only an ``.index(...)`` call used directly as an
    ``if`` / ``while`` / conditional-expression test, optionally
    under ``not``.
    """
    findings: list[Finding] = []

    def _const_int(node) -> int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            inner = _const_int(node.operand)
            return -inner if inner is not None else None
        return None

    for node in ast.walk(tree):
        # IDX105 — .index(...) as a truthiness test.
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            test = node.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                test = test.operand
            if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) \
                    and test.func.attr == "index":
                findings.append(Finding(
                    changed.path, _real(getattr(node, "lineno", 0)), "warning", "IDX105",
                    ".index() as a test is falsy for the first element (index 0) and raises ValueError when the value is absent.",
                    "Test membership with 'value in items' instead."))
        if not isinstance(node, ast.Subscript):
            continue
        line = _real(getattr(node, "lineno", 0))
        index = node.slice
        # IDX101 — items[len(items) - 1]
        if isinstance(index, ast.BinOp) and isinstance(index.op, ast.Sub) \
                and isinstance(index.left, ast.Call) \
                and isinstance(index.left.func, ast.Name) \
                and index.left.func.id == "len" \
                and len(index.left.args) == 1 and not index.left.keywords \
                and ast.unparse(index.left.args[0]) == ast.unparse(node.value) \
                and _const_int(index.right) == 1:
            findings.append(Finding(changed.path, line, "info", "IDX101",
                "Indexing with len(items) - 1 spells out the last element the long way.",
                "Use items[-1] for the last element."))
        # IDX102 — items[-0]
        if isinstance(index, ast.UnaryOp) and isinstance(index.op, ast.USub) \
                and _const_int(index.operand) == 0:
            findings.append(Finding(changed.path, line, "warning", "IDX102",
                "A -0 index is just 0, the first element, not an offset from the end.",
                "Write items[0] if the first element is meant, or items[-1] for the last."))
        # IDX103 — [first, second][0]
        const = _const_int(index)
        if const is not None and isinstance(node.value, ast.List) \
                and -len(node.value.elts) <= const < len(node.value.elts):
            findings.append(Finding(changed.path, line, "info", "IDX103",
                "A constant index into a list literal picks an element that is already written out.",
                "Use the element directly instead of building a list to index it."))
        # IDX104 — items[:1][0] / items[0:1][0]
        if const == 0 and isinstance(node.value, ast.Subscript) \
                and isinstance(node.value.slice, ast.Slice):
            sl = node.value.slice
            if sl.step is None and _const_int(sl.upper) == 1 \
                    and (sl.lower is None or _const_int(sl.lower) == 0):
                findings.append(Finding(changed.path, line, "warning", "IDX104",
                    "Slicing out a one-item list only to index it again hides the direct access.",
                    "Use items[0] directly."))
    return findings


def _check_ranges(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python range rules RNG101–RNG105 (AST-based).

    RNG101 (info): ``range(0, stop)`` — the explicit ``0`` start is
    the default; ``range(stop)`` says it directly. RNG102 (info):
    ``range(start, stop, 1)`` — an explicit step of ``1`` is the
    default. RNG103 (warning): a constant range that is always
    empty because start equals stop, such as ``range(5, 5)`` or
    ``range(0)`` — the loop body never runs. RNG104 (warning): a
    constant range whose step runs away from the stop, such as
    ``range(10, 0)`` or ``range(0, 10, -1)`` — also always empty.
    RNG105 (warning): ``range(start, stop, 0)`` — a zero step
    raises ``ValueError`` as soon as the range is created.
    Best-effort limits: only the bare ``range(...)`` name with
    positional arguments and no keywords; RNG101 only the
    two-argument form (a three-argument call is RNG102's job when
    the step is ``1``); RNG103/RNG104 only when every argument is a
    constant integer (optionally negated), so a variable bound is
    never guessed at; RNG105 only a constant ``0`` step.
    """
    findings: list[Finding] = []

    def _const_int(node) -> int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            inner = _const_int(node.operand)
            return -inner if inner is not None else None
        return None

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "range" and not node.keywords
                and 1 <= len(node.args) <= 3):
            continue
        line = _real(getattr(node, "lineno", 0))
        values = [_const_int(arg) for arg in node.args]
        # RNG105 — zero step raises ValueError.
        if len(values) == 3 and values[2] == 0:
            findings.append(Finding(changed.path, line, "warning", "RNG105",
                "range() with a step of 0 raises ValueError immediately.",
                "Use a non-zero step (1 counts up, -1 counts down)."))
            continue
        # RNG101 — range(0, stop)
        if len(values) == 2 and values[0] == 0:
            findings.append(Finding(changed.path, line, "info", "RNG101",
                "range(0, stop) spells out the default start of 0.",
                "Use range(stop) directly."))
        # RNG102 — range(start, stop, 1)
        if len(values) == 3 and values[2] == 1:
            findings.append(Finding(changed.path, line, "info", "RNG102",
                "An explicit range() step of 1 is the default.",
                "Drop the , 1 step."))
        if any(value is None for value in values):
            continue
        if len(values) == 1:
            start, stop, step = 0, values[0], 1
        elif len(values) == 2:
            start, stop, step = values[0], values[1], 1
        else:
            start, stop, step = values
        # RNG103 — start == stop (or range(0)): always empty.
        if start == stop:
            findings.append(Finding(changed.path, line, "warning", "RNG103",
                "This range() starts where it stops, so it is always empty and the loop body never runs.",
                "Check the bounds — the stop value is probably wrong."))
        # RNG104 — step direction runs away from the stop.
        elif (step > 0 and start > stop) or (step < 0 and start < stop):
            findings.append(Finding(changed.path, line, "warning", "RNG104",
                "This range() steps away from its stop value, so it is always empty and the loop body never runs.",
                "Swap the bounds or flip the step sign (use -1 to count down)."))
    return findings


def _check_enumerate_zip(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python enumerate/zip rules ENM101–ENM105 (AST-based).

    ENM101 (info): ``enumerate(items, start=0)`` (or positional
    ``enumerate(items, 0)``) — a start of ``0`` is the default.
    ENM102 (info): ``enumerate(range(stop))`` — the index and the
    value are the same count, so the pairing adds nothing.
    ENM103 (warning): ``zip()`` with no iterables is always empty,
    so a loop over it never runs. ENM104 (warning):
    ``zip(items, items)`` — the same simple expression zipped with
    itself pairs every element with itself. ENM105 (info): an
    ``enumerate(...)`` index that is never used (``for index, item
    in enumerate(items)`` where ``index`` is not loaded, or the
    same shape in a comprehension) — iterate the items directly.
    Best-effort limits: only the bare ``enumerate(...)`` /
    ``zip(...)`` names; ENM101 only a constant ``0`` start; ENM102
    only a bare ``range(...)`` as the sole positional argument;
    ENM104 only identical simple expressions (name, attribute or
    subscript, matched by unparsed text) so two calls such as
    ``zip(load(), load())`` are never guessed at; ENM105 only a
    two-name unpacking target, counting a name loaded anywhere in
    the loop body (including nested functions) as used.
    """
    findings: list[Finding] = []

    def _is_zero(node) -> bool:
        return isinstance(node, ast.Constant) and node.value == 0 \
            and not isinstance(node.value, bool)

    def _loaded(stmts) -> set[str]:
        names: set[str] = set()
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    names.add(sub.id)
        return names

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            line = _real(getattr(node, "lineno", 0))
            if node.func.id == "enumerate" and node.args:
                # ENM101 — explicit start=0.
                start = node.args[1] if len(node.args) > 1 else None
                for keyword in node.keywords:
                    if keyword.arg == "start":
                        start = keyword.value
                if start is not None and _is_zero(start):
                    findings.append(Finding(changed.path, line, "info", "ENM101",
                        "enumerate() with a start of 0 spells out the default.",
                        "Drop the start argument — counting from 0 is the default."))
                # ENM102 — enumerate(range(...))
                first = node.args[0]
                if isinstance(first, ast.Call) and isinstance(first.func, ast.Name) \
                        and first.func.id == "range":
                    findings.append(Finding(changed.path, line, "info", "ENM102",
                        "enumerate(range(...)) pairs each number with itself — the index and value are the same count.",
                        "Use range(...) directly, or enumerate() over the real items."))
            elif node.func.id == "zip":
                # ENM103 — zip() with no iterables.
                if not node.args:
                    findings.append(Finding(changed.path, line, "warning", "ENM103",
                        "zip() with no iterables is always empty, so a loop over it never runs.",
                        "Pass the iterables to zip together, or remove the empty zip()."))
                # ENM104 — same simple expression zipped with itself.
                seen: dict[str, bool] = {}
                for arg in node.args:
                    if not isinstance(arg, (ast.Name, ast.Attribute, ast.Subscript)):
                        continue
                    text = ast.unparse(arg)
                    if text in seen:
                        findings.append(Finding(changed.path, line, "warning", "ENM104",
                            f"zip() pairs '{text}' with itself, so every pair holds the same element twice.",
                            "Zip two different iterables, or iterate the one iterable directly."))
                        break
                    seen[text] = True
        # ENM105 — enumerate() index never used (for loop).
        if isinstance(node, (ast.For, ast.AsyncFor)) \
                and isinstance(node.target, ast.Tuple) and len(node.target.elts) == 2 \
                and isinstance(node.target.elts[0], ast.Name) \
                and isinstance(node.iter, ast.Call) \
                and isinstance(node.iter.func, ast.Name) \
                and node.iter.func.id == "enumerate":
            index_name = node.target.elts[0].id
            if index_name not in _loaded(node.body + node.orelse):
                findings.append(Finding(changed.path,
                    _real(getattr(node, "lineno", 0)), "info", "ENM105",
                    f"The enumerate() index '{index_name}' is never used in the loop body.",
                    "Iterate the items directly without enumerate()."))
        # ENM105 — enumerate() index never used (comprehension).
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for gen in node.generators:
                if not (isinstance(gen.target, ast.Tuple) and len(gen.target.elts) == 2
                        and isinstance(gen.target.elts[0], ast.Name)
                        and isinstance(gen.iter, ast.Call)
                        and isinstance(gen.iter.func, ast.Name)
                        and gen.iter.func.id == "enumerate"):
                    continue
                index_name = gen.target.elts[0].id
                used = _loaded(gen.ifs)
                elt = node.key if isinstance(node, ast.DictComp) else node.elt
                used |= _loaded([elt])
                if isinstance(node, ast.DictComp):
                    used |= _loaded([node.value])
                if index_name not in used:
                    findings.append(Finding(changed.path,
                        _real(getattr(node, "lineno", 0)), "info", "ENM105",
                        f"The enumerate() index '{index_name}' is never used in the comprehension.",
                        "Iterate the items directly without enumerate()."))
    return findings


def _check_min_max(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python min/max rules MMX101–MMX105 (AST-based).

    MMX101 (warning): ``min()`` / ``max()`` with no arguments raises
    ``TypeError``. MMX102 (warning): ``min(value, value)`` — the
    same simple expression passed twice can never change the
    result. MMX103 (info): ``min(sorted(items))`` /
    ``max(sorted(items))`` sorts everything only to read one end.
    MMX104 (info): ``key=lambda item: item`` identity key on
    ``min(...)`` / ``max(...)`` does nothing. MMX105 (warning):
    ``default=`` with more than one positional argument raises
    ``TypeError`` — ``default`` is only allowed with a single
    iterable. Best-effort limits: only the bare ``min(...)`` /
    ``max(...)`` names; MMX102 only identical simple expressions
    (name, attribute or subscript, matched by unparsed text) so
    two calls such as ``min(load(), load())`` are never guessed
    at; MMX103 only a bare ``sorted(...)`` as the sole positional
    argument; MMX104 only a one-parameter lambda whose body is
    exactly that parameter.
    """
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ("min", "max")):
            continue
        name = node.func.id
        line = _real(getattr(node, "lineno", 0))
        # MMX101 — no arguments.
        if not node.args and not any(k.arg is None for k in node.keywords):
            findings.append(Finding(changed.path, line, "warning", "MMX101",
                f"{name}() with no arguments raises TypeError.",
                f"Pass an iterable or the values to compare to {name}()."))
        # MMX102 — same simple expression twice.
        seen: dict[str, bool] = {}
        for arg in node.args:
            if not isinstance(arg, (ast.Name, ast.Attribute, ast.Subscript)):
                continue
            text = ast.unparse(arg)
            if text in seen:
                findings.append(Finding(changed.path, line, "warning", "MMX102",
                    f"{name}() is passed '{text}' twice, so the duplicate can never change the result.",
                    "Drop the duplicate argument."))
                break
            seen[text] = True
        # MMX103 — min/max of a sorted() call.
        if len(node.args) == 1 and isinstance(node.args[0], ast.Call) \
                and isinstance(node.args[0].func, ast.Name) \
                and node.args[0].func.id == "sorted":
            end = "first" if name == "min" else "last"
            findings.append(Finding(changed.path, line, "info", "MMX103",
                f"{name}(sorted(...)) sorts everything only to read the {end} value.",
                f"Use {name}(...) directly on the items — no sort is needed."))
        for keyword in node.keywords:
            # MMX104 — identity key lambda.
            if keyword.arg == "key" and isinstance(keyword.value, ast.Lambda) \
                    and len(keyword.value.args.args) == 1 \
                    and not keyword.value.args.kwonlyargs \
                    and isinstance(keyword.value.body, ast.Name) \
                    and keyword.value.body.id == keyword.value.args.args[0].arg:
                findings.append(Finding(changed.path, line, "info", "MMX104",
                    f"key=lambda item: item on {name}() is an identity key that changes nothing.",
                    "Drop the key argument."))
            # MMX105 — default= with multiple positional arguments.
            if keyword.arg == "default" and len(node.args) > 1:
                findings.append(Finding(changed.path, line, "warning", "MMX105",
                    f"{name}() with default= and more than one argument raises TypeError — default is only allowed with a single iterable.",
                    "Pass one iterable with default=, or drop default=."))
    return findings


def _check_aggregation(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python aggregation rules AGG101–AGG105 (AST-based).

    AGG101 (warning): ``sum()`` / ``any()`` / ``all()`` with no
    arguments raises ``TypeError``. AGG102 (info):
    ``sum(items, 0)`` / ``sum(items, start=0)`` spells out the
    default start value. AGG103 (warning): aggregating an empty
    literal — ``any([])`` is always ``False``, ``all(())`` is
    always ``True`` and ``sum([])`` is always ``0``. AGG104
    (info): ``len([x for x in items if cond])`` builds a whole
    list only to count it; ``sum(1 for x in items if cond)``
    counts without storing anything. AGG105 (info):
    ``any(item == value for item in items)`` is a membership test
    spelled out; ``value in items`` says it directly and stops
    at the first match. Best-effort limits: only the bare
    ``sum`` / ``any`` / ``all`` / ``len`` names; AGG102 only a
    constant ``0`` start; AGG103 only an empty list, tuple or set
    literal as the sole argument; AGG104 only a list
    comprehension as the sole ``len()`` argument; AGG105 only a
    single-generator expression with no conditions whose element
    is one ``==`` comparison against the loop variable.
    """
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        line = _real(getattr(node, "lineno", 0))
        if name in ("sum", "any", "all"):
            # AGG101 — no arguments.
            if not node.args and not any(k.arg is None for k in node.keywords):
                findings.append(Finding(changed.path, line, "warning", "AGG101",
                    f"{name}() with no arguments raises TypeError.",
                    f"Pass an iterable to {name}()."))
            # AGG102 — explicit default start on sum().
            if name == "sum":
                start = node.args[1] if len(node.args) > 1 else None
                for keyword in node.keywords:
                    if keyword.arg == "start":
                        start = keyword.value
                if isinstance(start, ast.Constant) and start.value == 0 \
                        and not isinstance(start.value, bool):
                    findings.append(Finding(changed.path, line, "info", "AGG102",
                        "sum(items, 0) spells out the default start value.",
                        "Drop the start argument — sum() already starts from 0."))
            # AGG103 — aggregating an empty literal.
            if len(node.args) == 1 and isinstance(
                    node.args[0], (ast.List, ast.Tuple, ast.Set)) \
                    and not node.args[0].elts:
                result = {"any": "False", "all": "True", "sum": "0"}[name]
                findings.append(Finding(changed.path, line, "warning", "AGG103",
                    f"{name}() over an empty literal is always {result}.",
                    f"Use {result} directly, or pass the real items."))
            # AGG105 — any(item == value for item in items).
            if name == "any" and len(node.args) == 1 \
                    and isinstance(node.args[0], ast.GeneratorExp) \
                    and len(node.args[0].generators) == 1 \
                    and not node.args[0].generators[0].ifs \
                    and isinstance(node.args[0].generators[0].target, ast.Name) \
                    and isinstance(node.args[0].elt, ast.Compare) \
                    and len(node.args[0].elt.ops) == 1 \
                    and isinstance(node.args[0].elt.ops[0], ast.Eq):
                var = node.args[0].generators[0].target.id
                elt = node.args[0].elt
                sides = [elt.left, elt.comparators[0]]
                if any(isinstance(side, ast.Name) and side.id == var
                       for side in sides):
                    findings.append(Finding(changed.path, line, "info", "AGG105",
                        "any(item == value for item in items) is a membership test spelled out.",
                        "Use 'value in items' — it stops at the first match."))
        # AGG104 — len() of a list comprehension counts by building.
        if name == "len" and len(node.args) == 1 \
                and isinstance(node.args[0], ast.ListComp):
            findings.append(Finding(changed.path, line, "info", "AGG104",
                "len([... for ...]) builds a whole list only to count it.",
                "Count with sum(1 for ... if ...) instead — nothing is stored."))
    return findings

def _check_lengths(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python length rules LEN101–LEN105 (AST-based).

    LEN101 (warning): ``len()`` with no argument, or more than one,
    raises ``TypeError``. LEN102 (warning): ``len(items) >= 0`` is
    always true and ``len(items) < 0`` is always false (and the
    mirrored ``0 <= len(items)`` / ``0 > len(items)``) — a length
    is never negative, so the test decides nothing. LEN103 (info):
    ``len("hello")`` / ``len([1, 2, 3])`` measures a literal whose
    length is already known. LEN104 (info): ``bool(len(items))``
    counts everything only to ask whether anything is there;
    ``bool(items)`` says it directly. LEN105 (info):
    ``len(sorted(items))`` sorts everything only to count it;
    ``len(items)`` gives the same number. Best-effort limits: only
    the bare ``len`` / ``bool`` / ``sorted`` names; LEN101 ignores
    starred arguments, whose count cannot be known; LEN102 only a
    single comparison against the constant ``0``; LEN103 only a
    string, bytes, list, tuple, set or dict literal as the sole
    argument; LEN104 only ``bool(...)`` whose sole argument is a
    one-argument ``len(...)`` call.
    """
    findings: list[Finding] = []

    def _is_len_call(expr: ast.expr) -> bool:
        return (isinstance(expr, ast.Call)
                and isinstance(expr.func, ast.Name)
                and expr.func.id == "len" and len(expr.args) == 1)

    for node in ast.walk(tree):
        # LEN102 — len(x) >= 0 / len(x) < 0 (and mirrored forms).
        if isinstance(node, ast.Compare) and len(node.ops) == 1 \
                and len(node.comparators) == 1:
            left, op, right = node.left, node.ops[0], node.comparators[0]
            def _is_zero(expr: ast.expr) -> bool:
                return (isinstance(expr, ast.Constant)
                        and expr.value == 0
                        and not isinstance(expr.value, bool))
            always = None
            if _is_len_call(left) and _is_zero(right):
                if isinstance(op, ast.GtE):
                    always = True
                elif isinstance(op, ast.Lt):
                    always = False
            elif _is_zero(left) and _is_len_call(right):
                if isinstance(op, ast.LtE):
                    always = True
                elif isinstance(op, ast.Gt):
                    always = False
            if always is not None:
                findings.append(Finding(
                    changed.path, _real(getattr(node, "lineno", 0)),
                    "warning", "LEN102",
                    f"This comparison with len() is always "
                    f"{'true' if always else 'false'} — a length is never negative.",
                    "Test the items themselves, e.g. 'if items:' or 'if not items:'."))
            continue
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        line = _real(getattr(node, "lineno", 0))
        if name == "len":
            # LEN101 — wrong number of arguments.
            if not any(isinstance(arg, ast.Starred) for arg in node.args) \
                    and len(node.args) != 1:
                findings.append(Finding(changed.path, line, "warning", "LEN101",
                    f"len() with {len(node.args)} arguments raises TypeError — it takes exactly one.",
                    "Pass the one object whose length you want to len()."))
            if len(node.args) == 1:
                arg = node.args[0]
                # LEN103 — length of a literal is already known.
                known = None
                if isinstance(arg, ast.Constant) \
                        and isinstance(arg.value, (str, bytes)):
                    known = len(arg.value)
                elif isinstance(arg, (ast.List, ast.Tuple, ast.Set)):
                    if not any(isinstance(elt, ast.Starred) for elt in arg.elts):
                        known = len(arg.elts)
                elif isinstance(arg, ast.Dict):
                    if all(key is not None for key in arg.keys):
                        known = len(arg.keys)
                if known is not None:
                    findings.append(Finding(changed.path, line, "info", "LEN103",
                        f"len() of a literal is always {known}.",
                        f"Use {known} directly, or measure the real items."))
                # LEN105 — len(sorted(items)) sorts only to count.
                if isinstance(arg, ast.Call) \
                        and isinstance(arg.func, ast.Name) \
                        and arg.func.id == "sorted" and len(arg.args) == 1:
                    findings.append(Finding(changed.path, line, "info", "LEN105",
                        "len(sorted(...)) sorts everything only to count it.",
                        "Use len(...) directly on the items — no sort is needed."))
        # LEN104 — bool(len(items)).
        if name == "bool" and len(node.args) == 1 and _is_len_call(node.args[0]):
            findings.append(Finding(changed.path, line, "info", "LEN104",
                "bool(len(...)) counts everything only to ask whether anything is there.",
                "Use bool(items) directly, or test 'if items:'."))
    return findings


def _check_rounding(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python rounding rules RND101–RND105 (AST-based).

    RND101 (warning): ``round()`` with no argument or more than two,
    or ``abs()`` with anything but one argument, raises
    ``TypeError``. RND102 (info): ``round(value, 0)`` spells out
    zero decimal places and keeps a float result; ``round(value)``
    says the whole-number intent directly. RND103 (warning):
    ``abs(abs(value))`` takes the absolute value twice — the inner
    result is already never negative. RND104 (info):
    ``abs(-5)`` / ``abs(5)`` measures a numeric literal whose
    absolute value is already known. RND105 (info):
    ``round(round(value))`` rounds a whole number a second time,
    which changes nothing. Best-effort limits: only the bare
    ``round`` / ``abs`` names; RND101 ignores starred arguments and
    keyword forms, whose counts cannot be known here; RND102 only a
    constant ``0`` second argument; RND103/RND105 only one-argument
    inner calls; RND104 only a plain or negated numeric literal.
    """
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in ("round", "abs"):
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        # RND101 — wrong number of arguments.
        if not starred and not node.keywords:
            bad = (name == "round" and len(node.args) not in (1, 2)) or \
                  (name == "abs" and len(node.args) != 1)
            if bad:
                takes = "one or two" if name == "round" else "exactly one"
                findings.append(Finding(changed.path, line, "warning", "RND101",
                    f"{name}() with {len(node.args)} arguments raises TypeError — it takes {takes}.",
                    f"Pass the value you want to {name}() directly."))
        if name == "round" and len(node.args) == 2:
            # RND102 — explicit zero decimal places.
            places = node.args[1]
            if isinstance(places, ast.Constant) and places.value == 0 \
                    and not isinstance(places.value, bool):
                findings.append(Finding(changed.path, line, "info", "RND102",
                    "round(value, 0) spells out zero decimal places and keeps a float result.",
                    "Use round(value) for a whole number."))
        if len(node.args) == 1:
            arg = node.args[0]
            inner = isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) \
                and arg.func.id == name and len(arg.args) == 1 and not arg.keywords
            if inner and name == "abs":
                findings.append(Finding(changed.path, line, "warning", "RND103",
                    "abs(abs(...)) takes the absolute value twice — the inner result is already never negative.",
                    "Use a single abs(...) call."))
            if inner and name == "round":
                findings.append(Finding(changed.path, line, "info", "RND105",
                    "round(round(...)) rounds a whole number a second time, which changes nothing.",
                    "Use a single round(...) call."))
            if name == "abs":
                # RND104 — absolute value of a numeric literal.
                value = None
                if isinstance(arg, ast.Constant) and isinstance(arg.value, (int, float)) \
                        and not isinstance(arg.value, bool):
                    value = abs(arg.value)
                elif isinstance(arg, ast.UnaryOp) and isinstance(arg.op, ast.USub) \
                        and isinstance(arg.operand, ast.Constant) \
                        and isinstance(arg.operand.value, (int, float)) \
                        and not isinstance(arg.operand.value, bool):
                    value = abs(arg.operand.value)
                if value is not None:
                    findings.append(Finding(changed.path, line, "info", "RND104",
                        f"abs() of a literal is always {value}.",
                        f"Use {value} directly, or measure the real value."))
    return findings

def _check_division(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python division rules DIV101–DIV105 (AST-based).

    DIV101 (warning): dividing, floor-dividing or taking a remainder
    by a literal ``0`` — ``total / 0``, ``total // 0``,
    ``total % 0`` and ``divmod(total, 0)`` all raise
    ``ZeroDivisionError``. DIV102 (warning): ``divmod()`` with
    anything but two arguments raises ``TypeError``. DIV103 (info):
    ``int(total / count)`` truncates toward zero and routes through
    a float, so large values can lose precision; ``total // count``
    says floor division directly when that is the intent. DIV104
    (info): ``(total // count, total % count)`` computes the pair
    ``divmod(total, count)`` already returns, evaluating each side
    twice. DIV105 (info): ``total / total``, ``total // total`` and
    ``total % total`` have a fixed result (1.0, 1 and 0) and still
    raise when the value is zero. Best-effort limits: DIV101 only a
    plain ``0`` / ``0.0`` constant divisor; DIV102 ignores starred
    arguments and keyword forms; DIV103 only the bare ``int(...)``
    name around a single ``/``; DIV104/DIV105 only identical simple
    name, attribute or subscript expressions, so calls such as
    ``load() / load()`` are left alone.
    """
    findings: list[Finding] = []

    def _is_zero(expr: ast.expr) -> bool:
        return isinstance(expr, ast.Constant) \
            and isinstance(expr.value, (int, float)) \
            and not isinstance(expr.value, bool) and expr.value == 0

    def _simple(expr: ast.expr) -> bool:
        return isinstance(expr, (ast.Name, ast.Attribute, ast.Subscript))

    def _same(left: ast.expr, right: ast.expr) -> bool:
        return _simple(left) and _simple(right) \
            and ast.dump(left) == ast.dump(right)

    for node in ast.walk(tree):
        line = _real(getattr(node, "lineno", 0))
        if isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            symbol = {ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%"}[type(node.op)]
            # DIV101 — literal zero divisor.
            if _is_zero(node.right):
                findings.append(Finding(changed.path, line, "warning", "DIV101",
                    f"Dividing by a literal 0 with '{symbol}' raises ZeroDivisionError.",
                    "Guard the divisor, or divide by the real count."))
            # DIV105 — same simple value on both sides.
            elif _same(node.left, node.right):
                fixed = "0" if isinstance(node.op, ast.Mod) else \
                    "1.0" if isinstance(node.op, ast.Div) else "1"
                findings.append(Finding(changed.path, line, "info", "DIV105",
                    f"'{symbol}' with the same value on both sides is always {fixed} "
                    "when it does not raise on zero.",
                    f"Use {fixed} directly, or divide the real values."))
        if isinstance(node, ast.Tuple) and len(node.elts) == 2:
            # DIV104 — (a // b, a % b) spelled out instead of divmod(a, b).
            first, second = node.elts
            if isinstance(first, ast.BinOp) and isinstance(first.op, ast.FloorDiv) \
                    and isinstance(second, ast.BinOp) \
                    and isinstance(second.op, ast.Mod) \
                    and _same(first.left, second.left) \
                    and _same(first.right, second.right):
                findings.append(Finding(changed.path, line, "info", "DIV104",
                    "A (value // divisor, value % divisor) pair is what divmod() returns.",
                    "Use divmod(value, divisor) so each side is evaluated once."))
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name == "divmod":
            starred = any(isinstance(arg, ast.Starred) for arg in node.args)
            # DIV102 — wrong number of arguments.
            if not starred and not node.keywords and len(node.args) != 2:
                findings.append(Finding(changed.path, line, "warning", "DIV102",
                    f"divmod() with {len(node.args)} arguments raises TypeError — it takes exactly two.",
                    "Pass the value and the divisor to divmod()."))
            # DIV101 — divmod by a literal zero.
            elif len(node.args) == 2 and _is_zero(node.args[1]):
                findings.append(Finding(changed.path, line, "warning", "DIV101",
                    "divmod() by a literal 0 raises ZeroDivisionError.",
                    "Guard the divisor, or use the real count."))
        # DIV103 — int(a / b) truncation through a float.
        if name == "int" and len(node.args) == 1 and not node.keywords \
                and isinstance(node.args[0], ast.BinOp) \
                and isinstance(node.args[0].op, ast.Div):
            findings.append(Finding(changed.path, line, "info", "DIV103",
                "int(a / b) truncates toward zero and routes through a float, "
                "so large values can lose precision.",
                "Use a // b for floor division, or keep int() only if truncation is intended."))
    return findings

def _check_powers(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python power rules POW101–POW105 (AST-based).

    POW101 (warning): ``pow()`` with anything but two or three
    arguments raises ``TypeError``. POW102 (warning): ``0 ** -1``
    and ``pow(0, -1)`` raise ``ZeroDivisionError``. POW103 (info):
    ``value ** 0.5`` / ``pow(value, 0.5)`` is a square root spelled
    as a power; ``math.sqrt(value)`` says it directly. POW104
    (info): ``(value ** a) ** b`` nests one power inside another,
    hiding the combined exponent. POW105 (info): ``1 ** value``
    and ``pow(1, value)`` are always 1. Best-effort limits: only
    the bare ``pow`` name; POW101 ignores starred arguments and
    keyword forms; POW102 only a literal zero base with a negated
    numeric literal exponent; POW103 only a constant ``0.5``
    exponent; POW104 only a ``**`` whose base is itself a ``**``;
    POW105 only a literal ``1`` / ``1.0`` base.
    """
    findings: list[Finding] = []

    def _number(expr):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (int, float)) \
                and not isinstance(expr.value, bool):
            return expr.value
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub) \
                and isinstance(expr.operand, ast.Constant) \
                and isinstance(expr.operand.value, (int, float)) \
                and not isinstance(expr.operand.value, bool):
            return -expr.operand.value
        return None

    def _check_pair(base, exponent, line):
        base_value, exp_value = _number(base), _number(exponent)
        if base_value == 0 and exp_value is not None and exp_value < 0:
            findings.append(Finding(changed.path, line, "warning", "POW102",
                "Zero to a negative power raises ZeroDivisionError.",
                "Guard the base, or use the real base value."))
        elif exp_value == 0.5:
            findings.append(Finding(changed.path, line, "info", "POW103",
                "A 0.5 power is a square root spelled as an exponent.",
                "Use math.sqrt(value) so the intent is clear."))
        elif base_value == 1:
            findings.append(Finding(changed.path, line, "info", "POW105",
                "1 to any power is always 1.",
                "Use 1 directly, or raise the real base."))

    for node in ast.walk(tree):
        line = _real(getattr(node, "lineno", 0))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            _check_pair(node.left, node.right, line)
            if isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.Pow):
                findings.append(Finding(changed.path, line, "info", "POW104",
                    "A power nested inside another power hides the combined exponent.",
                    "Combine the exponents, or name the inner result first."))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "pow":
            starred = any(isinstance(arg, ast.Starred) for arg in node.args)
            if not starred and not node.keywords and len(node.args) not in (2, 3):
                findings.append(Finding(changed.path, line, "warning", "POW101",
                    f"pow() with {len(node.args)} arguments raises TypeError — it takes two or three.",
                    "Pass the base and exponent to pow()."))
            elif len(node.args) >= 2:
                _check_pair(node.args[0], node.args[1], line)
    return findings


def _check_conversions(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python conversion rules CNV101–CNV105 (AST-based).

    CNV101 (warning): ``int()`` with more than two arguments, or
    ``float()`` / ``bool()`` with more than one, or ``str()`` with
    more than three, raises ``TypeError``. CNV102 (warning):
    ``int("not-a-number")`` and ``float("1.2.3")`` raise
    ``ValueError`` because the literal text cannot be parsed.
    CNV103 (info): ``int(int(value))`` converts a value that is
    already converted. CNV104 (info): ``bool([])`` / ``bool(0)``
    tests a literal whose truth value is already known. CNV105
    (info): ``int(3.9)`` / ``float(3)`` / ``str(42)`` converts a
    numeric literal whose result is already known. Best-effort
    limits: only the bare ``int`` / ``float`` / ``str`` / ``bool``
    names; CNV101 ignores starred arguments and keyword forms;
    CNV102 only a single string-literal argument; CNV103 only the
    same converter nested directly inside itself; CNV104 only a
    constant or container literal; CNV105 only a plain or negated
    numeric literal.
    """
    findings: list[Finding] = []
    max_args = {"int": 2, "float": 1, "bool": 1, "str": 3}

    def _numeric(expr):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (int, float)) \
                and not isinstance(expr.value, bool):
            return expr.value
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub) \
                and isinstance(expr.operand, ast.Constant) \
                and isinstance(expr.operand.value, (int, float)) \
                and not isinstance(expr.operand.value, bool):
            return -expr.operand.value
        return None

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in max_args:
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        # CNV101 — too many arguments.
        if not starred and not node.keywords and len(node.args) > max_args[name]:
            findings.append(Finding(changed.path, line, "warning", "CNV101",
                f"{name}() with {len(node.args)} arguments raises TypeError — "
                f"it takes at most {max_args[name]}.",
                f"Pass only the value to convert to {name}()."))
            continue
        if len(node.args) != 1 or node.keywords:
            continue
        arg = node.args[0]
        # CNV103 — same converter nested inside itself.
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) \
                and arg.func.id == name and len(arg.args) == 1 and not arg.keywords:
            findings.append(Finding(changed.path, line, "info", "CNV103",
                f"{name}({name}(...)) converts a value that is already converted.",
                f"Drop the outer {name}() call."))
            continue
        # CNV102 — unparseable numeric text literal.
        if name in ("int", "float") and isinstance(arg, ast.Constant) \
                and isinstance(arg.value, str):
            try:
                int(arg.value) if name == "int" else float(arg.value)
            except ValueError:
                findings.append(Finding(changed.path, line, "warning", "CNV102",
                    f"{name}({arg.value!r}) raises ValueError — the text is not a number.",
                    "Convert the real numeric text, or guard the parse."))
            continue
        # CNV104 — bool() of a literal with a known truth value.
        if name == "bool" and isinstance(
                arg, (ast.Constant, ast.List, ast.Tuple, ast.Set, ast.Dict)):
            known = bool(arg.value) if isinstance(arg, ast.Constant) else bool(
                arg.keys if isinstance(arg, ast.Dict) else arg.elts)
            findings.append(Finding(changed.path, line, "info", "CNV104",
                f"bool() of this literal is always {known}.",
                f"Use {known} directly, or test the real value."))
            continue
        # CNV105 — conversion of a numeric literal.
        if name in ("int", "float", "str") and _numeric(arg) is not None:
            findings.append(Finding(changed.path, line, "info", "CNV105",
                f"{name}() of a numeric literal has a result that is already known.",
                "Write the converted value directly, or convert the real value."))
    return findings


def _check_attributes(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python attribute-access rules ATR101–ATR105 (AST-based).

    ATR101 (warning): ``getattr()`` takes two or three arguments,
    ``hasattr()`` and ``delattr()`` take two, and ``setattr()``
    takes three — any other count raises ``TypeError``. ATR102
    (warning): a non-string literal attribute name such as
    ``getattr(record, 123)`` raises ``TypeError`` because the name
    must be a string. ATR103 (info): ``getattr(record, "name")``
    with a literal name and no default is just ``record.name``.
    ATR104 (info): ``setattr(record, "name", value)`` and
    ``delattr(record, "name")`` with a literal name are just
    ``record.name = value`` and ``del record.name``. ATR105
    (warning): an empty attribute name such as
    ``getattr(record, "")`` can never match a real attribute, so
    it raises ``AttributeError`` (or returns the default) and
    ``hasattr(record, "")`` is always ``False``. Best-effort
    limits: only the bare ``getattr`` / ``hasattr`` / ``setattr`` /
    ``delattr`` names; ATR101 ignores starred arguments and
    keyword forms; ATR102 only a constant name argument; ATR103
    and ATR104 only a literal name that is a valid identifier;
    ATR105 only the empty-string literal.
    """
    findings: list[Finding] = []
    arg_counts = {"getattr": (2, 3), "hasattr": (2, 2),
                  "setattr": (3, 3), "delattr": (2, 2)}

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in arg_counts:
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        low, high = arg_counts[name]
        # ATR101 — wrong argument count.
        if not starred and not node.keywords and not low <= len(node.args) <= high:
            wanted = str(low) if low == high else f"{low} or {high}"
            findings.append(Finding(changed.path, line, "warning", "ATR101",
                f"{name}() with {len(node.args)} arguments raises TypeError — "
                f"it takes {wanted}.",
                f"Pass the object, the attribute name"
                f"{', and the value' if name == 'setattr' else ''} to {name}()."))
            continue
        if len(node.args) < 2 or node.keywords:
            continue
        attr = node.args[1]
        # ATR102 — non-string literal attribute name.
        if isinstance(attr, ast.Constant) and not isinstance(attr.value, str):
            findings.append(Finding(changed.path, line, "warning", "ATR102",
                f"{name}() with the attribute name {attr.value!r} raises "
                f"TypeError — the name must be a string.",
                "Pass the attribute name as a string."))
            continue
        if not (isinstance(attr, ast.Constant) and isinstance(attr.value, str)):
            continue
        # ATR105 — empty attribute name.
        if attr.value == "":
            findings.append(Finding(changed.path, line, "warning", "ATR105",
                f"{name}() with an empty attribute name can never match "
                f"a real attribute.",
                "Pass the real attribute name."))
            continue
        if not attr.value.isidentifier():
            continue
        # ATR103 — getattr with a literal name and no default.
        if name == "getattr" and len(node.args) == 2:
            findings.append(Finding(changed.path, line, "info", "ATR103",
                f'getattr(..., "{attr.value}") with no default is just '
                f"direct attribute access.",
                f"Use .{attr.value} directly."))
        # ATR104 — setattr/delattr with a literal name.
        elif name in ("setattr", "delattr"):
            findings.append(Finding(changed.path, line, "info", "ATR104",
                f'{name}(..., "{attr.value}") with a literal name is just '
                f"direct attribute access.",
                f"Use .{attr.value} directly."))
    return findings


def _check_type_checks(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python type-check rules TYC101–TYC105 (AST-based).

    TYC101 (warning): ``isinstance()`` and ``issubclass()`` take two
    arguments and ``callable()`` takes one, while ``type()`` takes
    one or three — any other count raises ``TypeError``. TYC102
    (warning): the class argument of ``isinstance()`` /
    ``issubclass()`` must be a type or a tuple of types, so a
    literal such as ``isinstance(value, 123)`` or a list such as
    ``isinstance(value, [int, str])`` raises ``TypeError``. TYC103
    (warning): ``isinstance(value, ())`` with an empty tuple of
    classes is always ``False``. TYC104 (info): the same class
    twice in the tuple, such as ``isinstance(value, (int, str,
    int))``, checks nothing extra the second time. TYC105 (info):
    ``isinstance(value, object)`` and ``issubclass(cls, object)``
    are always ``True`` because every class derives from
    ``object``. Best-effort limits: only the bare ``isinstance`` /
    ``issubclass`` / ``callable`` / ``type`` names; TYC101 ignores
    starred arguments and keyword forms; TYC102 only a literal,
    list, set or dict class argument, or such an element inside a
    tuple; TYC103 only the empty tuple literal; TYC104 only
    repeated bare class names inside a tuple; TYC105
    only the bare ``object`` name, alone or as the only tuple
    element.
    """
    findings: list[Finding] = []
    arg_counts = {"isinstance": (2, 2), "issubclass": (2, 2),
                  "callable": (1, 1)}

    def _bad_class_arg(node: ast.AST) -> bool:
        if isinstance(node, (ast.Constant, ast.List, ast.Set, ast.Dict)):
            return True
        if isinstance(node, ast.Tuple):
            return any(_bad_class_arg(elt) for elt in node.elts)
        return False

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in arg_counts and name != "type":
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        if not starred and not node.keywords:
            if name == "type":
                valid = len(node.args) in (1, 3)
                wanted = "1 or 3"
            else:
                low, high = arg_counts[name]
                valid = low <= len(node.args) <= high
                wanted = str(low)
            if not valid:
                findings.append(Finding(changed.path, line, "warning", "TYC101",
                    f"{name}() with {len(node.args)} arguments raises "
                    f"TypeError — it takes {wanted}.",
                    f"Pass {wanted} argument(s) to {name}()."))
                continue
        if name not in ("isinstance", "issubclass") or len(node.args) != 2 \
                or node.keywords:
            continue
        classes = node.args[1]
        if isinstance(classes, ast.Tuple) and not classes.elts:
            findings.append(Finding(changed.path, line, "warning", "TYC103",
                f"{name}(..., ()) with an empty tuple of classes is "
                f"always False.",
                "Pass the class or classes to check against."))
        elif _bad_class_arg(classes):
            findings.append(Finding(changed.path, line, "warning", "TYC102",
                f"{name}() with a non-type class argument raises "
                f"TypeError — it must be a type or a tuple of types.",
                "Pass a type, or a tuple of types, as the second argument."))
        elif isinstance(classes, ast.Tuple) and len(
                [elt.id for elt in classes.elts if isinstance(elt, ast.Name)]) != len(
                {elt.id for elt in classes.elts if isinstance(elt, ast.Name)}):
            findings.append(Finding(changed.path, line, "info", "TYC104",
                f"{name}() with the same class twice in its tuple "
                f"checks nothing extra the second time.",
                "List each class once."))
        elif (isinstance(classes, ast.Name) and classes.id == "object") or (
                isinstance(classes, ast.Tuple) and len(classes.elts) == 1
                and isinstance(classes.elts[0], ast.Name)
                and classes.elts[0].id == "object"):
            findings.append(Finding(changed.path, line, "info", "TYC105",
                f"{name}(..., object) is always True — every class "
                f"derives from object.",
                "Check against the specific class you mean."))
    return findings


def _check_objects(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python object identity/representation rules OBJ101–OBJ105.

    OBJ101 (warning): ``id()``, ``hash()``, ``repr()``, ``hex()``,
    ``oct()`` and ``bin()`` take exactly one argument while
    ``dir()`` and ``vars()`` take zero or one — any other count
    raises ``TypeError``. OBJ102 (warning): ``hash()`` of a list,
    dict or set literal raises ``TypeError`` because those types
    are unhashable. OBJ103 (info): ``repr(repr(value))`` reprs a
    string, so the result gains an extra layer of quotes around
    the first repr. OBJ104 (info): comparing ``id(left) ==
    id(right)`` is an identity check spelled out — ``left is
    right`` says it directly (and ``!=`` is ``is not``). OBJ105
    (warning): ``hex()``, ``oct()`` and ``bin()`` need an integer,
    so a string, float, ``None`` or container literal argument
    raises ``TypeError``. Best-effort limits: only the bare
    builtin names; OBJ101 ignores starred arguments and keyword
    forms; OBJ102 only a direct list/dict/set literal argument;
    OBJ103 only a direct nested bare ``repr()``; OBJ104 only a
    single ``==``/``!=`` comparison of two one-argument ``id()``
    calls; OBJ105 only a literal non-integer argument.
    """
    findings: list[Finding] = []
    one_arg = {"id", "hash", "repr", "hex", "oct", "bin"}
    zero_or_one = {"dir", "vars"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 \
                and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            sides = [node.left, node.comparators[0]]
            if all(isinstance(side, ast.Call)
                   and isinstance(side.func, ast.Name)
                   and side.func.id == "id" and len(side.args) == 1
                   and not side.keywords for side in sides):
                word = "is" if isinstance(node.ops[0], ast.Eq) else "is not"
                findings.append(Finding(
                    changed.path, _real(getattr(node, "lineno", 0)),
                    "info", "OBJ104",
                    "Comparing id() values is an identity check "
                    "spelled out.",
                    f"Use '{word}' to compare identity directly."))
            continue
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in one_arg and name not in zero_or_one:
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        if not starred and not node.keywords:
            valid = len(node.args) == 1 if name in one_arg \
                else len(node.args) <= 1
            if not valid:
                wanted = "1" if name in one_arg else "0 or 1"
                findings.append(Finding(
                    changed.path, line, "warning", "OBJ101",
                    f"{name}() with {len(node.args)} arguments raises "
                    f"TypeError — it takes {wanted}.",
                    f"Pass {wanted} argument(s) to {name}()."))
                continue
        if len(node.args) != 1 or node.keywords:
            continue
        arg = node.args[0]
        if name == "hash" and isinstance(arg, (ast.List, ast.Dict, ast.Set)):
            kind = {ast.List: "list", ast.Dict: "dict",
                    ast.Set: "set"}[type(arg)]
            findings.append(Finding(
                changed.path, line, "warning", "OBJ102",
                f"hash() of a {kind} literal raises TypeError — "
                f"{kind}s are unhashable.",
                "Hash an immutable value such as a tuple instead."))
        elif name == "repr" and isinstance(arg, ast.Call) \
                and isinstance(arg.func, ast.Name) \
                and arg.func.id == "repr" and len(arg.args) == 1:
            findings.append(Finding(
                changed.path, line, "info", "OBJ103",
                "repr(repr(...)) reprs a string, adding an extra "
                "layer of quotes around the first repr.",
                "Call repr() once."))
        elif name in ("hex", "oct", "bin") and (
                isinstance(arg, (ast.List, ast.Dict, ast.Set, ast.Tuple))
                or (isinstance(arg, ast.Constant)
                    and not isinstance(arg.value, int))):
            findings.append(Finding(
                changed.path, line, "warning", "OBJ105",
                f"{name}() needs an integer — a literal of another "
                f"type raises TypeError.",
                f"Pass an integer to {name}()."))
    return findings


def _check_bytes(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python bytes/bytearray rules BYT101–BYT105.

    BYT101 (warning): ``bytes()`` and ``bytearray()`` take at most
    three arguments (source, encoding, errors) while
    ``memoryview()`` takes exactly one — any other count raises
    ``TypeError``. BYT102 (warning): ``bytes("text")`` and
    ``bytearray("text")`` without an encoding raise ``TypeError``
    because a string needs an explicit encoding. BYT103 (info):
    ``bytes(bytes(value))`` converts bytes to bytes again, so the
    outer call adds nothing. BYT104 (warning): ``bytes([256])``
    and ``bytes([-1])`` raise ``ValueError`` because every value
    must be in range(0, 256). BYT105 (warning): ``bytes(1.5)``
    and ``bytes(None)`` raise ``TypeError`` because the source
    must be an integer, a bytes-like object or an iterable of
    integers. Best-effort limits: only the bare builtin names;
    BYT101 ignores starred arguments; BYT102 only a direct string
    literal with no encoding argument; BYT103 only a direct nested
    bare ``bytes()``; BYT104 only integer constants inside a
    direct list/tuple literal; BYT105 only a float or ``None``
    literal argument.
    """
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in ("bytes", "bytearray", "memoryview"):
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        if not starred:
            valid = len(node.args) <= 3 if name != "memoryview" \
                else len(node.args) == 1
            if not valid:
                wanted = "at most 3" if name != "memoryview" else "1"
                findings.append(Finding(
                    changed.path, line, "warning", "BYT101",
                    f"{name}() with {len(node.args)} arguments raises "
                    f"TypeError — it takes {wanted}.",
                    f"Pass {wanted} argument(s) to {name}()."))
                continue
        if name == "memoryview" or len(node.args) != 1:
            continue
        arg = node.args[0]
        has_encoding = any(kw.arg == "encoding" for kw in node.keywords)
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                and not has_encoding:
            findings.append(Finding(
                changed.path, line, "warning", "BYT102",
                f"{name}() of a string without an encoding raises "
                f"TypeError.",
                f'Pass an encoding, e.g. {name}(text, "utf-8"), '
                f"or use a bytes literal."))
        elif name == "bytes" and isinstance(arg, ast.Call) \
                and isinstance(arg.func, ast.Name) \
                and arg.func.id == "bytes":
            findings.append(Finding(
                changed.path, line, "info", "BYT103",
                "bytes(bytes(...)) converts bytes to bytes again — "
                "the outer call adds nothing.",
                "Use the inner bytes() result directly."))
        elif isinstance(arg, (ast.List, ast.Tuple)) and any(
                _byte_literal_out_of_range(elt) for elt in arg.elts):
            findings.append(Finding(
                changed.path, line, "warning", "BYT104",
                f"{name}() values must be in range(0, 256) — a "
                f"literal outside that range raises ValueError.",
                "Keep every value between 0 and 255."))
        elif isinstance(arg, ast.Constant) and (
                isinstance(arg.value, float) or arg.value is None):
            findings.append(Finding(
                changed.path, line, "warning", "BYT105",
                f"{name}() needs an integer, a bytes-like object or "
                f"an iterable of integers — this literal raises "
                f"TypeError.",
                f"Pass an integer count or bytes-like source to "
                f"{name}()."))
    return findings


def _byte_literal_out_of_range(node: ast.AST) -> bool:
    """True for an integer constant outside the byte range 0–255."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) \
            and not isinstance(node.value, bool):
        return not 0 <= node.value <= 255
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) \
            and isinstance(node.operand, ast.Constant) \
            and isinstance(node.operand.value, int):
        return node.operand.value != 0
    return False


def _check_chr_ord(tree: ast.AST, changed: ChangedFile, _real) -> list[Finding]:
    """Python chr/ord rules CHR101–CHR105.

    CHR101 (warning): ``chr()`` and ``ord()`` each take exactly
    one argument — any other count raises ``TypeError``. CHR102
    (warning): ``chr(1114112)`` and ``chr(-1)`` raise
    ``ValueError`` because the code point must be in
    range(0, 1114112). CHR103 (warning): ``ord("")`` and
    ``ord("ab")`` raise ``TypeError`` because ``ord()`` needs a
    string or bytes object of length exactly one. CHR104 (info):
    ``chr(ord(value))`` and ``ord(chr(value))`` convert there and
    back again, so the pair adds nothing. CHR105 (warning):
    ``chr("A")``, ``chr(1.5)``, ``chr(None)`` and ``ord(65)``
    raise ``TypeError`` because ``chr()`` needs an integer and
    ``ord()`` needs a one-character string or bytes object.
    Best-effort limits: only the bare builtin names; CHR101
    ignores starred arguments; CHR102 only an integer constant
    (optionally negated); CHR103 only a direct string or bytes
    literal; CHR104 only a direct nested bare ``chr()``/``ord()``
    call of the opposite name; CHR105 only a direct literal of
    the wrong type.
    """
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)):
            continue
        name = node.func.id
        if name not in ("chr", "ord"):
            continue
        line = _real(getattr(node, "lineno", 0))
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        if not starred and len(node.args) != 1:
            findings.append(Finding(
                changed.path, line, "warning", "CHR101",
                f"{name}() with {len(node.args)} arguments raises "
                f"TypeError — it takes exactly 1.",
                f"Pass exactly 1 argument to {name}()."))
            continue
        if len(node.args) != 1:
            continue
        arg = node.args[0]
        if name == "chr":
            code_point = _int_constant(arg)
            if code_point is not None and not 0 <= code_point <= 1114111:
                findings.append(Finding(
                    changed.path, line, "warning", "CHR102",
                    "chr() code points must be in range(0, 1114112) "
                    "— this literal raises ValueError.",
                    "Keep the code point between 0 and 1114111."))
            elif _is_bare_call(arg, "ord"):
                findings.append(Finding(
                    changed.path, line, "info", "CHR104",
                    "chr(ord(...)) converts a character to its code "
                    "point and straight back — the pair adds nothing.",
                    "Use the inner value directly."))
            elif isinstance(arg, ast.Constant) and not isinstance(
                    arg.value, int):
                findings.append(Finding(
                    changed.path, line, "warning", "CHR105",
                    "chr() needs an integer code point — this "
                    "literal raises TypeError.",
                    "Pass an integer code point to chr()."))
        else:
            if isinstance(arg, ast.Constant) and isinstance(
                    arg.value, (str, bytes)) and len(arg.value) != 1:
                findings.append(Finding(
                    changed.path, line, "warning", "CHR103",
                    "ord() needs a string or bytes object of length "
                    "exactly one — this literal raises TypeError.",
                    "Pass a single character to ord()."))
            elif _is_bare_call(arg, "chr"):
                findings.append(Finding(
                    changed.path, line, "info", "CHR104",
                    "ord(chr(...)) converts a code point to a "
                    "character and straight back — the pair adds "
                    "nothing.",
                    "Use the inner value directly."))
            elif isinstance(arg, ast.Constant) and not isinstance(
                    arg.value, (str, bytes)):
                findings.append(Finding(
                    changed.path, line, "warning", "CHR105",
                    "ord() needs a one-character string or bytes "
                    "object — this literal raises TypeError.",
                    "Pass a single character to ord()."))
    return findings


def _int_constant(node: ast.AST):
    """Integer value of a constant, optionally negated, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) \
            and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) \
            and isinstance(node.operand, ast.Constant) \
            and isinstance(node.operand.value, int) \
            and not isinstance(node.operand.value, bool):
        return -node.operand.value
    return None


def _is_bare_call(node: ast.AST, name: str) -> bool:
    """True for a direct call of the bare builtin ``name``."""
    return isinstance(node, ast.Call) \
        and isinstance(node.func, ast.Name) and node.func.id == name


def _check_style(
    tree: ast.AST, changed: ChangedFile, _real
) -> list[Finding]:
    """Python style rules STY004–STY005 (AST-based).

    STY004 (warning): two or more statements on one line, separated by
    ``;`` — the statements share a line number in the AST but sit at
    different columns. STY005 (warning): comparing a value to a
    singleton (``None``, ``True``, ``False``) with ``==`` or ``!=``
    instead of ``is`` / ``is not``.
    """
    findings: list[Finding] = []

    # STY004 — statements sharing a line.
    flagged_lines: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not isinstance(body, list) or len(body) < 2:
            continue
        by_line: dict[int, int] = {}
        for stmt in body:
            lineno = getattr(stmt, "lineno", 0)
            by_line[lineno] = by_line.get(lineno, 0) + 1
        for lineno, count in by_line.items():
            if count > 1 and lineno not in flagged_lines:
                flagged_lines.add(lineno)
                findings.append(
                    Finding(
                        changed.path,
                        _real(lineno),
                        "warning",
                        "STY004",
                        f"{count} statements on one line, separated by ';'.",
                        "Put each statement on its own line — it reads far better.",
                    )
                )

    # STY005 — == / != against a singleton.
    _SINGLETONS = (None, True, False)

    def _is_singleton(expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Constant):
            for value in _SINGLETONS:
                if expr.value is value:
                    return repr(value)
        return None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        for op, comparator in zip(node.ops, node.comparators):
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                continue
            name = _is_singleton(node.left) or _is_singleton(comparator)
            if name is None:
                continue
            verb = "==" if isinstance(op, ast.Eq) else "!="
            replacement = "is" if isinstance(op, ast.Eq) else "is not"
            findings.append(
                Finding(
                    changed.path,
                    _real(getattr(node, "lineno", 0)),
                    "warning",
                    "STY005",
                    f"Comparison to {name} with '{verb}' — use '{replacement}' instead.",
                    f"Singletons are compared by identity: 'x {replacement} {name}'.",
                )
            )
            break

    return findings


def _check_python_ast(changed: ChangedFile) -> list[Finding]:
    """Run AST checks on the added lines of a Python file.

    The added lines are stitched together and parsed as a module; if the
    fragment is not valid Python (e.g. half a function), the check is
    skipped instead of failing the whole review.
    """
    if not changed.path.endswith(".py"):
        return []
    source = "\n".join(line.text for line in changed.added)
    if not source.strip():
        return []
    # Map fragment line numbers (1-based in the stitched source) back to the
    # real line numbers in the new file, so findings point at the right place.
    real_lineno = [line.lineno for line in changed.added]

    def _real(fragment_lineno: int) -> int:
        if 1 <= fragment_lineno <= len(real_lineno):
            return real_lineno[fragment_lineno - 1]
        return 0

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = _real(getattr(node, "lineno", 0))
        end = _real(getattr(node, "end_lineno", 0) or 0) or start
        span = end - start + 1
        if span > MAX_FUNCTION_LINES:
            findings.append(
                Finding(changed.path, start, "warning", "CPL001",
                        f"Function '{node.name}' is {span} lines long (over {MAX_FUNCTION_LINES}).",
                        "Split it into smaller helpers with one job each.")
            )
        arg_count = len(node.args.args) + len(node.args.kwonlyargs)
        if arg_count > MAX_FUNCTION_ARGS:
            findings.append(
                Finding(changed.path, start, "info", "CPL002",
                        f"Function '{node.name}' takes {arg_count} arguments (over {MAX_FUNCTION_ARGS}).",
                        "Group related arguments into a dataclass or config object.")
            )
        depth = _nesting_depth(node)
        if depth > MAX_NESTING_DEPTH:
            findings.append(
                Finding(changed.path, start, "warning", "CPL003",
                        f"Function '{node.name}' nests {depth} levels deep (over {MAX_NESTING_DEPTH}).",
                        "Extract the inner branches into guard clauses or helpers.")
            )
        for default in node.args.defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                findings.append(
                    Finding(changed.path, start, "warning", "BUG005",
                            f"Mutable default argument in '{node.name}' is shared across calls.",
                            "Use None as the default and create the container inside the function.")
                )
                break
        returns = _count_returns(node)
        if returns > MAX_FUNCTION_RETURNS:
            findings.append(
                Finding(changed.path, start, "warning", "CPL004",
                        f"Function '{node.name}' has {returns} return statements (over {MAX_FUNCTION_RETURNS}).",
                        "Return early with guard clauses, or split the branches into helpers.")
            )
        for param in _bool_default_params(node):
            findings.append(
                Finding(changed.path, start, "info", "CPL005",
                        f"Boolean flag parameter '{param}' in '{node.name}' changes its behaviour from the call site.",
                        "Split it into two functions, or pass an enum / strategy object instead.")
            )
    findings.extend(_check_comprehensions_and_lambdas(tree, changed, _real))
    findings.extend(_check_imports(tree, changed, _real, source))
    findings.extend(_check_naming(tree, changed, _real))
    findings.extend(_check_style(tree, changed, _real))
    findings.extend(_check_errors(tree, changed, _real))
    findings.extend(_check_security(tree, changed, _real))
    findings.extend(_check_bugs(tree, changed, _real))
    findings.extend(_check_performance(tree, changed, _real))
    findings.extend(_check_docs(tree, changed, _real))
    findings.extend(_check_typing(tree, changed, _real))
    findings.extend(_check_async(tree, changed, _real))
    findings.extend(_check_idioms(tree, changed, _real))
    findings.extend(_check_logging(tree, changed, _real))
    findings.extend(_check_classes(tree, changed, _real))
    findings.extend(_check_functions(tree, changed, _real))
    findings.extend(_check_strings(tree, changed, _real))
    findings.extend(_check_returns(tree, changed, _real))
    findings.extend(_check_dicts(tree, changed, _real))
    findings.extend(_check_lists(tree, changed, _real))
    findings.extend(_check_loops(tree, changed, _real))
    findings.extend(_check_sets(tree, changed, _real))
    findings.extend(_check_comparisons(tree, changed, _real))
    findings.extend(_check_conditionals(tree, changed, _real))
    findings.extend(_check_numbers(tree, changed, _real))
    findings.extend(_check_booleans(tree, changed, _real))
    findings.extend(_check_tuples(tree, changed, _real))
    findings.extend(_check_files(tree, changed, _real))
    findings.extend(_check_exceptions(tree, changed, _real))
    findings.extend(_check_context_managers(tree, changed, _real))
    findings.extend(_check_decorators(tree, changed, _real))
    findings.extend(_check_generators(tree, changed, _real))
    findings.extend(_check_sorting(tree, changed, _real))
    findings.extend(_check_slicing(tree, changed, _real))
    findings.extend(_check_indexing(tree, changed, _real))
    findings.extend(_check_ranges(tree, changed, _real))
    findings.extend(_check_enumerate_zip(tree, changed, _real))
    findings.extend(_check_min_max(tree, changed, _real))
    findings.extend(_check_aggregation(tree, changed, _real))
    findings.extend(_check_lengths(tree, changed, _real))
    findings.extend(_check_rounding(tree, changed, _real))
    findings.extend(_check_division(tree, changed, _real))
    findings.extend(_check_powers(tree, changed, _real))
    findings.extend(_check_conversions(tree, changed, _real))
    findings.extend(_check_attributes(tree, changed, _real))
    findings.extend(_check_type_checks(tree, changed, _real))
    findings.extend(_check_objects(tree, changed, _real))
    findings.extend(_check_bytes(tree, changed, _real))
    findings.extend(_check_chr_ord(tree, changed, _real))
    return findings


# ---------------------------------------------------------------------------
# PR-level rules
# ---------------------------------------------------------------------------

_TEST_PATH = re.compile(r"(^|/)tests?/|test_.*\.py$|_test\.(py|js|ts|go)$|\.test\.(js|ts)$")
_SOURCE_PATH = re.compile(r"\.(py|js|ts|go|java|rb)$")


def _check_missing_tests(files: list[ChangedFile]) -> list[Finding]:
    """Flag PRs that change source files without touching any test file."""
    changed_sources = [f.path for f in files if _SOURCE_PATH.search(f.path)]
    if not changed_sources:
        return []
    if any(_TEST_PATH.search(f.path) for f in files):
        return []
    return [
        Finding(
            path=changed_sources[0],
            line=0,
            severity="warning",
            rule="TST001",
            message="Source files changed but no test file was touched in this PR.",
            suggestion="Add or update a test covering the new behaviour, or explain why none is needed.",
        )
    ]


def review_files(files: list[ChangedFile], ignore_rules: set[str] | None = None) -> list[Finding]:
    """Run every rule over the changed files and return all findings.

    ``ignore_rules`` is an optional set of rule ids (case-insensitive)
    to skip — for rules a repo has deliberately decided not to enforce,
    e.g. ``{"STY002"}`` to allow ``print()`` calls. Unknown ids are
    ignored harmlessly.
    """
    # Lazy import: checks_js needs Finding from this module.
    from .checks_js import check_js

    ignored = {rule.strip().upper() for rule in (ignore_rules or set()) if rule.strip()}
    findings: list[Finding] = []
    for changed in files:
        if changed.path.endswith((".md", ".txt", ".rst", ".json", ".yml", ".yaml", ".toml", ".lock")):
            continue
        findings.extend(_apply_line_rules(changed, SECURITY_RULES, "security"))
        findings.extend(_apply_line_rules(changed, BUG_RULES, "bugs"))
        findings.extend(_apply_line_rules(changed, STYLE_RULES, "style"))
        findings.extend(_check_python_ast(changed))
        findings.extend(check_js(changed))
    findings.extend(_check_missing_tests(files))
    findings = [f for f in findings if f.rule.upper() not in ignored]
    severity_rank = {"error": 0, "warning": 1, "info": 2}
    return sorted(findings, key=lambda f: (severity_rank[f.severity], f.path, f.line))
