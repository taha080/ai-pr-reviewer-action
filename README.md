# ai-pr-reviewer-action

Free, open-source GitHub Action that reviews PR diffs for **security issues,
bug patterns, complexity, imports, error handling, style and missing tests** — static analysis first, with an
optional AI summary when you bring your own Groq key (BYOK). No paid service,
no data stored anywhere.

**636 passing tests. It reviews its own pull requests.** Static analysis runs
entirely inside your GitHub Actions runner, so your code never leaves GitHub
unless you opt into the AI summary with your own key.

## Quick start (30 seconds)

Add `.github/workflows/pr-review.yml` to your repo:

```yaml
name: PR review
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: taha080/ai-pr-reviewer-action@v1.42
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

That is the whole setup. Open a pull request and one review comment appears,
updated in place on every push instead of spamming the thread.

> Pin a release tag such as `@v1.42`. The floating `@v1` tag still points at
> an early build, so it will not give you the current rules.

## What a real review looks like

This is the action's own comment on
[PR #42](https://github.com/taha080/ai-pr-reviewer-action/pull/42#issuecomment-7866909780),
not a mock-up:

> **AI PR Review — #42**
>
> No blocking issues, but 4 warnings worth a look.
>
> | Severity | Count |
> | --- | ---: |
> | Error | 0 |
> | Warning | 4 |
> | Info | 2 |
>
> - **MMX101** `examples/minmax-example.py`:10 — min() with no arguments raises TypeError.
>   - _Fix: Pass an iterable or the values to compare to min()._
> - **MMX105** `examples/minmax-example.py`:30 — min() with default= and more than one argument raises TypeError.
>   - _Fix: Pass one iterable with default=, or drop default=._
> - **TST001** — Source files changed but no test file was touched in this PR.

Every finding names the rule, the file and line, and a concrete fix. Rules
you have deliberately decided not to enforce can be silenced with
`ignore-rules`.

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). If it
catches something real in your repo, a star helps other people find it.


## What it checks

| Category | Examples |
| --- | --- |
| Security | Hardcoded credentials, `eval()` / `exec()`, shell injection (`shell=True`, `os.system`), unsafe `pickle` / `yaml.load`, weak hashes, disabled TLS verification; string commands to `subprocess`, `os.popen()`, `random` for tokens, `assert` outside tests, `tempfile.mktemp()`, world-writable `os.chmod()` (Python AST: SEC101–SEC105) |
| Bugs | Bare `except:`, silent `except Exception:`, mutable default arguments, `TODO` / `FIXME` markers, string-built queries; unreachable code after `return` / `raise` / `break` / `continue`, duplicate dict keys, `is` with a literal, constant `if` / `while` conditions, comparing a variable to itself (Python AST: BUG101–BUG105) |
| Performance | String concatenation with `+=` inside a loop, `range(len(x))`, membership tests against a list literal, loops that only append to a list, iterating `d.keys()` (Python AST: PERF101–PERF105) |
| Documentation | Public functions and classes without a docstring, empty docstrings, summary lines without a full stop, TODO / FIXME markers inside a docstring (Python AST: DOC101–DOC105) |
| Type hints | Public functions without a return annotation, unannotated parameters, bare `Any`, deprecated `typing.List` / `Dict` / `Set` / `Tuple` / `FrozenSet` / `Type` generics, functions annotated `-> None` that return a value (Python AST: TYP101–TYP105) |
| Async / concurrency | `time.sleep()` inside an `async def`, async functions called without `await`, `async def` functions that never await, `run_until_complete()` inside an `async def`, bare `asyncio.create_task()` statements that discard the task (Python AST: ASC101–ASC105) |
| Idioms | `open()` outside a `with` statement, `type(x) == T` instead of `isinstance`, `len(x) == 0` instead of truthiness, old-style `%` string formatting, `x in d.keys()` instead of `x in d` (Python AST: IDM101–IDM105) |
| Logging | Logging calls that format the message eagerly (`%`, f-strings, `str.format()`), `logging.exception()` outside an `except` handler, deprecated `logging.warn()` (Python AST: LOG101–LOG105) |
| Class design | Classes with attributes but no methods, `__init__` that only calls `super().__init__()` with the same arguments, methods that never use `self`, `__eq__` without `__hash__`, empty classes (Python AST: CLS101–CLS105) |
| Function design | Functions that return a value on some paths but fall off the end or return bare on others, parameters that are never used, return values inside generators, nested functions that are never called, default arguments that are function calls (Python AST: FN101–FN105) |
| Strings | f-strings with no placeholders, pure string methods whose result is discarded, `str()` on a string literal, two string literals joined with `+`, `.join()` on a single string (Python AST: STR101–STR105) |
| Return values | Results of in-place methods that return `None` used as values — `.sort()` / `.reverse()`, `.append()` / `.extend()` / `.insert()` / `.remove()` / `.clear()`, `.update()`, `.shuffle()`, `.add()` / `.discard()` (Python AST: RET101–RET105) |
| Dictionaries | Hand-rolled lookups that `.get()` / `.setdefault()` say in one call — `d[key] if key in d else default`, the same lookup as an `if` / `else`, `if key not in d: d[key] = default`, `dict()` with no arguments, `d[key] = d[key] + 1` instead of `+=` (Python AST: DCT101–DCT105) |
| Lists | Empty-list and copy longhand plus whole-list scans for one value — `list()` with no arguments, `[x for x in items]` identity copies, `items = items + [extra]` rebuilds, `sorted(items)[0]` / `sorted(items)[-1]` instead of `min()` / `max()`, `items.count(value) > 0` instead of `value in items` (Python AST: LST101–LST105) |
| Loops | Loop shapes that mislead or never end — a loop variable that is never used, `while True:` with no break/return/raise, a loop `else` with no `break` in the body, `for i in range(...)` only to subscript with `i` instead of `enumerate`, a loop body that is only `pass` (Python AST: LOP101–LOP105) |
| Sets | Empty-set and copy longhand plus rebuilds and guarded removes — `set([])` instead of `set()`, `set([...])` instead of a `{...}` literal, `{x for x in items}` identity copies, `s = s | {x}` / `s = s.union(...)` rebuilds, `if x in s: s.remove(x)` instead of `s.discard(x)` (Python AST: SET101–SET105) |
| Comparisons | Comparison shapes that hide the real test — `not (a == b)` instead of `a != b`, `a == b or a == c` instead of `a in (b, c)`, `a != b and a != c` instead of `a not in (b, c)`, `a < b and b < c` instead of the chained `a < b < c`, `a == 1 and a == 2` which can never be true (Python AST: CMP101–CMP105) |
| Conditionals | Conditional shapes that restate or ignore the test — `x if cond else x` with the same value on both branches, `if cond: return True` / `else: return False`, the same restatement as a flag assignment, an `else` branch that is only `pass`, an `if` branch that is only `pass` with all the work in the `else` (Python AST: CND101–CND105) |
| Numbers | Number shapes that change nothing or test the impossible — `x + 0` / `x * 1` identity arithmetic, `x * 0` which is always zero, unary `+x`, `abs(x) >= 0` which is always true, `x == 0.1` float equality (Python AST: NUM101–NUM105) |
| Booleans | Boolean shapes that restate, double-negate or absorb the test — `x is True` / `x is False` identity comparisons, `bool(x)` used directly as a test, `not not x` double negation, `x and True` / `x or False` identity operands, `x or True` / `x and False` which are always truthy / falsy (Python AST: BOL101–BOL105) |
| Tuples | Tuple shapes that convert, copy or rebuild without changing anything — `tuple()` with no arguments, `tuple([...])` / `tuple((...))` built from a literal, `tuple(x for x in items)` identity generator, `items = items + (extra,)` rebuild, `(first, second, third)[1]` constant index into a literal (Python AST: TUP101–TUP105) |
| File I/O | File handling that leaks, guesses or re-reads — `open(...)` in text mode without `encoding=`, explicit `.close()` calls, `.read().splitlines()` / `.read().split("\n")` instead of iterating the file, `for ... in f.readlines():` instead of `for ... in f:`, `json.loads(handle.read())` instead of `json.load(handle)` (Python AST: FIO101–FIO105) |
| Exceptions | Exception shapes that hide, swallow or never run — raising the generic `Exception` type, a `try`/`except` whose handler only re-raises, `return` / `break` / `continue` inside a `finally` block, `raise NotImplemented` instead of `NotImplementedError`, the same type caught by two handlers of one `try` (Python AST: EXC101–EXC105) |
| Context managers | Context-manager shapes that waste or bypass cleanup — a `with` body that is only `pass`, `with open(...) as handle:` where the handle is never used, nested `with` statements instead of one `with a, b:`, direct `.__enter__()` / `.__exit__()` calls instead of `with`, `with open(...)` inside a loop (Python AST: CM101–CM105) |
| Decorators | Decorator shapes that run twice or can never be called — the same decorator applied twice, a `@property` getter with parameters beyond `self`, `@staticmethod` and `@classmethod` together, `@property` combined with `@staticmethod` / `@classmethod`, `@dataclass` on a function instead of a class (Python AST: DEC101–DEC105) |
| Generators | Generator and iterator shapes that copy, exhaust or wrap for nothing — a loop that only yields each element instead of `yield from`, `yield from (item for item in items)` identity copies, `next(iterator)` with no default, `sum()` / `any()` / `all()` / `min()` / `max()` over a list comprehension instead of a generator expression, `for item in iter(items):` instead of iterating directly (Python AST: GEN101–GEN105) |
| Sorting | Sorting shapes that pass twice or cancel out — `items.sort()` immediately followed by `items.reverse()` instead of `sort(reverse=True)`, `sorted(sorted(items))` double sorts, `list(reversed(sorted(items)))` instead of `sorted(items, reverse=True)`, `key=lambda item: item` identity keys, `sorted(items)[::-1]` instead of `reverse=True` (Python AST: SRT101–SRT105) |
| Slicing | Slice shapes that copy twice, cancel out or mean something else — `items[:len(items)]` instead of `items[:]`, `items[::-1][::-1]` double reverses, `items[:][:]` double copies, `items[-0:]` where `-0` is just `0`, explicit `items[::1]` step (Python AST: SLC101–SLC105) |
| Indexing | Index shapes that spell out, mislead or can never be a test — `items[len(items) - 1]` instead of `items[-1]`, `items[-0]` where `-0` is just the first element, `[first, second][0]` constant index into a list literal, `items[:1][0]` slice-then-index, `if items.index(value):` which is falsy at position 0 and raises when absent (Python AST: IDX101–IDX105) |
| Ranges | Range shapes that spell out defaults, never run or raise — `range(0, stop)` instead of `range(stop)`, explicit `range(start, stop, 1)` step, `range(5, 5)` / `range(0)` which are always empty, `range(10, 0)` stepping away from the stop, `range(start, stop, 0)` zero step which raises `ValueError` (Python AST: RNG101–RNG105) |
| Enumerate / zip | Enumerate and zip shapes that spell out defaults, pair a value with itself or never run — `enumerate(items, start=0)` instead of `enumerate(items)`, `enumerate(range(stop))` where index and value are the same count, `zip()` with no iterables which is always empty, `zip(items, items)` pairing every element with itself, an `enumerate()` index that is never used (Python AST: ENM101–ENM105) |
| Min / max | Min and max shapes that raise, repeat or sort for nothing — `min()` / `max()` with no arguments which raises `TypeError`, `min(value, value)` passing the same value twice, `min(sorted(items))` sorting everything to read one end, `key=lambda item: item` identity keys, `min(a, b, default=0)` where `default=` with more than one argument raises `TypeError` (Python AST: MMX101–MMX105) |
| Aggregation | Sum, any and all shapes that raise, repeat a default or build for nothing — `sum()` / `any()` / `all()` with no arguments which raises `TypeError`, `sum(items, 0)` spelling out the default start, `any([])` / `all(())` over an empty literal which is always `False` / `True`, `len([x for x in items if cond])` building a list only to count it, `any(item == value for item in items)` spelling out a membership test (Python AST: AGG101–AGG105) |
| Lengths | Length shapes that raise, decide nothing or measure for nothing — `len()` with no argument or more than one which raises `TypeError`, `len(items) >= 0` / `len(items) < 0` which is always true / false, `len([1, 2, 3])` measuring a literal whose length is already known, `bool(len(items))` counting everything to ask whether anything is there, `len(sorted(items))` sorting everything only to count it (Python AST: LEN101–LEN105) |
| Rounding | Rounding and absolute-value shapes that raise, repeat or measure for nothing — `round()` / `abs()` with the wrong number of arguments which raises `TypeError`, `round(value, 0)` spelling out zero decimal places, `abs(abs(value))` double absolute values, `abs(-5)` measuring a literal whose value is already known, `round(round(value))` rounding a whole number twice (Python AST: RND101–RND105) |
| Division | Division and remainder shapes that raise, truncate or repeat — `total / 0` / `total % 0` / `divmod(total, 0)` dividing by a literal zero which raises `ZeroDivisionError`, `divmod(total)` with the wrong number of arguments which raises `TypeError`, `int(total / count)` truncating toward zero through a float, `(total // count, total % count)` spelling out the pair `divmod()` returns, `total % total` with a fixed result that still raises on zero (Python AST: DIV101–DIV105) |
| Powers | Power shapes that raise or hide their result — `pow(base)` with the wrong number of arguments which raises `TypeError`, `0 ** -1` / `pow(0, -1)` raising `ZeroDivisionError`, `area ** 0.5` spelling a square root as a power, `(base ** a) ** b` nesting one power inside another, `1 ** exponent` which is always 1 (Python AST: POW101–POW105) |
| Conversions | Conversion shapes that raise, repeat or convert a known literal — `int(text, 10, extra)` with too many arguments which raises `TypeError`, `int("not-a-number")` / `float("1.2.3")` raising `ValueError`, `int(int(value))` double conversions, `bool([])` / `bool(0)` literals with a known truth value, `int(3.9)` / `str(42)` numeric literals with a known result (Python AST: CNV101–CNV105) |
| Error handling | Silent `except` handlers (body is only `pass`), raising a new exception inside a handler without `from`, catching `BaseException`, a `try` block that does nothing (Python AST: ERR001–ERR004) |
| Complexity | Functions over 50 lines, over 5 arguments, nesting deeper than 3 levels, more than 5 returns, boolean flag parameters, nested or over-long comprehensions, lambdas assigned to a variable (Python AST: CPL001–CPL007; JS/TS via brace tracking) |
| Imports | Wildcard imports, unused imports, imports inside a function or class instead of at the top of the module (Python AST: IMP001–IMP003) |
| JavaScript / TypeScript | Leftover `console.log`, `debugger`, `var`, loose `==` / `!=`, `document.write`, `innerHTML` assignment, `parseInt` without a radix, blocking dialogs, `new Function()`, `: any` types, `eval()`, string timers, `with` statement, direct `document.cookie` access, comparator-less `.sort()`, long functions, too many parameters, deep nesting (JS011–JS018) |
| Tests | Source files changed with no test file touched in the PR |
| Style | Lines over 120 characters, leftover `print()` calls, trailing whitespace, multiple statements on one line, `==` comparisons to `None`/`True`/`False`, tab indentation (Python AST: STY003–STY006) |

Checks run on **added lines only** — it never nags about pre-existing code.
Every finding carries a stable rule id (`SEC001`, `BUG005`, `CPL001`, …),
a severity and a fix suggestion.

## Usage

```yaml
name: PR review
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: taha080/ai-pr-reviewer-action@v1.42
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on: error        # error | warning | none
```

The action posts **one comment per PR** and updates it on every push, so your
PR thread stays clean. `fail-on: error` (the default) fails the check when a
blocking finding exists; use `warning` to also fail on warnings, or `none`
to report without failing. If two workflows review the same PR (for example
this repo's dogfood workflow alongside the released action), give each a
different `comment-marker` so each keeps its own comment instead of
overwriting the other's:

```yaml
      - uses: taha080/ai-pr-reviewer-action@v1.42
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          comment-marker: security-scan   # its own comment, updated in place
```

To silence rules you have deliberately decided not to enforce, pass their
ids to `ignore-rules` (comma-separated, case-insensitive):

```yaml
      - uses: taha080/ai-pr-reviewer-action@v1.42
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          ignore-rules: STY002, BUG003   # allow print() and TODO markers
```

### Optional AI summary (BYOK Groq)

Add a `GROQ_API_KEY` repository secret and pass it in:

```yaml
      - uses: taha080/ai-pr-reviewer-action@v1.42
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          groq-api-key: ${{ secrets.GROQ_API_KEY }}
```

The key is only sent to Groq for that run and is never stored or logged.
Without it the action still reviews fully on static analysis alone.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `github-token` | yes | `${{ github.token }}` | Token to read the diff and post the comment |
| `groq-api-key` | no | `""` | Optional Groq key for the AI summary |
| `fail-on` | no | `error` | `error`, `warning` or `none` |
| `max-findings` | no | `30` | Max findings included in the comment |
| `ignore-rules` | no | `""` | Comma-separated rule ids to skip, e.g. `STY002, BUG003` |
| `comment-marker` | no | `""` | Name for this run's comment; two workflows on one PR need different markers |
| `pr-number` | no | `""` | PR to review (defaults to the triggering PR) |

## Outputs

| Output | Description |
| --- | --- |
| `findings` | Total number of findings |
| `errors` | Number of error-severity findings |
| `verdict` | One-line verdict of the review |

## Local run

No dependencies — Python 3.9+ standard library only.

```bash
python3 -m unittest discover -s tests -v   # run the tests
python3 -m py_compile src/*.py              # compile check
```

To review a PR locally, set `GITHUB_TOKEN`, `GITHUB_REPOSITORY`
(`owner/repo`) and a `GITHUB_EVENT_PATH` JSON file containing
`{"pull_request": {"number": 1}}`, then run `python3 src/main.py`.

## How it works

```
PR diff (GitHub API) → src/diffparse.py → src/checks.py → src/report.py → PR comment
                                        ↘ optional Groq summary (BYOK)
```

- `src/diffparse.py` — parses unified diffs into added lines with real line numbers.
- `src/checks.py` — the rule engine (regex rules + Python AST checks + PR-level tests check).
- `src/checks_js.py` — the JavaScript / TypeScript rule set (JS001–JS018).
- `src/report.py` — renders the Markdown review comment.
- `src/main.py` — fetches the diff, runs the checks, posts/updates the comment.

The repo dogfoods itself: `.github/workflows/dogfood.yml` runs the action
from the PR's own checkout (`uses: ./`) on every pull request, and
`examples/bad-example.js` / `examples/bad-example.py` are fixtures with
deliberately flagged code so each rule change can be verified against a real
review comment.

## Status

Day 1 (6 Nov 2026): core action shipped — rule engine, report renderer,
entry point, tests (11 passing), CI workflow and this README.

Day 2 (7 Nov 2026): JS/TS rule set shipped (JS001–JS010, 7 new tests,
18 passing) and the action now dogfoods itself — `.github/workflows/dogfood.yml`
reviews this repo's own PRs with the local action, verified against real
PR #1 using the `examples/bad-example.js` fixture (dogfooding caught and
fixed a JS002 bug: `debugger` with a trailing comment was missed). Release
v1 published the same day.

Day 3 (8 Nov 2026): JS/TS complexity rules shipped (JS011–JS013, 11 new tests,
29 passing) — long functions, too many parameters and deep nesting, measured
with a brace-tracking scanner that ignores strings/comments and does not count
object literals as nesting. Dogfooded on real PR #2: the action's own review
comment flagged JS011/JS012/JS013 on the fixture (61-line, 6-parameter,
4-level function), and the PR was merged. Next: Dependabot triage on
aws-eks-devops-platform, or the next rule set.

Day 4 (9 Nov 2026): Dependabot triage on aws-eks-devops-platform — all 12 open
Dependabot PRs merged after CI-green + version-only checks (tls patch bumps,
Python deps incl. pytest 9.2.0 and sqlalchemy 2.1.8 after Dependabot rebases,
CI-action majors incl. checkout 7 and setup-python 7). JS/TS dangerous-API
rules shipped (JS014–JS018, 3 new tests, 32 passing): `eval()`, string timers,
the `with` statement, direct `document.cookie` access and comparator-less
`.sort()`. Dogfooded on real PR #3: the action's own review comment flagged
JS014–JS018 on the fixture (plus SEC002 on `eval()`), and the PR was merged.
Note: the "PR review example" check on that PR failed by design — the released
v1 action flags the deliberately-bad fixture's `eval()` as an error and
`fail-on: error` exits 1; the CI and dogfood checks that test the change were
green, so the merge went ahead on those.

Day 5 (10 Nov 2026): Python complexity/quality rules shipped (CPL004–CPL007,
6 new tests, 38 passing) — more than 5 returns, boolean flag parameters,
nested or over-long comprehensions, and lambdas assigned to a variable.
Returns inside nested functions are not counted, and a nested comprehension
is flagged once, on the outer one. Dogfooded on real PR #4: the action's own
review comment flagged CPL004/CPL005/CPL006/CPL007 on the new
`examples/bad-example.py` fixture (plus the expected TST001), and the PR was
merged with all 3 checks green. Next: a v1.1 release with JS001–JS018 and
CPL004–CPL007.

Day 6 (11 Nov 2026): `ignore-rules` input shipped (5 new tests, 43 passing)
— pass comma-separated rule ids (case-insensitive) to silence rules a repo
has deliberately decided not to enforce, e.g. `ignore-rules: STY002`. It is
wired through `review_files()`, `main.py` and `action.yml`, and applies to
every rule category including the PR-level TST001 check. Dogfooded on real
PR #5: the dogfood workflow passes `ignore-rules: STY002`, and the action's
own review comment flagged BUG003 on the new `examples/ignore-example.py`
fixture but NOT STY002, exactly as intended; the PR was merged. Release v1.1 published the same day.

Day 7 (12 Nov 2026): Python import rules shipped (IMP001–IMP003, 6 new tests,
49 passing) — wildcard imports, unused imports, and imports inside a function
or class instead of at the top of the module. IMP002 only flags a name that is
never used anywhere else in the added lines, and is skipped entirely when the
fragment defines `__all__` (re-exported names are used by definition).
Dogfooded on real PR #6: the dogfood run's review comment flagged
IMP001/IMP002/IMP003 on the new `examples/import-example.py` fixture (plus the
expected TST001), and the PR was merged with all 3 checks green. Next: a v1.2
release with IMP001–IMP003, or the next rule set.

Day 8 (13 Nov 2026): Python naming rules shipped (NAM001–NAM004, 8 new tests,
57 passing) — function names not in snake_case, class names not in
PascalCase, module-level constants not in UPPER_SNAKE_CASE, and names that
shadow a Python builtin (parameters, assignments, loop targets, and
function/class names; methods inside a class body are exempt from the
shadowing check since they do not hide the builtin in module scope, and
dunder methods are exempt from the snake_case check). NAM003 only fires on
a literal-valued module constant that already uses mixed case — plain
lowercase module variables are left alone. Dogfooded on real PR #7: the
action's own review comment flagged NAM001/NAM002/NAM003/NAM004 (twice) on
the new `examples/naming-example.py` fixture (plus the expected TST001), and
the PR was merged with all 3 checks green. Next: a v1.2 release with
IMP001–IMP003 and NAM001–NAM004, or the next rule set.

Day 9 (14 Nov 2026): Python style rules shipped (STY003–STY006, 7 new tests,
64 passing) — trailing whitespace, multiple statements on one line separated
by `;`, comparisons to `None`/`True`/`False` with `==`/`!=` instead of
`is`/`is not`, and tab indentation. STY004 and STY005 are AST checks (two
statements share a line number; a comparison node with a singleton operand),
while STY003 and STY006 are line checks that run on every file type.
Dogfooded on real PR #8: the action's own review comment flagged STY003,
STY004, STY005 (twice) and STY006 on the new `examples/style-example.py`
fixture (plus the expected TST001), and the PR was merged with all 3 checks
green. Next: a v1.2 release with IMP001–IMP003, NAM001–NAM004 and STY003–STY006,
or the next rule set. Release v1.2 published the same day.

Day 10 (15 Nov 2026): `comment-marker` input shipped (9 new tests,
73 passing) — give each workflow reviewing the same PR a different marker
name and each keeps its own review comment, keyed by a hidden HTML comment
(`<!-- ai-pr-reviewer:<name> -->`); names are sanitised (only letters,
digits, `-` and `_`, runs of `-` collapsed) and an empty name falls back
to the default marker. The repo's own dogfood workflow now uses
`comment-marker: dogfood`. Dogfooded on real PR #9: the dogfood run's
comment flagged TST001 + STY003 (and no STY002, which dogfood ignores),
while the released example run posted its own separate comment flagging
TST001 + STY002 — the two comments no longer overwrite each other, fixing
the clash seen on PRs #6–#8, where the later run kept overwriting the
shared comment. Note: the example run did not flag STY003 because the `v1`
tag still pointed at the Day 2 code (7 Nov) — the major tag was never moved
for v1.1 or v1.2. Release v1.3 published the same day. Note: the `v1` tag
still points at the Day 2 code — the release edit page offers no way to
move a tag, so `@v1` users still get the old rules until the tag is moved
with a git tag push (follow-up). Next: the next rule
set (e.g. Python error-handling rules), or a first check for another language.

Day 11 (15 Nov 2026): Python error-handling rules shipped (ERR001–ERR004,
10 new tests, 83 passing) — an `except` handler whose body is only `pass`
silently swallows the error, raising a new exception inside a handler without
`from` loses the original traceback (a bare re-raise and `raise ... from e`
or `from None` are left alone), catching `BaseException` also swallows
`KeyboardInterrupt` and `SystemExit`, and a `try` block whose body is only
`pass` does nothing. The checks are AST-based, so a nested handler's raise
is reported once, on the handler that owns it, and a raise inside a nested
function defined in a handler is not flagged. Dogfooded on real PR #10: the
action's own review comment flagged ERR001/ERR002/ERR003/ERR004 on the new
`examples/error-example.py` fixture (plus the expected TST001), and the PR
was merged with all 3 checks green. Release v1.4 published the same day.
Note: the `v1` tag still points at the Day 2 code — the release edit page
offers no way to move a tag, so `@v1` users still get the old rules until
the tag is moved with a git tag push (follow-up). Next: the next rule set,
or a first check for another language.

Day 12 (16 Nov 2026): Python security rules shipped (SEC101–SEC105, 11 new tests, 94 passing) — a subprocess call given a string command instead of a list, os.popen() which always runs through the shell, the random module used to build a token/password/secret (use secrets instead), assert statements outside test code (stripped with python -O), tempfile.mktemp() with its predictable filenames, and os.chmod() with a world-writable mode. The checks are AST-based and best-effort by design: a variable holding the command cannot be checked, so only literal strings and f-strings are flagged for SEC101, and SEC102 only fires on a direct random.* call assigned to a sensitively-named variable. Dogfooded on real PR #11: the action's own review comment flagged SEC101 (three times), SEC102, SEC103, SEC104 and SEC105 on the new examples/security-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.5 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 13 (17 Nov 2026): Python bug rules shipped (BUG101–BUG105, 12 new tests, 106 passing) — code after `return` / `raise` / `break` / `continue` in the same block never runs, a dict literal with the same constant key twice silently overwrites the earlier value, `is` / `is not` with a literal number, string or bytes value compares identity instead of value, a constant `if` / `while` condition makes the branch always run or never run (`while True` is exempt as the standard infinite-loop idiom), and comparing a variable to itself (`x == x`) is almost certainly a typo. The checks are AST-based and best-effort by design: only statements in the same body list are checked for BUG101, so code after an `if` that returns is left alone, and BUG102 only compares constant keys. Dogfooded on real PR #12: the action's own review comment flagged BUG101 (twice), BUG102, BUG103 (twice), BUG104 (twice) and BUG105 on the new `examples/bug-example.py` fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.6 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 14 (18 Nov 2026): Python performance rules shipped (PERF101–PERF105, 15 new tests, 121 passing) — string concatenation with `+=` inside a loop is quadratic (collect the parts and `''.join(...)` once), `range(len(x))` (iterate the sequence directly, or use `enumerate` when the index is needed), a membership test against a list literal scans the whole list on every check (use a set or frozenset), a loop whose body only appends to a fresh list is a list comprehension in disguise, and `for k in d.keys():` is redundant since iterating a dict already yields its keys. The checks are AST-based and best-effort by design: PERF101 only fires for names assigned a string literal in the same function, so `total += 1` on a number is left alone; PERF103 only flags list literals, not tuples or variables; PERF104 only fires when the list was assigned `[]` in the same function. Dogfooded on real PR #13: the action's own review comment flagged PERF101, PERF102, PERF103, PERF104 and PERF105 on the new `examples/perf-example.py` fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.7 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 15 (19 Nov 2026): Python documentation rules shipped (DOC101–DOC105, 12 new tests, 133 passing) — a public function or method without a docstring, a public class without a docstring, a docstring that is empty or only whitespace, a docstring whose summary line does not end with a full stop, and a TODO / FIXME / XXX marker inside a docstring. The checks are AST-based and best-effort by design: private and dunder names are exempt, as are `test_*` functions and `Test*` classes, which are self-documenting by convention. Dogfooded on real PR #14: the action's own review comment flagged DOC101, DOC102, DOC103, DOC104 and DOC105 on the new `examples/doc-example.py` fixture (plus BUG003 on the TODO line and the expected TST001), and the PR was merged with all 3 checks green. Release v1.8 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so `@v1` users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 16 (20 Nov 2026): Python type-hint rules shipped (TYP101–TYP105, 15 new tests, 148 passing) — a public function or method without a return type annotation, an unannotated parameter (self/cls exempt), a bare `Any` annotation that switches the type checker off, a deprecated `typing.List` / `Dict` / `Set` / `Tuple` / `FrozenSet` / `Type` generic (use the builtin generics instead), and a function annotated `-> None` that returns a value. The checks are AST-based and best-effort by design: private, dunder and `test_*` functions are exempt from TYP101/TYP102, as are stub bodies and `@overload` / `@abstractmethod` definitions, and TYP104 only recognises bare `List` / `Dict` / ... spellings when the same fragment imports them from `typing`. Dogfooded on real PR #15: the action's own review comment flagged TYP101, TYP102, TYP103, TYP104 (twice) and TYP105 on the new `examples/typing-example.py` fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.9 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so `@v1` users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 17 (21 Nov 2026): Python async/concurrency rules shipped (ASC101–ASC105, 10 new tests, 158 passing) — `time.sleep()` inside an `async def` blocks the whole event loop (use `await asyncio.sleep(...)` instead), calling an async function without `await` builds a coroutine that never runs, an `async def` that never awaits anything is probably a plain function in disguise, `loop.run_until_complete(...)` inside an `async def` raises because the loop is already running, and a bare `asyncio.create_task(...)` statement drops the task handle so the task can be garbage-collected mid-flight and its exceptions lost. The checks are AST-based and best-effort by design: ASC102 only recognises async functions defined in the same fragment (plus `asyncio.sleep`), calls passed to `create_task` / `ensure_future` / `gather` / `run_until_complete` / `wait` are exempt because they schedule the coroutine on purpose, and stub bodies (including a docstring plus `pass` / `...`) and async generators are exempt from ASC103. Dogfooded on real PR #16: the action's own review comment flagged ASC101, ASC102, ASC103, ASC104 and ASC105 on the new `examples/async-example.py` fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.10 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so `@v1` users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 18 (22 Nov 2026): Python idiom rules shipped (IDM101–IDM105, 11 new tests, 169 passing) — `open()` outside a `with` statement leaks the file handle (use `with open(...) as f:` so it closes even on error), `type(x) == T` compares the exact type and misses subclasses (use `isinstance(x, T)`), `len(x) == 0` / `!= 0` / `> 0` is the long way of writing `not x` / `x`, old-style `"...%s..." % value` formatting is superseded by f-strings and `str.format()`, and `x in d.keys()` is redundant since membership in a dict already tests its keys. The checks are AST-based and best-effort by design: only the direct `with open(...) as f:` form exempts IDM101 (a handle opened earlier and closed by hand is still flagged), and only the bare `open` / `type` / `len` names are recognised. Dogfooded on real PR #17: the action's own review comment flagged IDM101, IDM102, IDM103 (twice), IDM104 and IDM105 on the new `examples/idiom-example.py` fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.11 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so `@v1` users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 19 (23 Nov 2026): Python logging rules shipped (LOG101–LOG105, 11 new tests, 180 passing) — a logging call that formats its message eagerly with `%` builds the string even when the level is disabled (pass the values as arguments instead), an f-string message has the same problem, `logging.exception()` outside an `except` handler has no active exception to log (use `logging.error(...)` or move the call into a handler), a message built with `str.format(...)` is eager formatting too, and `logging.warn()` is deprecated in favour of `logging.warning()`. The checks are AST-based and best-effort by design: only calls of the form `<name>.<level>(...)` are recognised, where `<name>` is a bare name such as `logging` or `logger`, and a function defined inside an `except` handler counts as outside it for LOG103. Dogfooded on real PR #18: the action's own review comment flagged LOG101, LOG102, LOG103, LOG104 and LOG105 on the new `examples/logging-example.py` fixture (plus IDM104 on the `%` line and the expected TST001), and the PR was merged with all 3 checks green. Release v1.12 published the same day. Note: the `v1` tag still points at the Day 2 code — the release edit page offers no way to move a tag, so `@v1` users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 20 (24 Nov 2026): Python class-design rules shipped (CLS101–CLS105, 13 new tests, 193 passing) — a class that defines attributes but no methods is only a data container (use a @dataclass or a NamedTuple), an __init__ that only passes its arguments through to super().__init__() adds nothing (delete it), a method that never uses self does not need an instance (make it a @staticmethod), a class that defines __eq__ without __hash__ makes its instances unhashable, and a class whose body is only a docstring and/or pass is an empty placeholder. The checks are AST-based and best-effort by design: CLS103 counts a zero-argument super() call as using self, stub methods, dunder methods and @staticmethod / @classmethod / @property / @abstractmethod methods are exempt from CLS103, and CLS102 only fires when every argument passed to super() is one of the __init__ parameters. Dogfooded on real PR #19: the action's own review comment flagged CLS101, CLS102, CLS103, CLS104 and CLS105 on the new examples/class-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.13 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 21 (25 Nov 2026): Python function-design rules shipped (FN101–FN105, 15 new tests, 208 passing) — a function that returns a value on some paths but falls off the end or returns bare on others hands callers None by accident (return an explicit value on every path), a parameter that is never read misleads callers about what the function needs (remove it), a return with a value inside a generator is silently discarded (yield the value instead), a nested function that is never called is dead code (delete it or call it), and a default argument that is a function call is evaluated once when the function is defined, so every call shares the same object (use None as the default and call the function inside the body). The checks are AST-based and best-effort by design: FN101 treats a trailing if/else whose branches both return as returning, FN102 counts a parameter as used if its name is loaded anywhere in the function including inside a nested function, and FN102 skips self/cls, *args/**kwargs and stub/@overload/@abstractmethod functions. Dogfooded on real PR #20: the action's own review comment flagged FN101, FN102, FN103, FN104 and FN105 on the new examples/function-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.14 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 22 (26 Nov 2026): Python string rules shipped (STR101–STR105, 13 new tests, 221 passing) — an f-string with no placeholders is just a plain string with a needless f prefix (drop the prefix), a pure string method called as a bare statement such as name.strip() builds a new string and throws it away because strings are immutable (assign or return the result), str() called on a string literal is redundant (use the literal directly), two string literals joined with + should be merged into one literal, and .join() called on a single string such as ','.join('abc') joins it character by character (pass a list of strings instead). The checks are AST-based and best-effort by design: STR102 recognises the method name only, since the receiver's type cannot be known from a diff fragment, and STR105 only flags a literal argument, not a variable that happens to hold a string. Dogfooded on real PR #21: the action's own review comment flagged STR101, STR102, STR103, STR104 and STR105 on the new examples/string-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.15 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 23 (27 Nov 2026): Python return-value rules shipped (RET101–RET105, 13 new tests, 234 passing) — the result of .sort() or .reverse() used as a value is always None because both work in place (call them on their own line, or use sorted() / reversed()), and the same trap applies to the in-place list mutators .append(), .extend(), .insert(), .remove() and .clear(), to .update() merging a dict or set in place, to .shuffle() shuffling a list in place, and to the set mutators .add() and .discard(). The checks are AST-based and best-effort by design: a call standing alone as a bare statement is exempt since the in-place change is the point there, the method name alone is recognised since the receiver's type cannot be known from a diff fragment, and RET104 only recognises the attribute form random.shuffle(...), not a bare shuffle(...) from a from-import. Dogfooded on real PR #22: the action's own review comment flagged RET101, RET102, RET103, RET104 and RET105 on the new examples/return-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.16 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 24 (28 Nov 2026): Python dictionary rules shipped (DCT101–DCT105, 14 new tests, 248 passing) — d[key] if key in d else default looks the key up twice (use d.get(key, default)), the same lookup written as an if/else assigning d[key] on one branch and a default on the other is the same one-liner, if key not in d: d[key] = default inserts a default by hand (use d.setdefault(key, default)), dict() with no arguments is the empty dict in longhand (use {}), and d[key] = d[key] + 1 states the update the long way (use d[key] += 1, or collections.Counter for counting). The checks are AST-based and best-effort by design: the dict and key are matched by name and expression shape only, since their types cannot be known from a diff fragment, DCT102 only recognises a single assignment on each branch, and DCT105 only fires when the right-hand side is a binary operation on the very same subscript. Dogfooded on real PR #23: the action's own review comment flagged DCT101, DCT102, DCT103, DCT104 and DCT105 on the new examples/dict-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.17 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 25 (29 Nov 2026): Python list rules shipped (LST101–LST105, 14 new tests, 262 passing) — list() with no arguments is the empty list in longhand (use []), an identity comprehension such as [item for item in items] copies the iterable without changing anything (use list(items)), items = items + [extra] rebuilds the whole list just to add to it (use items.append(extra), items.extend([...]) or items += [...]), sorted(items)[0] and sorted(items)[-1] sort the whole list to read one end (use min(items) / max(items), a single pass), and items.count(value) > 0 counts every match just to ask whether one exists (use value in items, which stops at the first match; the == 0 form maps to value not in items). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, LST102 only recognises a single-generator comprehension whose element is exactly the loop variable, LST103 only the x = x + [...] form with a list literal on the right, LST104 only the constant indexes 0 and -1 on a bare sorted(...) call, and LST105 only a .count(...) call compared against the constants 0 or 1. Dogfooded on real PR #24: the action's own review comment flagged LST101, LST102, LST103, LST104 and LST105 on the new examples/list-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.18 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 26 (30 Nov 2026): Python loop rules shipped (LOP101–LOP105, 14 new tests, 276 passing) — a loop variable that is never used only counts or repeats (name it `_`), `while True:` with no break, return or raise never ends, a loop `else` with no `break` in the body always runs and misleads readers who expect "no break happened", `for i in range(...)` only to subscript with `i` makes the index do all the work (use `enumerate(...)`, which gives the index and the value together), and a loop body that is only `pass` does nothing at all. The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, LOP101 only recognises a single-name loop target and counts a name loaded anywhere in the body (including nested functions) as used, LOP102/LOP103 only count a `break` at the loop's own level (a break inside a nested loop leaves the outer loop running) and ignore exits inside nested function or class definitions, LOP104 only recognises `range(...)` with one or two arguments (a step argument has no `enumerate` equivalent), and LOP105 ignores a leading string-literal statement before the `pass`. Dogfooded on real PR #25: the action's own review comment flagged LOP101, LOP102, LOP103, LOP104 and LOP105 on the new examples/loop-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.19 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 27 (1 Dec 2026): Python set rules shipped (SET101–SET105, 14 new tests, 290 passing) — `set([])` builds an empty set from an empty literal (use `set()`; there is no empty-set literal, since `{}` is a dict), `set([...])` wraps a literal in a `set()` call (use the `{...}` set literal), an identity comprehension such as `{tag for tag in tags}` copies the iterable without changing anything (use `set(tags)`), `tags = tags | {tag}` / `tags = tags.union(...)` rebuilds the whole set just to add to it (use `tags.add(...)`, `tags.update(...)` or `tags |= ...`), and `if tag in tags: tags.remove(tag)` guards `remove()` with a membership test (use `tags.discard(tag)`, which removes the value if present and does nothing otherwise). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, SET101/SET102 only recognise a bare `set(...)` call with a single list/tuple literal argument, SET103 only a single-generator comprehension whose element is exactly the loop variable, SET104 only the `s = s | ...` / `s = s.union(...)` forms assigned back to the same name, and SET105 only a single `remove` call as the whole `if` body, matched to the membership test by unparsed expression text. Dogfooded on real PR #26: the action's own review comment flagged SET101, SET102, SET103, SET104 and SET105 on the new examples/set-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.20 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 28 (2 Dec 2026): Python comparison rules shipped (CMP101–CMP105, 15 new tests, 305 passing) — `not (status == "done")` negates an equality comparison (use `status != "done"`; the flipped operator says it directly), `code == 200 or code == 201` repeats the same operand in every comparison (use `code in (200, 201)`, one membership test instead of repeated equality), `code != 200 and code != 201` is the mirror image (use `code not in (200, 201)`), `low < value and value < high` spells out a chained comparison by hand (use `low < value < high`, which evaluates the middle value once), and `code == 200 and code == 404` can never be true, since one value cannot equal two different constants (use `or` if either value is acceptable, or compare against a single value). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, comparisons against `None` / `True` / `False` are left to STY005 and never flagged here, CMP101 only recognises a single `==` / `!=` comparison directly under `not`, CMP102/CMP103/CMP105 only a flat `or` / `and` whose every value is a single-operator comparison with the same left operand (matched by unparsed expression text), CMP104 only exactly two comparisons in the same direction sharing the middle expression, and CMP105 only constant comparators that differ by value. Dogfooded on real PR #27: the action's own review comment flagged CMP101, CMP102, CMP103, CMP104 and CMP105 on the new examples/comparison-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.21 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 29 (3 Dec 2026): Python conditional rules shipped (CND101–CND105, 12 new tests, 317 passing) — `value if ready else value` returns the same value on both branches so the test decides nothing (use the value on its own), `if ready: return True` with `else: return False` only restates the test (return the test itself), the same restatement written as an assignment to a flag (assign the test itself), an `else` branch whose body is only `pass` does nothing (remove the branch), and an `if` branch whose body is only `pass` leaves all the work in the `else` (invert the test and keep only the real branch). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, CND101 matches the two branches by unparsed expression text, CND102/CND103 only recognise a single statement per branch (a `True` / `False` return, or an assignment of `True` / `False` to one plain name), CND104/CND105 only a branch body that is exactly one `pass`, and `elif` chains are never flagged. Dogfooded on real PR #28: the action's own review comment flagged CND101, CND102, CND103, CND104 and CND105 on the new examples/conditional-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.22 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 30 (4 Dec 2026): Python number rules shipped (NUM101–NUM105, 15 new tests, 332 passing) — `value + 0` and `value * 1` are identity arithmetic that return the value unchanged (use the value on its own), `value * 0` is always zero so the other operand never matters (use 0 directly, or fix the multiplier), unary `+value` leaves a number unchanged (drop the `+` sign), `abs(value) >= 0` is always true since an absolute value is never negative (remove the test), and `value == 0.1` compares against a float literal with `==`, a precision trap since most decimal fractions have no exact binary form (compare with `math.isclose()`). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, NUM101/NUM102 only recognise a bare numeric constant (`0` / `1`, including `0.0` / `1.0`) on one side of the operation with a non-constant value on the other so constant folding such as `1 + 0` is left alone, NUM103 only flags a unary plus on a non-constant operand, NUM104 only recognises the bare `abs(...)` name against the constant `0` in a single comparison, and NUM105 only recognises a single `==` / `!=` comparison with a float literal on one side. Dogfooded on real PR #29: the action's own review comment flagged NUM101, NUM102, NUM103, NUM104 and NUM105 on the new examples/number-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.23 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 31 (5 Dec 2026): Python boolean rules shipped (BOL101–BOL105, 14 new tests, 346 passing) — `value is True` only matches the exact `True` singleton while truthiness is usually what is meant (use the value directly in the test), `bool(value)` used directly as a test adds nothing since the test already uses truthiness (drop the `bool()` call), `not not value` is a double negation (use `bool(value)` when a real boolean is needed), `value and True` never changes the outcome since `True` is the identity for `and` (use the value on its own), and `value or True` is always truthy so the other operand never matters (use `True` directly, or fix the operand). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, BOL101 only recognises a single `is` / `is not` comparison with the `True` / `False` constant on one side and a non-constant value on the other (`==` / `!=` against singletons stays STY005's job, and constant folding such as `True is True` is left alone), BOL102 only recognises the bare `bool(...)` name with exactly one argument in a test position (the test of an `if` / `while` / conditional expression, or directly under `not`), and BOL104 / BOL105 only recognise a two-operand `and` / `or` with a `True` / `False` constant on one side and a non-constant value on the other. Dogfooded on real PR #30: the action's own review comment flagged BOL101, BOL102, BOL103, BOL104 and BOL105 on the new examples/boolean-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.24 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 32 (6 Dec 2026): Python tuple rules shipped (TUP101–TUP105, 16 new tests, 362 passing) — `tuple()` with no arguments is an empty tuple in longhand (use the literal `()`), `tuple([1, 2])` builds a tuple from a literal just to convert it (use the tuple display `(1, 2)` directly), `tuple(item for item in items)` copies the iterable unchanged (use `tuple(items)` — same copy, one call), `items = items + (extra,)` rebuilds the tuple just to add to it (use `items += (extra,)`, the augmented form of the same rebinding), and `(first, second, third)[1]` indexes a tuple literal with a constant index just to read one element back out (use the element directly). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, TUP102 only recognises a bare `tuple(...)` call with a single list or tuple literal argument, TUP103 only a single-generator generator expression whose element is exactly the loop variable, TUP104 only the `x = x + (...)` form with a tuple literal on the right, and TUP105 only a constant integer index (including negative indexes) into a tuple literal. Dogfooded on real PR #31: the action's own review comment flagged TUP101, TUP102, TUP103, TUP104 and TUP105 on the new examples/tuple-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.25 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 33 (8 Dec 2026): Python file-I/O rules shipped (FIO101–FIO105, 17 new tests, 379 passing) — `open(...)` in text mode without an explicit `encoding=` leaves the encoding to the locale (pass `encoding="utf-8"`), an explicit `.close()` call manages the handle by hand so it leaks if an error is raised first (use `with` instead), `.read().splitlines()` reads the whole file into memory just to split it into lines (iterate the file object directly), `for ... in f.readlines():` builds a list of every line first (iterate the file object directly), and `json.loads(handle.read())` reads the whole file into a string just to parse it (use `json.load(handle)` to parse from the file object). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, FIO101 only flags a call whose mode is absent or a string constant and skips binary modes and any call that already passes `encoding=`, FIO102 flags any no-argument `.close()` call, FIO103 only recognises `splitlines()` with no arguments and `split("\n")` with exactly that argument applied to a bare `.read()` call, FIO104 only recognises a `readlines()` call with no arguments as the `for` target, and FIO105 only recognises `json.loads(...)` whose single argument is a bare `.read()` call. Dogfooded on real PR #32: the action's own review comment flagged FIO101, FIO102, FIO103, FIO104 and FIO105 on the new examples/file-example.py fixture (plus the expected IDM101 and TST001), and the PR was merged with all 3 checks green. Release v1.26 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 34 (9 Dec 2026): Python exception-design rules shipped (EXC101–EXC105, 17 new tests, 396 passing) — raising the generic `Exception` type gives callers nothing specific to catch (raise a specific type such as `ValueError` or a domain error), a `try`/`except` whose only handler body is a bare `raise` changes nothing (remove the `try`, or handle the error), `return` / `break` / `continue` inside a `finally` block silently discards any exception in flight (clean up in `finally`, return after the `try`), `raise NotImplemented` raises `TypeError` because `NotImplemented` is a constant, not an exception (use `raise NotImplementedError(...)`), and catching the same type in two handlers of one `try` leaves the later handler unreachable (remove the duplicate). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, EXC101 and EXC104 only recognise the bare `Exception` / `NotImplemented` names raised directly or called, EXC102 requires exactly one handler whose body is exactly one bare `raise` with no `else` or `finally`, EXC103 looks through nested statements in the `finally` body but not into nested functions, classes or loops, and EXC105 compares handler types by their written name, including names inside a tuple of types. Dogfooded on real PR #33: the action's own review comment flagged EXC101, EXC102, EXC103, EXC104 and EXC105 on the new examples/exception-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.27 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 35 (11 Dec 2026): Python context-manager rules shipped (CM101–CM105, 17 new tests, 413 passing) — a `with` statement whose body is only `pass` enters and exits the manager with no work done (remove the `with`, or move the work inside it), `with open(...) as handle:` where the handle is never used opens a file for nothing (use the handle, or drop the `as ...` binding), nested `with` statements can be merged into a single `with a, b:`, calling `.__enter__()` / `.__exit__()` directly bypasses the `with` statement's cleanup guarantee (use `with` so the manager is released even if an exception is raised), and `with open(...)` inside a loop reopens the file on every iteration (open once outside the loop). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, CM102 only recognises a bare `open(...)` call as the `with` item and counts any load of the bound name anywhere in the body, CM103 only fires when the outer `with` has exactly one item and its body is exactly the inner `with`, CM104 only recognises the literal `__enter__` / `__exit__` attribute names, and CM105 only recognises a bare `open(...)` call as a `with` item and does not descend into nested function or class definitions inside the loop. Dogfooded on real PR #34: the action's own review comment flagged CM101, CM102, CM103, CM104 and CM105 on the new examples/context-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.28 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, or a first check for another language.

Day 36 (12 Dec 2026): Python decorator rules shipped (DEC101–DEC105, 16 new tests, 429 passing) — the same decorator applied twice to one function or class runs twice (remove the duplicate), a `@property` getter that takes parameters beyond `self` can never be called because attribute access passes no arguments (keep only `self`, or make it a regular method), `@staticmethod` and `@classmethod` on the same function cannot both apply (keep the one that matches whether the class is needed), `@property` combined with `@staticmethod` or `@classmethod` does not create a class-level property (use a plain `@property`, or a descriptor), and `@dataclass` applied to a function instead of a class does nothing useful (move it onto a class). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, decorator names are matched by their final name only, DEC101 compares decorators by unparsed text so `@trace` and `@trace()` are different, DEC102 only recognises the bare `@property` name (a `@name.setter` takes a value on purpose), and DEC105 recognises `dataclass` with or without call parentheses. Dogfooded on real PR #35: the action's own review comment flagged DEC101, DEC102, DEC103, DEC104 and DEC105 on the new examples/decorator-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.29 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 37 (13 Dec 2026): Python generator rules shipped (GEN101–GEN105, 17 new tests, 446 passing) — a loop that only yields each element can be a single `yield from` (which also forwards `send()` and `close()`), `yield from (item for item in items)` copies the iterable element for element (yield from it directly), `next(iterator)` with no default raises `StopIteration` when the iterator is exhausted (pass a default such as `None` so the empty case is explicit), `sum()` / `any()` / `all()` / `min()` / `max()` over a list comprehension builds a whole list just to consume it once (use a generator expression so values stream), and `for item in iter(items):` wraps the iterable for nothing because the loop already calls `iter()` itself. The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, GEN101 only recognises a plain `for` whose body is exactly one `yield` of the loop variable with no `else` clause and is skipped inside `async def` where `yield from` is not available, GEN102 only recognises a single-generator identity expression with no conditions, GEN104 only the single-argument form so `min([a], [b])` comparing two lists is left alone, and GEN105 only the one-argument `iter()` so the sentinel form `iter(callable, sentinel)` is left alone. Dogfooded on real PR #36: the action's own review comment flagged GEN101, GEN102, GEN103, GEN104 and GEN105 on the new examples/generator-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.30 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 38 (14 Dec 2026): Python sorting rules shipped (SRT101–SRT105, 16 new tests, 462 passing) — `items.sort()` immediately followed by `items.reverse()` takes two passes to get descending order (use `sort(reverse=True)`), `sorted(sorted(items))` sorts an already sorted list again for nothing (drop the outer call), `list(reversed(sorted(items)))` builds the ascending list just to reverse it (use `sorted(items, reverse=True)`), a `key=lambda item: item` identity key returns each element unchanged so sorting by it is plain sorting (drop the `key=` argument), and `sorted(items)[::-1]` sorts ascending then reverses the whole list (use `reverse=True` directly). The checks are AST-based and best-effort by design: names and expression shapes only, since types cannot be known from a diff fragment, SRT101 only recognises consecutive expression statements on the same receiver with no `reverse=True` on the sort and no arguments on the reverse, SRT103 only the `list(reversed(...))` form since a bare `reversed(sorted(...))` iterator is a legitimate lazy shape, SRT104 only a one-parameter lambda whose body is exactly that parameter (on `sorted()` or `.sort()`), and SRT105 only the exact `[::-1]` slice on a bare `sorted(...)` call. Dogfooded on real PR #37: the action's own review comment flagged SRT101, SRT102, SRT103, SRT104 and SRT105 on the new examples/sorting-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.31 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 39 (15 Dec 2026): Python slicing rules shipped (SLC101–SLC105, 16 new tests, 478 passing) — `items[:len(items)]` spells out a full copy the long way (use `items[:]`), `items[::-1][::-1]` reverses twice so it cancels out and copies the original order (drop both slices), `items[:][:]` copies a fresh copy again for nothing (keep one `[:]`), a `-0` slice bound such as `items[-0:]` is just `0` and not an offset from the end (write `0` or a real negative offset), and an explicit step of `1` such as `items[::1]` is the default (drop the `:1`). The checks are AST-based and best-effort by design: expression shapes only, since types cannot be known from a diff fragment, SLC101 only when the `len(...)` argument matches the sliced expression with an absent or `0` start and no step, SLC102 only the exact `[::-1]` slice applied twice, SLC103 only the exact `[:]` slice applied twice, SLC104 only a unary-minus `0` constant as a bound, and SLC105 only a constant step of exactly `1`. Dogfooded on real PR #38: the action's own review comment flagged SLC101, SLC102, SLC103, SLC104 and SLC105 on the new examples/slicing-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.32 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 40 (16 Dec 2026): Python indexing rules shipped (IDX101–IDX105, 19 new tests, 497 passing) — `items[len(items) - 1]` spells out the last element the long way (use `items[-1]`), `items[-0]` is just the first element and not an offset from the end, `[first, second][0]` builds a list literal only to pick an element already written out, `items[:1][0]` slices out a one-item list only to index it again (use `items[0]`), and `if items.index(value):` can never be a plain membership test because index 0 is falsy and an absent value raises `ValueError` (use `value in items`). The checks are AST-based and best-effort by design: expression shapes only, since types cannot be known from a diff fragment, IDX101 only when the `len(...)` argument matches the indexed expression with exactly `1` subtracted, IDX102 only a unary-minus `0` constant as the index, IDX103 only a constant integer index within range of a list literal, IDX104 only an exact `[:1]` / `[0:1]` slice indexed with `0`, and IDX105 only an `.index(...)` call used directly as an `if` / `while` / conditional-expression test, optionally under `not`. Dogfooded on real PR #39: the action's own review comment flagged IDX101, IDX102, IDX103, IDX104 and IDX105 on the new examples/indexing-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.33 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 41 (17 Dec 2026): Python range rules shipped (RNG101–RNG105, 17 new tests, 514 passing) — `range(0, stop)` spells out the default start (use `range(stop)`), an explicit step of `1` in `range(start, stop, 1)` is the default (drop it), `range(5, 5)` and `range(0)` start where they stop so they are always empty and the loop body never runs, `range(10, 0)` and `range(0, 10, -1)` step away from the stop so they are also always empty (swap the bounds or flip the step sign), and `range(start, stop, 0)` raises `ValueError` immediately. The checks are AST-based and best-effort by design: only the bare `range(...)` name with positional arguments and no keywords, RNG101 only the two-argument form, RNG103/RNG104 only when every argument is a constant integer (optionally negated) so a variable bound is never guessed at, and RNG105 only a constant `0` step. Dogfooded on real PR #40: the action's own review comment flagged RNG101, RNG102, RNG103, RNG104 and RNG105 on the new examples/range-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.34 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 42 (18 Dec 2026): Python enumerate/zip rules shipped (ENM101–ENM105, 17 new tests, 531 passing) — `enumerate(items, start=0)` spells out the default start (drop it), `enumerate(range(stop))` pairs each number with itself so the index and value are the same count (use `range(...)` directly), `zip()` with no iterables is always empty so a loop over it never runs, `zip(items, items)` pairs every element with itself, and an `enumerate()` index that is never used means the items should be iterated directly. The checks are AST-based and best-effort by design: only the bare `enumerate(...)` / `zip(...)` names, ENM101 only a constant `0` start, ENM102 only a bare `range(...)` as the sole positional argument, ENM104 only identical simple expressions (name, attribute or subscript) so two calls such as `zip(load(), load())` are never guessed at, and ENM105 only a two-name unpacking target in a loop or comprehension, counting a name loaded anywhere in the body as used. Dogfooded on real PR #41: the action's own review comment flagged ENM101, ENM102, ENM103, ENM104 and ENM105 on the new examples/enumerate-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.35 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 43 (19 Dec 2026): Python min/max rules shipped (MMX101–MMX105, 15 new tests, 546 passing) — `min()` / `max()` with no arguments raises `TypeError`, `min(value, value)` passes the same value twice so the duplicate can never change the result, `min(sorted(items))` sorts everything only to read one end (use `min(items)` directly), `key=lambda item: item` is an identity key that changes nothing, and `min(a, b, default=0)` raises `TypeError` because `default=` is only allowed with a single iterable. The checks are AST-based and best-effort by design: only the bare `min(...)` / `max(...)` names, MMX102 only identical simple expressions (name, attribute or subscript) so two calls such as `min(load(), load())` are never guessed at, MMX103 only a bare `sorted(...)` as the sole positional argument, and MMX104 only a one-parameter lambda whose body is exactly that parameter. Dogfooded on real PR #42: the action's own review comment flagged MMX101, MMX102, MMX103, MMX104 and MMX105 on the new examples/minmax-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.36 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 44 (20 Dec 2026): Python aggregation rules shipped (AGG101–AGG105, 15 new tests, 561 passing) — `sum()` / `any()` / `all()` with no arguments raises `TypeError`, `sum(items, 0)` spells out the default start value (drop it), aggregating an empty literal such as `any([])` or `all(())` always gives the same `False` / `True` (and `sum([])` is always `0`), `len([x for x in items if cond])` builds a whole list only to count it (use `sum(1 for x in items if cond)`), and `any(item == value for item in items)` is a membership test spelled out (use `value in items`). The checks are AST-based and best-effort by design: only the bare `sum(...)` / `any(...)` / `all(...)` / `len(...)` names, AGG102 only a constant `0` start, AGG103 only an empty list, tuple or set literal as the sole argument, AGG104 only a list comprehension as the sole `len()` argument, and AGG105 only a single-generator expression with no conditions whose element is one `==` comparison against the loop variable. Shipped as PR #44 (rules + tests, all 3 checks green) and dogfooded on real PR #45: the action's own review comment flagged AGG101, AGG102, AGG103, AGG104 and AGG105 on the new examples/aggregation-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.37 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 45 (21 Dec 2026): Python length rules shipped (LEN101–LEN105, 15 new tests, 576 passing) — `len()` with no argument or more than one raises `TypeError`, `len(items) >= 0` is always true and `len(items) < 0` is always false because a length is never negative, `len([1, 2, 3])` measures a literal whose length is already known (use the number directly), `bool(len(items))` counts everything only to ask whether anything is there (use `bool(items)`), and `len(sorted(items))` sorts everything only to count it (use `len(items)`). The checks are AST-based and best-effort by design: only the bare `len(...)` / `bool(...)` / `sorted(...)` names, LEN101 ignores starred arguments whose count cannot be known, LEN102 only a single comparison against the constant `0`, LEN103 only a string, bytes, list, tuple, set or dict literal as the sole argument, and LEN104 only `bool(...)` whose sole argument is a one-argument `len(...)` call. Shipped as PR #46 (rules + tests, all 3 checks green) and dogfooded on real PR #47: the action's own review comment flagged LEN101, LEN102, LEN103, LEN104 and LEN105 on the new examples/length-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.38 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 46 (22 Dec 2026): Python rounding rules shipped (RND101–RND105, 15 new tests, 591 passing) — `round()` with no argument or more than two, or `abs()` with anything but one argument, raises `TypeError`, `round(value, 0)` spells out zero decimal places and keeps a float result (use `round(value)`), `abs(abs(value))` takes the absolute value twice when the inner result is already never negative, `abs(-5)` measures a literal whose absolute value is already known (use the number directly), and `round(round(value))` rounds a whole number a second time, which changes nothing. The checks are AST-based and best-effort by design: only the bare `round(...)` / `abs(...)` names, RND101 ignores starred arguments and keyword forms, RND102 only a constant `0` second argument, RND103/RND105 only one-argument inner calls, and RND104 only a plain or negated numeric literal. Shipped as PR #48 (rules + tests, all 3 checks green) and dogfooded on real PR #49: the action's own review comment flagged RND101, RND102, RND103, RND104 and RND105 on the new examples/rounding-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.39 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 47 (23 Dec 2026): Python division rules shipped (DIV101–DIV105, 15 new tests, 606 passing) — `total / 0`, `total // 0`, `total % 0` and `divmod(total, 0)` divide by a literal zero and raise `ZeroDivisionError`, `divmod()` with anything but two arguments raises `TypeError`, `int(total / count)` truncates toward zero and routes through a float so large values can lose precision (use `total // count` for floor division), `(total // count, total % count)` spells out the pair `divmod(total, count)` already returns, and `total / total`, `total // total` and `total % total` have a fixed result (1.0, 1 and 0) while still raising when the value is zero. The checks are AST-based and best-effort by design: DIV101 only a plain `0` / `0.0` constant divisor, DIV102 ignores starred arguments and keyword forms, DIV103 only the bare `int(...)` name around a single `/`, and DIV104/DIV105 only identical simple name, attribute or subscript expressions, so `load() / load()` is left alone. Shipped as PR #50 (rules + tests, all 3 checks green) and dogfooded on real PR #51: the action's own review comment flagged DIV101, DIV102, DIV103, DIV104 and DIV105 on the new examples/division-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.40 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 48 (24 Dec 2026): Python power rules shipped (POW101–POW105, 15 new tests, 621 passing) — `pow()` with anything but two or three arguments raises `TypeError`, `0 ** -1` and `pow(0, -1)` raise `ZeroDivisionError`, `area ** 0.5` spells a square root as a power (`math.sqrt` says it directly), `(base ** a) ** b` nests one power inside another and hides the combined exponent, and `1 ** exponent` is always 1. The checks are AST-based and best-effort by design: only the bare `pow` name, POW101 ignores starred arguments and keyword forms, POW102 only a literal zero base with a negated numeric literal exponent, POW103 only a constant `0.5` exponent, POW104 only a `**` whose base is itself a `**`, and POW105 only a literal `1` / `1.0` base. Shipped as PR #53 (rules + tests, all 3 checks green) and dogfooded on real PR #54: the action's own review comment flagged POW101, POW102, POW103, POW104 and POW105 on the new examples/power-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.41 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

Day 49 (25 Dec 2026): Python conversion rules shipped (CNV101–CNV105, 15 new tests, 636 passing) — `int()` with more than two arguments, or `float()` / `bool()` with more than one, or `str()` with more than three, raises `TypeError`, `int("not-a-number")` and `float("1.2.3")` raise `ValueError` because the literal text cannot be parsed, `int(int(value))` converts a value that is already converted, `bool([])` and `bool(0)` test a literal whose truth value is already known, and `int(3.9)`, `float(3)` and `str(42)` convert a numeric literal whose result is already known. The checks are AST-based and best-effort by design: only the bare `int` / `float` / `str` / `bool` names, CNV101 ignores starred arguments and keyword forms, CNV102 only a single string-literal argument, CNV103 only the same converter nested directly inside itself, CNV104 only a constant or container literal, and CNV105 only a plain or negated numeric literal. Shipped as PR #56 (rules + tests, all 3 checks green) and dogfooded on real PR #57: the action's own review comment flagged CNV101, CNV102, CNV103, CNV104 and CNV105 on the new examples/conversion-example.py fixture (plus the expected TST001), and the PR was merged with all 3 checks green. Release v1.42 published the same day. Note: the v1 tag still points at the Day 2 code — the release edit page offers no way to move a tag, so @v1 users still get the old rules until the tag is moved with a git tag push (follow-up). Next: the next rule set, December's 2nd monthly project, or a first check for another language.

## License

MIT — see [LICENSE](LICENSE).

---

Built by [Taha Ahsan](https://github.com/taha080).
