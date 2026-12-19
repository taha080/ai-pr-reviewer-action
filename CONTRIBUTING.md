# Contributing

Thanks for looking. This action grows one rule set at a time, and every rule
ships with tests plus a dogfood example the action flags on its own PR.

## Good first contributions

- A new AST rule for a real bug pattern you have hit, with tests.
- A false positive report: the smallest snippet that triggers it is enough.
- Documentation fixes, especially a clearer fix suggestion for a rule.

## How a rule is expected to look

1. Best-effort and narrow: if the code shape is ambiguous, skip it rather
   than guess. False positives kill trust faster than missed findings.
2. Tests covering the finding and the near-miss cases that must stay quiet.
3. An `examples/` fixture so the dogfood workflow flags it on the PR itself.
4. A README row describing the rule in plain language.

## Running the tests

```bash
python -m pytest tests/ -q
```

Open an issue first if you are unsure whether a rule fits. Small, specific
pull requests get reviewed fastest.

Built by Taha Ahsan.
