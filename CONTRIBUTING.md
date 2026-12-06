# Contributing

Contributions are welcome: collectors, detection rules, policy profiles,
blueprint text and bug reports. By contributing you agree that your work is
released under the MIT licence in `LICENSE`.

## Rules that are not negotiable

These protect the people who run the tool and the organisations it is run on.
A change that breaks one will not be merged.

1. **Synthetic targets only in this repo.** Tests, the lab and examples never
   point at a system the project does not own. Hostnames in examples use
   `localhost` or the reserved `.example` domain.
2. **Metadata only.** A collector records the algorithm, key size and
   location. It never reads, stores or prints key material, and evidence never
   quotes a line of source or configuration.
3. **Read-only.** A collector only reads. The AWS collector calls only the
   operations on its allowlist; adding one needs a reason in the pull request.
4. **Scope is enforced.** A collector touches only what the engagement file
   lists. Do not add a way around `require_in_scope`.
5. **No real data.** No client names, real findings, real hostnames,
   credentials or keys in code, tests, issues or pull requests. If you found
   something on a real system, describe the pattern, not the system.
6. **Outside text is untrusted.** Anything read from a scanned system, an
   engagement file or a side file is escaped before it reaches a report, an
   issue draft or the terminal.
7. **The model is optional.** Every feature works with the model off. Scores
   come from the policy file in plain code, never from a model.

## Getting set up

```bash
uv sync
uv run pytest            # unit tests; must pass
uv run ruff check .      # lint; must pass
uv run ruff format .     # format before you commit
uv run pre-commit install   # optional: run the checks on every commit
lab/up.sh                # only if your change touches a collector or the lab
uv run pytest -m lab
lab/down.sh
```

Python 3.11 or later and uv are required. Docker is needed only for the lab.

## Making a change

- **Open an issue first** for anything larger than a small fix, so the
  approach can be agreed before you write it.
- **Write the test first.** Add a test that fails without your change, then
  make it pass. Bug fixes come with the test that reproduces the bug.
- **One purpose per pull request.** Keep unrelated clean-ups out.
- **Keep the lab honest.** If you add a detection, seed it in the lab, add it
  to `evals/ground_truth.yaml`, and keep `pqc eval` at full recall and
  precision. Update the lab baseline with `pqc drift --accept` in the same
  pull request and say why it changed.
- **Never change the finding id formula.** Baselines everywhere depend on it.
- **Document limits.** If your change cannot see something a user would
  expect it to, say so under "Known limits" in the adoption guide.
- **Blueprint text is tested.** `tests/test_blueprint.py` checks that every
  command, flag and path the blueprint names exists.

## Adding a collector

Use the `pqc-add-collector` skill in `skills/skills/`, or follow an existing
collector in `pqc/collectors/`. A new collector needs a lab target, ground
truth, a scope kind in the engagement file, and a row in the discovery guide.

## Pull request checklist

- [ ] `uv run pytest` passes
- [ ] `uv run ruff check .` and `uv run ruff format --check .` pass
- [ ] Lab tests pass, if a collector, rule or the lab changed
- [ ] New behaviour has a test that failed first
- [ ] No real hostnames, client data, credentials or key material
- [ ] README or blueprint updated where behaviour changed

## Reporting a vulnerability

Do not open a public issue. See `SECURITY.md`.

## Conduct

See `CODE_OF_CONDUCT.md`.
