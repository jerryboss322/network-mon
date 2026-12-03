# Contributing to NetPulse

## Branch model

- `main` is the release branch and is not pushed to during active development.
- `develop` is the integration branch.
- Create every change on a feature branch from `develop`: `feat/<area>-<slug>`, `fix/<slug>`, `test/<slug>`, `docs/<slug>`, or `chore/<slug>`.
- Open a pull request against `develop` and squash-merge it after CI passes.

## Commit messages

Use Conventional Commits:

- `feat(scope): add capability`
- `fix(scope): correct behavior`
- `refactor(scope): restructure without behavior change`
- `test(scope): add or fix tests`
- `docs(scope): update documentation`
- `chore(scope): tooling, dependencies, or repository maintenance`

## Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
ruff check .
pytest
```

The API runs with:

```bash
uvicorn app.main:app --reload --app-dir backend
```

## Pull request requirements

- Keep one PR focused on one coherent deliverable.
- Add or update tests for behavior changes.
- Run `ruff check .` and `pytest` before pushing.
- Include a short deployment-safety check: no deployment commands, no secrets, no generated artifacts.
- Update documentation when public behavior or configuration changes.

## Code style

- Python 3.12, four-space indentation, 100-column line limit.
- Type hints are required for new public functions and methods.
- Prefer existing utilities and patterns in `backend/app` over new dependencies.
- Do not add placeholder modules or unreachable code to increase coverage or line counts.

## Deployment policy

Automatic Vercel deployments are disabled in `vercel.json`. Do not re-enable them or run `vercel deploy` without explicit approval. The project is developed and reviewed as code first; deployment is a separate, approved operation.
