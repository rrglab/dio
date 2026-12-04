# Agent entry point — dio

`src/validate.py` checks relationship and evidence bundles against `contracts/`; use `fixtures/valid-case.json` for a synthetic example. Read [README.md](README.md) for project scope.

## Verify locally

Use Python 3.11+ from a clean checkout. Run only the fixture commands below; report the exact revision, results and any skips.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python src/validate.py fixtures/valid-case.json
```

## Boundaries

Keep evidence references and assertions distinct. Signature and structural validity establish integrity relative to a trusted key, not truth, identity, causality, or legal approval.
