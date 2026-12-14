# Distributed Influence Observatory (DIO)

Record relationships with explicit evidence references. Validate case and graph bundles, build evidence packages, verify transparency logs, checkpoints and witness attestations.

**Using an AI agent?** Start with [AGENTS.md](AGENTS.md) for the verification commands, source entry points and limits.

## Quick start

```sh
git clone https://github.com/rrglab/dio.git
cd dio
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python src/validate.py fixtures/valid-case.json
```

Python 3.11+. All included fixtures are examples. Structural validation and cryptographic checks establish contract consistency and integrity relative to trusted keys, not truth, causation, actual identity or legal approval. No live sources, named-person datasets, publication service or production trust registry are included. Treat all imported claims as unverified until independently checked.

[RSAL 1.0](LICENSE), source-available.

## Licensing
Prospective releases follow [RSAL 1.0](LICENSE): free internal commercial use for up to two human users; commercial licensing from the third. AI agents do not count as people. Prior MIT grants remain valid; see [historical notice](LICENSE-LEGACY-MIT.txt). Paid subscriptions follow the [commercial policy](https://github.com/rrglab/rrglab/blob/main/COMMERCIAL-SUBSCRIPTION-POLICY.txt).
