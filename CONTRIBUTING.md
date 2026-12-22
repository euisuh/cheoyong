# Contributing

```sh
python -m pip install -e '.[dev]'
python -m ruff check . && python -m mypy cheoyong && python -m pytest -q
cheoyong test examples/claude-code/policy.yaml
```

- Add a test with every behavior change. Do not weaken or delete existing tests.
- Policy changes to `examples/` need `cases:` for both allowed and denied calls.
- Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
