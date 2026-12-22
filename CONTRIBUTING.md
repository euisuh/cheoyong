# Contributing

```sh
python -m pip install -e '.[dev]'
python -m ruff check . && python -m mypy cheoyong && python -m pytest -q
cheoyong test examples/claude-code/policy.yaml
```

- Add a test with every behavior change. Do not weaken or delete existing tests.
- Policy changes to `examples/` need `cases:` for both allowed and denied calls.
- Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Releasing

For the first upload, create a pending Trusted Publisher with project `cheoyong`, repository `euisuh/cheoyong`, workflow `release.yml`, and environment `pypi`. [PyPI pending publishers](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)

Land the release changes on `main` and push the matching tag from the release commit, for example `cheoyong-v0.2.0`. The workflow verifies the tag, tests the built wheel, publishes to PyPI, and attaches the distributions to a GitHub release. Once the project is available on PyPI, switch the README quick start to `pipx install cheoyong` and add the PyPI badge. [Release workflow](.github/workflows/release.yml)
