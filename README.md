# JarTrace

JarTrace turns a synthetic HTTP Cookie sequence into a deterministic, value-redacted
explanation of what was stored, rejected, sent, or blocked.

The implementation is under construction. The v0.1.0 contract and acceptance criteria
are defined in [SPEC.md](SPEC.md).

## Development

```console
uv sync --locked --extra dev
uv run --locked pytest tests -q
```

JarTrace never reads browser profiles or contacts a website.

## License

MIT

