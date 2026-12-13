# Contributing

Contributions are welcome from individuals, public institutions, and organizations.

## Developer Certificate of Origin (DCO)

Every commit must include a `Signed-off-by` line certifying that you have the right to submit the contribution under this repository's open license (no Contributor License Agreement is required):

```bash
git commit -s -m "feat: concise summary of the change"
```

## Verification Before Opening a Pull Request

Run the local verification suite before submitting changes:

```bash
make verify
```

Keep changes focused, deterministic, and backed by automated tests that exercise real behavior rather than mocked contracts.
