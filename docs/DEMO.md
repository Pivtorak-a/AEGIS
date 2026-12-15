# Reproduce an AEGIS review

This is a real command-line walkthrough, not a recorded benchmark or a simulated PASS claim.

1. Install the CLI and nextest as described in [installation](installation.md).
2. Follow [Quickstart](../QUICKSTART.md#1-create-a-trusted-baseline) in a disposable repository to create a baseline and validate it.
3. Follow [Validate one commit](../QUICKSTART.md#2-validate-one-commit) to review a scoped change.
4. Follow [Observe a rejection](../QUICKSTART.md#3-observe-a-rejection) to add an out-of-scope file; inspect the stale and rejected results.
5. Run `aegis status --json` and inspect `.aegis/reports/latest.json`.

## Dashboard

Run `aegis dashboard --bind 127.0.0.1:8080` in the disposable repository and open http://127.0.0.1:8080. Compare the displayed decision with the CLI, and stop the server with Ctrl+C.

Use only a trusted checkout, with no credentials or sensitive data. Expected outcomes are in the Quickstart; actual results depend on tool provisioning. Record real terminal output and dashboard screenshots only after executing the demo. See [security](security.md).
