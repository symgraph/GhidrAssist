# Chat completion response regression tests

Run from the repository root with a compatible Ghidra installation and Gradle:

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle -I tests/apiprovider/response-regression.init.gradle runChatResponseRegression --console=plain
```

On Windows, set `GHIDRA_INSTALL_DIR` in PowerShell before running the Gradle command. Add `--offline` if dependencies are already cached.

The harness uses a loopback HTTP server, synthetic responses and in-memory SQLite databases. No external API credentials, firmware or existing analysis database are required. It tests bounded response retries, typed failures, cancellation, semantic failure accounting and successful semantic extraction. The mock embedding provider returns a fixed vector. Expected failure diagnostics may appear in the output; success is indicated by `RESPONSE AND SEMANTIC REGRESSION TESTS PASSED` and a successful Gradle exit.

This tests non-streaming text completions and parallel function summarization, not streaming or tool-call completion handling.
