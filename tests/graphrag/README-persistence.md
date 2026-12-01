# GraphRAG persistence regression tests

Standalone Java harnesses using synthetic in-memory SQLite databases and the real schema migrations. No API credentials, firmware or production database required.

From the repository root, configure `GHIDRA_INSTALL_DIR` for a compatible Ghidra installation and run:

```sh
gradle -I tests/graphrag/structural-regression.init.gradle runGraphRAGStructuralRegression --offline
gradle -I tests/graphrag/community-regression.init.gradle runGraphRAGCommunityRegression --offline
```

Omit `--offline` if dependencies are not already cached. Expected injected failures print exception traces. Success requires both harness success markers and Gradle exit code zero.

Tests cover canonical identities, concurrent queueing, structural recovery, semantic and edited-node preservation, typed SQLite edges, transaction rollback, failure latching, sequential cache invalidation, UUID conflicts, secondary restore errors, and repeated atomic community detection with foreign keys enabled and disabled. They do not establish global thread safety, worker cancellation, direct-write integrity, in-memory multigraph correctness or repair of historical corruption.
