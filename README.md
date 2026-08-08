# legacy-scan-tool

Deterministic replacement for the SCAN phase of a legacy Java DAO migration
pipeline. This is a standalone Java/Maven CLI that consumes **zero LLM
tokens** for everything it implements.

> Network note: Maven Central is not reachable from this sandbox, so this
> project has not been compiled here. It is written to compile cleanly with
> a standard `mvn package` once run somewhere with normal internet access.
> Read it as a reference architecture / working source, not a verified binary.

## What this does

| Pass | What it does | Implementation |
|---|---|---|
| Pass 0 | Deterministic invocation gate: skip a full rescan when nothing under `src/`/`WEB-INF` has changed since the last manifest | `fingerprint/SourceFingerprint.java` — an actual gate, wired into `ScanCli` as the first thing that runs |
| Pass 1 | Detect build tool (pom.xml / build.xml / build.gradle) | `pass1/BuildToolDetector.java` |
| Pass 3 | Scan WEB-INF/lib/*.jar filenames | `pass3/JarInventoryScanner.java` |
| Pass 4 | For each class, check field types / extends / calls to classify its DAO access pattern | `pass4/DaoClassDiscovery.java` — real JavaParser AST walk, not text pattern-matching |
| Pass 5 (inline SQL half) | Detect SQL string patterns, apply the Oracle pattern scanner | `pass5to7/SqlExtractor.java` |
| Pass 10 | Complexity tier scoring | `pass10/ComplexityTierClassifier.java` — five lines of arithmetic, run instead of re-derived every time |
| Pass 12 ("unresolved" dynamic SQL) | Trace StringBuilder concatenation / format / Criteria API dynamic query building | `pass12/DynamicSqlAnalyzer.java` — AST walk tracking locals, method params, and class fields; propagates through same-class helper methods that build-and-return SQL. Genuinely unverifiable cases (a value sourced from `ResourceBundle`/`Properties`) are emitted as `unresolvedDynamicSql[]` rather than guessed at — see the residual note below. |
| Pass 13 | Identifier set-membership check against analysis.json | `pass13/PciDbDetector.java` |
| Ant test-runner wiring | Author build.xml `<target>` blocks + a shell script from a spec, deterministically | `antwiring/AntBuildWiringGenerator.java` + `resources/templates/ant/migration-targets.xml.template` — fixed template, only the missing-jar list varies |
| Encoding detection (Steps E1 + E5) | Charset detection priority order + post-write U+FFFD scanning | `encoding/EncodingDetector.java` — ICU4J CharsetDetector directly |

## What is deliberately NOT handled here (and why)

These stay as LLM responsibilities, on purpose — not oversight:

1. **Pass 12 "unresolved" dynamic SQL is now ported** (`pass12/DynamicSqlAnalyzer.java`,
   wired into `ScanCli`) — StringBuilder/StringBuffer/StringJoiner concatenation
   (including across methods via class fields, and through same-class helper
   methods that build-and-return SQL), `String.format`/`.formatted`/`String.join`/
   `MessageFormat.format`, and Criteria API/Specification structural building
   are all traced deterministically. One residual remains genuinely
   LLM/runtime territory by design: a value sourced from `ResourceBundle
   .getString(...)`/`Properties.getProperty(...)` and handed to a sink. Its
   content can't be verified without reading an arbitrary external resource
   file at a dynamically-computed key, so it is surfaced as a structured
   `unresolvedDynamicSql[]` MANUAL_REVIEW entry — never guessed, never
   silently dropped — for manual or LLM-assisted resolution via lookup or
   runtime capture.
2. **Unknown DB-access libraries.** A DB-access call that matches none of the
   known patterns is never auto-classified: this tool's job is only to
   confirm "matches none of the known patterns" and emit a MANUAL_REVIEW
   flag — never to guess a classification.
3. **A proprietary DataManager JAR's black-box behavior discovery.** Its SQL
   generation cannot be read from source (closed JAR); it can only be
   observed by executing it. That's a test-execution concern, not a
   scan-time static-analysis concern, and is out of scope for this tool by
   design.
4. **Human-readable scan report narration** from the structured
   `scan-manifest.json` this tool emits. Formatting is cheap for an LLM
   and doesn't need to be templated here.
5. **Pass 8 (proprietary DataManager bean detection), Pass 9 (page bean
   detection), Pass 11 (hierarchy walk), Pass 15 (branch decomposition), and
   the Pass 6/7 external-SQL-resolution and conditional-branch halves.**
   These are the same *kind* of AST-walk work as Pass 4/5/10 above (see
   those classes for the pattern) and are listed here as the next
   increment, not as a different architecture. Wiring them in is additional
   classes under `pass8/`, `pass9/`, `pass11/`, `pass15/` (directories are
   scaffolded, empty) following the same shape.
6. **MCP schema introspection** (`table_schema[]`). This queries *live*
   Oracle/Azure SQL databases via SQLcl MCP / mssql MCP and legitimately
   needs a live connection — it's already correctly deterministic (a fixed
   SQL query, not an LLM decision), it just isn't duplicated here since it
   requires MCP servers this sandbox can't reach. `ScanManifest.tableSchema`
   is left nullable for that step to populate.

## How this fits into the wider pipeline

```
1. Run:
     java -jar legacy-scan-tool.jar <projectRoot> .github/migration/scan-manifest.json
2. If stdout starts with "BLOCKER:" -> stop, surface to human (Gate 1).
3. If stdout starts with "MANIFEST_CURRENT" -> skip straight to reading the
   existing manifest. No further tool calls, no LLM reasoning about scan
   logic at all.
4. If stdout starts with "SCAN_COMPLETE" -> the manifest is written. The
   only remaining jobs are:
     a. Run MCP schema introspection for table_schema[] (already a fixed
        query - no change needed there).
     b. Resolve the entries in `unresolvedDynamicSql[]` (Pass 12) - the only
        dynamic-SQL cases this tool cannot trace deterministically: a value
        sourced from a ResourceBundle/Properties lookup at a dynamically-
        computed key. Everything else dynamic-SQL-shaped (concatenation,
        builders, format/formatted/join, Criteria API) is already resolved
        in `dynamicSqlFindings[]` - no LLM reasoning needed for those.
     c. Flag anything under `unknown_db_access[]` for human review.
     d. Narrate the human-readable scan report from the JSON.
```

## Build & test

```bash
mvn -q test    # runs ComplexityTierClassifierTest, SourceFingerprintTest
mvn -q package  # produces target/legacy-scan-tool.jar (shaded, runnable)
```

## Extension points not yet ported (tracked, not forgotten)

- `pass6to7/ExternalSqlResolver.java` — .properties / iBatis XML / MyBatis
  XML / .hbm.xml SQL resolution (dom4j dependency already in pom.xml for this).
- `pass8/ProprietaryDataManagerBeanDetector.java` — `extends RecordEx` /
  `RecordExHelper` signature + `types[]` array extraction.
- `pass9/AsfPageBeanDetector.java` — `DataManager.getRecordListFromSQL(...)`
  call-site extraction from page beans.
- `pass11/HierarchyWalker.java` — 3-level `extends` chain walk (JavaParser
  symbol solver, already a pom.xml dependency, makes this straightforward).
- `pass15/BranchDecomposer.java` — if/null-check/catch/else control-flow
  extraction per method (JavaParser's `MethodDeclaration.getBody()` visitor).

Each of these is the same shape of work as `DaoClassDiscovery` or
`SqlExtractor` above — an AST or XML walk with a fixed pattern table, not a
different kind of engineering problem.
