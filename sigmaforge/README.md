# SigmaForge — Detection as Code (v0.1.0)

A personal static detection-engineering workbench by Hareesh Haridas, linked from the existing cybersecurity portfolio. It runs directly in modern browsers without credentials, APIs, or a backend.

## Try it
Open `dist/sigmaforge/index.html` directly in a browser, or serve `dist/` with a local static server. The portfolio project card and navigation link open the same page.

## Repository workflow
- `sigmaforge/rules/*.yml`: 13 authored, experimental Sigma rules.
- `sigmaforge/tests/fixtures.json`: synthetic positive, negative, and missing-telemetry fixtures plus curated ATT&CK metadata and analyst context.
- `dist/sigmaforge/engine.js`: restricted Sigma YAML parser, validator, normalized event interpreter, and candidate converters.
- `dist/sigmaforge/data.js`: generated browser bundle. Never edit directly.
- `scripts/build-sigmaforge.mjs`: regenerate browser data and validate rule corpus.
- `scripts/test-sigmaforge.mjs`: engine regression tests.
- `.github/workflows/sigmaforge.yml`: PR/push checks.

Run from the repository root with Node.js 22+:

```sh
npm run sigmaforge:build
npm run sigmaforge:test
```

Add a rule and its fixture entry, run the build, run tests, review generated output, and commit source + generated data together. The existing Pages deployment uploads `dist/`.

## Supported subset and boundaries
The engine supports single-event named selections (nonempty maps), scalar/list literal strings and numbers, case-insensitive exact matching and contains/startswith/endswith, AND between fields, OR between list items, and named conditions using `and`, `or`, `not` and parentheses. The built-in parser supports ordinary nested mappings, scalar block lists, JSON-compatible double quotes and basic single quotes. It rejects unsupported modifiers, wildcard values and expressions. It is **not** a full Sigma spec implementation or pySigma replacement. Correlations, aggregation, complex YAML constructs, field lists, wildcard patterns, and regular expression modifiers are not supported. Missing selection fields evaluate false; negation inverts a selection result. Test field presence explicitly in any production adaptation.

Splunk outputs use normalized field names and a placeholder index for all 13 examples. Microsoft Sentinel, Microsoft Defender, SentinelOne and CrowdStrike conversion applies to the Windows process-creation subset only; CrowdStrike full parent-path conditions are rejected. Queries are candidates, not vendor-certified or executed: verify tables, fields, operator syntax, path normalization, case and missing-field behavior in your own tenant. SentinelOne targets illustrative Deep Visibility-style filters, not PowerQuery/STAR rules. The project intentionally fails closed on unsupported mappings.

The ATT&CK matrix represents authored rules and curated primary technique hypotheses, not complete coverage. Links lead to MITRE technique detail pages. Prompt/report/technique input finds matching predefined templates using local keyword/ID matching; it is not AI and does not ingest URLs. Edit and export the selected rule in the Studio. Draft edits and custom fixtures are kept in the current session and reset on full page reload; download YAML to persist your work.

All examples are synthetic, sanitized, and experimental; no corporate logs or proprietary detection content. Validation does not establish production efficacy. Review false positives, log availability, query execution and incident context before operational use.

## Next milestones
1. Expand Sigma compliance through pySigma and verified backend mappings.
2. Validate against actual personal lab telemetry and vendor environments where authorized.
3. Extend ATT&CK ingestion to versioned official STIX and introduce coverage denominators.
4. Add correlation rules, tuning history, and optional local AI-assisted generation with human review.
5. Publish release manifests and real CI status.
