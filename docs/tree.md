# osv-advisory-mcp-server - Directory Structure

Generated on: 2027-01-02 00:53:25

```text
osv-advisory-mcp-server/
├── .claude-plugin/
│   └── plugin.json
├── .codex-plugin/
│   ├── mcp.json
│   └── plugin.json
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   ├── config.yml
│   │   └── feature_request.yml
│   ├── workflows/
│   │   └── codeql.yml
│   ├── CODE_OF_CONDUCT.md
│   ├── CONTRIBUTING.md
│   ├── FUNDING.yml
│   └── SECURITY.md
├── .vscode/
│   ├── extensions.json
│   └── settings.json
├── changelog/
│   ├── 0.1.x/
│   ├── 0.2.x/
│   ├── 0.3.x/
│   ├── 0.4.x/
│   ├── 0.5.x/
│   ├── 0.6.x/
│   ├── 0.7.x/
│   └── template.md
├── docs/
│   ├── design.md
│   └── idea.md
├── framework-skills/
│   ├── add-app-tool/
│   │   └── SKILL.md
│   ├── add-prompt/
│   │   └── SKILL.md
│   ├── add-resource/
│   │   └── SKILL.md
│   ├── add-service/
│   │   └── SKILL.md
│   ├── add-skill/
│   │   └── SKILL.md
│   ├── add-test/
│   │   └── SKILL.md
│   ├── add-tool/
│   │   └── SKILL.md
│   ├── api-auth/
│   │   └── SKILL.md
│   ├── api-canvas/
│   │   └── SKILL.md
│   ├── api-config/
│   │   └── SKILL.md
│   ├── api-context/
│   │   └── SKILL.md
│   ├── api-errors/
│   │   └── SKILL.md
│   ├── api-linter/
│   │   └── SKILL.md
│   ├── api-mirror/
│   │   └── SKILL.md
│   ├── api-services/
│   │   ├── references/
│   │   │   ├── graph.md
│   │   │   ├── llm.md
│   │   │   └── speech.md
│   │   └── SKILL.md
│   ├── api-telemetry/
│   │   └── SKILL.md
│   ├── api-testing/
│   │   └── SKILL.md
│   ├── api-utils/
│   │   ├── references/
│   │   │   ├── formatting.md
│   │   │   ├── parsing.md
│   │   │   └── security.md
│   │   └── SKILL.md
│   ├── api-workers/
│   │   └── SKILL.md
│   ├── code-simplifier/
│   │   └── SKILL.md
│   ├── design-mcp-server/
│   │   └── SKILL.md
│   ├── field-test/
│   │   └── SKILL.md
│   ├── git-wrapup/
│   │   └── SKILL.md
│   ├── maintenance/
│   │   └── SKILL.md
│   ├── orchestrations/
│   │   ├── workflows/
│   │   │   ├── field-test-fix.md
│   │   │   ├── fix-wrapup-release.md
│   │   │   ├── greenfield-build.md
│   │   │   └── maintenance-release.md
│   │   └── SKILL.md
│   ├── polish-docs-meta/
│   │   ├── references/
│   │   │   ├── agent-protocol.md
│   │   │   ├── package-meta.md
│   │   │   ├── readme.md
│   │   │   └── server-json.md
│   │   └── SKILL.md
│   ├── release-and-publish/
│   │   └── SKILL.md
│   ├── release-pr-review/
│   │   └── SKILL.md
│   ├── report-issue-framework/
│   │   └── SKILL.md
│   ├── report-issue-local/
│   │   └── SKILL.md
│   ├── security-pass/
│   │   └── SKILL.md
│   ├── setup/
│   │   └── SKILL.md
│   ├── techniques/
│   │   ├── references/
│   │   │   └── outline-on-overflow.md
│   │   └── SKILL.md
│   └── tool-defs-analysis/
│       └── SKILL.md
├── scripts/
│   ├── build-changelog.ts
│   ├── build.ts
│   ├── check-dependency-specifiers.ts
│   ├── check-docs-sync.ts
│   ├── check-ecosystems.ts
│   ├── check-framework-antipatterns.ts
│   ├── check-skill-versions.ts
│   ├── check-skills-sync.ts
│   ├── clean-mcpb.ts
│   ├── clean.ts
│   ├── devcheck.ts
│   ├── install-otel.ts
│   ├── lint-mcp.ts
│   ├── lint-packaging.ts
│   ├── list-skills.ts
│   ├── release-github.ts
│   ├── scan-osv-export.py
│   └── tree.ts
├── skills/
│   └── osv-advisory-guide/
│       └── SKILL.md
├── src/
│   ├── config/
│   │   └── server-config.ts
│   ├── mcp-server/
│   │   ├── prompts/
│   │   │   └── definitions/
│   │   ├── resources/
│   │   │   └── definitions/
│   │   └── tools/
│   │       ├── definitions/
│   │       │   ├── index.ts
│   │       │   ├── osv-get-vulnerability.tool.ts
│   │       │   ├── osv-list-ecosystems.tool.ts
│   │       │   ├── osv-query-batch.tool.ts
│   │       │   ├── osv-query-commit.tool.ts
│   │       │   └── osv-query-package.tool.ts
│   │       ├── alias-groups.ts
│   │       ├── continuation-fields.ts
│   │       ├── inconclusive-result.ts
│   │       ├── known-exploited-fields.ts
│   │       ├── package-input.ts
│   │       ├── render-escape.ts
│   │       ├── response-pages.ts
│   │       └── upstream-ids.ts
│   ├── services/
│   │   ├── deps-dev/
│   │   │   ├── deps-dev-normalizer.ts
│   │   │   └── deps-dev-service.ts
│   │   └── osv-api/
│   │       ├── affected-match.ts
│   │       ├── cisa-kev.ts
│   │       ├── ecosystem-catalog.ts
│   │       ├── git-url.ts
│   │       ├── local-version-match.ts
│   │       ├── osv-api-service.ts
│   │       ├── osv-http.ts
│   │       ├── package-identifier.ts
│   │       ├── query-cursor.ts
│   │       ├── severity.ts
│   │       ├── tuple-ecosystem-suffix.ts
│   │       ├── types.ts
│   │       └── ubuntu-source-resolution.ts
│   └── index.ts
├── tests/
│   ├── config/
│   │   └── server-config.test.ts
│   ├── fixtures/
│   │   ├── cisa-kev/
│   │   │   └── cisa-kev-trimmed.json
│   │   ├── deps-dev/
│   │   │   ├── get-cargo-serde-1.0.210.json
│   │   │   ├── get-cargo-serde-1.0.229.json
│   │   │   ├── get-go-chi-v5-v5.1.0.json
│   │   │   ├── get-go-docker-incompatible.json
│   │   │   ├── get-go-gin-v1.9.1.json
│   │   │   ├── get-go-protobuf-v1.36.5.json
│   │   │   ├── get-go-pseudo.json
│   │   │   ├── get-go-testify-v1.9.0.json
│   │   │   ├── get-maven-log4j-core-2.14.1.json
│   │   │   ├── get-npm-inflight-1.0.6.json
│   │   │   ├── get-NPM-lodash-4.17.21.json
│   │   │   ├── get-npm-scoped-babel-core-7.24.0.json
│   │   │   ├── get-nuget-Newtonsoft.Json-13.0.3.json
│   │   │   ├── get-nuget-WindowsAzure.Storage-9.3.3.json
│   │   │   ├── get-pypi-PyYAML-6.0.1.json
│   │   │   ├── get-pypi-setuptools-72.0.0.json
│   │   │   ├── get-pypi-torch-2.1.0.json
│   │   │   ├── get-rubygems-grpc-1.54.0.json
│   │   │   └── post-v3alpha-versionbatch.json
│   │   ├── osv/
│   │   │   ├── CURL-CVE-2024-0853.json
│   │   │   ├── CURL-CVE-2024-11053.json
│   │   │   ├── CURL-CVE-2024-2004.json
│   │   │   ├── CVE-2016-0718.json
│   │   │   ├── CVE-2024-36971.json
│   │   │   ├── CVE-2025-14524.json
│   │   │   ├── CVE-2025-30066.json
│   │   │   ├── CVE-2025-31115.json
│   │   │   ├── CVE-2025-59844.json
│   │   │   ├── CVE-2026-34743.json
│   │   │   ├── DEBIAN-CVE-2024-3094.json
│   │   │   ├── DEBIAN-CVE-2025-31115.json
│   │   │   ├── GHSA-29mw-wpgm-hmr9.json
│   │   │   ├── GHSA-2c4m-59x9-fr2g.json
│   │   │   ├── GHSA-2jv5-9r88-3w3p.json
│   │   │   ├── GHSA-46g3-37rh-v698.json
│   │   │   ├── GHSA-4x49-vf9v-38px.json
│   │   │   ├── GHSA-5xjx-3w67-w9x9.json
│   │   │   ├── GHSA-5xq9-5g24-4g6f.json
│   │   │   ├── GHSA-6757-jp84-gxfx.json
│   │   │   ├── GHSA-6f4g-xm8v-pgv6.json
│   │   │   ├── GHSA-6wcv-rj3c-mhv3.json
│   │   │   ├── GHSA-88f4-frh5-gmcr.json
│   │   │   ├── GHSA-9g5q-2w5x-hmxf.json
│   │   │   ├── GHSA-cpmj-h4f6-r6pq.json
│   │   │   ├── GHSA-cxww-7g56-2vh6.json
│   │   │   ├── GHSA-f79p-9c5r-xg88.json
│   │   │   ├── GHSA-g699-3x6g-wm3g.json
│   │   │   ├── GHSA-g85v-wf27-67xc.json
│   │   │   ├── GHSA-jf3h-8jvx-vcrg.json
│   │   │   ├── GHSA-jfh8-c2jp-5v3q.json
│   │   │   ├── GHSA-mcph-m25j-8j63.json
│   │   │   ├── GHSA-mrrh-fwg8-r2c3.json
│   │   │   ├── GHSA-mxr3-8whj-j74r.json
│   │   │   ├── GHSA-p756-rfxh-x63h.json
│   │   │   ├── GHSA-qmg3-hpqr-gqvc.json
│   │   │   ├── GHSA-qw6h-vgh9-j6wx.json
│   │   │   ├── GHSA-rm8w-w798-g545.json
│   │   │   ├── GHSA-rp9w-3fw7-7cwq.json
│   │   │   ├── GHSA-rv95-896h-c2vc.json
│   │   │   ├── GHSA-vfv3-9w6v-23jp.json
│   │   │   ├── GHSA-vxmw-7h4f-hqxh.json
│   │   │   ├── GHSA-whr6-fgpq-fpv9.json
│   │   │   ├── GHSA-xcf7-88g6-7xr8.json
│   │   │   ├── GO-2021-0052.json
│   │   │   ├── GO-2022-0969.json
│   │   │   ├── GO-2023-1737.json
│   │   │   ├── GO-2024-2687.json
│   │   │   ├── GO-2026-5775.json
│   │   │   ├── GO-2026-5777.json
│   │   │   ├── HSEC-2023-0001.json
│   │   │   ├── LSN-0118-1.json
│   │   │   ├── MAL-2025-46974.json
│   │   │   ├── MAL-2025-47141.json
│   │   │   ├── MAL-2025-924.json
│   │   │   ├── OESA-2023-1092.json
│   │   │   ├── OSV-2023-104.json
│   │   │   ├── PYSEC-2022-190.json
│   │   │   ├── PYSEC-2022-304.json
│   │   │   ├── PYSEC-2025-62.json
│   │   │   ├── RUSTSEC-2019-0039.json
│   │   │   ├── RUSTSEC-2020-0071.json
│   │   │   ├── RUSTSEC-2021-0139.json
│   │   │   ├── UBUNTU-CVE-2022-1271.json
│   │   │   ├── UBUNTU-CVE-2023-4863.json
│   │   │   ├── UBUNTU-CVE-2024-3094.json
│   │   │   ├── UBUNTU-CVE-2025-31115.json
│   │   │   ├── UBUNTU-CVE-2026-120667.json
│   │   │   ├── USN-5314-1.json
│   │   │   ├── USN-6859-1.json
│   │   │   └── V8-FRESHNESS.json
│   │   └── rubygems/
│   │       ├── get-jruby-openssl-0.15.4-java.json
│   │       ├── get-libv8-node-24.12.0.1-x86_64-linux-musl.json
│   │       ├── get-sorbet-static-0.6.13793-universal-darwin.json
│   │       └── get-sorbet-static-0.6.13793-x86_64-linux.json
│   ├── helpers/
│   │   ├── argument-rejection.ts
│   │   ├── markdown.ts
│   │   └── osv-fixtures.ts
│   ├── prompts/
│   ├── resources/
│   ├── scripts/
│   │   ├── check-ecosystems.test.ts
│   │   └── mcpb-runtime.test.ts
│   ├── services/
│   │   ├── affected-match.test.ts
│   │   ├── cisa-kev.test.ts
│   │   ├── deps-dev-normalizer.test.ts
│   │   ├── deps-dev-service.test.ts
│   │   ├── identifier-timing.test.ts
│   │   ├── local-version-match.test.ts
│   │   ├── osv-api-service.test.ts
│   │   ├── osv-gha-hydration.test.ts
│   │   ├── osv-http.test.ts
│   │   ├── osv-native-batch.test.ts
│   │   ├── osv-query-deadline.test.ts
│   │   └── package-identifier.test.ts
│   └── tools/
│       ├── __snapshots__/
│       │   ├── osv-get-vulnerability.tool.test.ts.snap
│       │   ├── osv-query-batch.tool.test.ts.snap
│       │   └── osv-query-package.tool.test.ts.snap
│       ├── alias-groups.test.ts
│       ├── inconclusive-result.test.ts
│       ├── osv-advisory-metadata.test.ts
│       ├── osv-all-versions.test.ts
│       ├── osv-continuation.test.ts
│       ├── osv-get-vulnerability.tool.test.ts
│       ├── osv-known-exploited.test.ts
│       ├── osv-list-ecosystems.tool.test.ts
│       ├── osv-native-batch.tool.test.ts
│       ├── osv-query-batch.tool.test.ts
│       ├── osv-query-commit.tool.test.ts
│       ├── osv-query-package.tool.test.ts
│       ├── osv-release-verification.test.ts
│       ├── osv-ubuntu-resolution.test.ts
│       ├── purl-query.test.ts
│       ├── query-guidance.test.ts
│       ├── render-escape.test.ts
│       ├── response-pages.test.ts
│       └── wire-measure.test.ts
├── .dockerignore
├── .env.example
├── .gitattributes
├── .gitignore
├── .mcpbignore
├── AGENTS.md
├── biome.json
├── bun.lock
├── bunfig.toml
├── CHANGELOG.md
├── CITATION.cff
├── CLAUDE.md
├── devcheck.config.json
├── Dockerfile
├── LICENSE
├── manifest.json
├── mcp.json
├── package.json
├── plugin.json
├── README.md
├── server.json
├── tsconfig.build.json
├── tsconfig.json
├── tsconfig.scripts.json
└── vitest.config.ts
```

_Note: This tree excludes files and directories matched by .gitignore and default patterns._
