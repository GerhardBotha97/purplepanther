# Ecosystem architecture

PurplePanther is an ecosystem-agnostic dependency security platform. AI
reasoning, planning, remediation, validation, and governance are shared across
ecosystems; package managers, languages, frameworks, build systems, test
frameworks, and scanners plug into that core through adapters.

## Adapter types

| Adapter | Responsibility |
| --- | --- |
| Package manager | Detect/discover projects, extract dependencies, graph, constraints, upgrades, overrides, resolve, install, verify, SBOM |
| Language | Source analysis, syntax, API usage, and language-specific reasoning |
| Framework | Architectural conventions, migrations, compatibility, and risky patterns |
| Build system | Compilation, packaging, artifact generation, and worker requirements |
| Test framework | Test discovery, execution, coverage, and result interpretation |
| Security scanner | Vulnerability detection and independent validation |

Package-manager adapters advertise only the capabilities they implement. The
standard contract is:

`detect`, `discover`, `extract_dependencies`, `build_dependency_graph`,
`get_available_versions`, `evaluate_constraints`, `simulate_upgrade`,
`apply_upgrade`, `apply_override`, `resolve`, `install`, `verify`, and
`generate_sbom`.

## Support maturity

| Level | Meaning |
| --- | --- |
| 0 | Planned / catalogued |
| 1 | Discovery — manifests, lockfiles, languages, projects, workspaces |
| 2 | Intelligence — normalized inventory, package identities, advisory matching |
| 3 | Planning — remediation strategy and compatibility simulation |
| 4 | Remediation — execution of upgrades, overrides, and compatibility repairs |
| 5 | Verified remediation — tests/builds, independent validation, PR/MR creation |

Levels are reported honestly per adapter in the console at **Supply Chain →
Ecosystems**.

## Implemented foundation

- Adapter registry with package managers, languages, frameworks, workers, test
  frameworks, and scanners.
- Non-executing repository discovery for polyglot repositories:
  - package managers and lockfiles
  - languages
  - framework detection
  - build and test tooling
  - project boundaries and workspace declarations
  - container, Terraform, and GitHub Actions manifests
- Repository profiles stored per scan run and shown on repository detail.
- Universal package identity via Package URL (PURL) for normalized inventory.
- Inventory extraction for npm (`package-lock.json`, `yarn.lock`), Python
  (`requirements.txt`, `Pipfile.lock`, `pyproject.toml`), Go Modules (`go.mod`),
  Rust (`Cargo.lock`), NuGet (`packages.lock.json`), Ruby (`Gemfile.lock`), PHP
  (`composer.lock`), Maven (`pom.xml`, `gradle.lockfile`), Swift
  (`Package.resolved`), Dart (`pubspec.lock`), Elixir (`mix.lock`), plus SBOM
  generation.
- Offline advisory matching via synced OSV querybatch generations and the
  optional hardened OSV-Scanner runner executor using a read-only local OSV
  database volume.

## P0/P1 ecosystem plan

P0 package managers: npm, pnpm, Yarn, Bun, pip, Poetry, uv, Pipenv, Go Modules,
Maven, Gradle, NuGet, Cargo.

P1 package managers: RubyGems/Bundler, Composer, Conan, vcpkg, Swift Package
Manager, CocoaPods, Pub, Mix/Hex, sbt.

P2 inputs include container images, Terraform providers, and GitHub Actions
dependencies.

## Implementation status

- Discovery is implemented for the catalogued package managers. Inventory
  extraction is implemented for npm/yarn, Python (requirements, Pipfile.lock,
  pyproject), Go Modules, Cargo, NuGet, Bundler, Composer, Maven
  (`pom.xml`/`gradle.lockfile`), Swift, Pub, and Hex.
- Deterministic fixed-version remediation adapters are implemented for npm
  lockfiles/exact pins, requirements.txt, Go Modules (go.mod/go.sum),
  Cargo.lock, Maven pom.xml/properties and gradle.lockfile, NuGet
  packages.lock.json, Bundler Gemfile.lock, Composer composer.lock, Swift
  Package.resolved, Dart pubspec.lock, Elixir mix.lock, and secret line removal.
  Stale hashes/revisions are cleared where needed so the package manager
  re-resolves the fixed version.
- License metadata is extracted from Composer lockfiles, package-lock/Cargo
  files, `licenses.json` package/ecosystem/PURL keys, and Syft artifacts;
  common SPDX aliases and expressions with OR/AND/WITH exceptions are
  normalized for policy evaluation.
- Full Level 3–5 planning/simulation adapters for every ecosystem remain in
  progress. The platform does not claim recovery/remediation maturity for an
  adapter until Levels 3–5 are implemented and tested.

## Polyglot and monorepo model

Repository discovery distinguishes:

- Repository — source-control boundary
- Project — manifest-rooted component
- Workspace — declarations such as pnpm workspaces, Go workspaces, Cargo
  workspaces, and Gradle settings
- Manifest — dependency/workflow declaration
- Dependency occurrence — resolved package in a project
- Remediation campaign — coordinated changes across projects

## Execution and security boundaries

Discovery is read-only and does not execute repository code. Remediation and
verification workers will be selected from approved runtime images based on the
discovered toolchain and executed in isolated, non-root workers with bounded
network, time, CPU, memory, and output. Custom worker images can be approved by
operators for private registries and proprietary SDKs.
