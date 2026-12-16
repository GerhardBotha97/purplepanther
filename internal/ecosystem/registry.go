// Package ecosystem defines the language-agnostic adapter registry used by
// PurplePanther. The core orchestrator depends on capability contracts, not on
// package-manager-specific code.
package ecosystem

// Adapter kinds.
const (
	KindPackageManager  = "package_manager"
	KindLanguage        = "language"
	KindFramework       = "framework"
	KindBuildSystem     = "build_system"
	KindTestFramework   = "test_framework"
	KindSecurityScanner = "security_scanner"
)

// Support levels describe how far an adapter can participate in the
// intelligence -> planning -> remediation -> verification lifecycle.
const (
	LevelPlanned             = 0
	LevelDiscovery           = 1
	LevelIntelligence        = 2
	LevelPlanning            = 3
	LevelRemediation         = 4
	LevelVerifiedRemediation = 5
)

// Capabilities are the standard package-manager adapter operations.
const (
	CapDetect               = "detect"
	CapDiscover             = "discover"
	CapExtractDependencies  = "extract_dependencies"
	CapBuildDependencyGraph = "build_dependency_graph"
	CapGetAvailableVersions = "get_available_versions"
	CapEvaluateConstraints  = "evaluate_constraints"
	CapSimulateUpgrade      = "simulate_upgrade"
	CapApplyUpgrade         = "apply_upgrade"
	CapApplyOverride        = "apply_override"
	CapResolve              = "resolve"
	CapInstall              = "install"
	CapVerify               = "verify"
	CapGenerateSBOM         = "generate_sbom"
)

// Adapter describes one installed or planned adapter in the registry.
type Adapter struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Ecosystem    string   `json:"ecosystem,omitempty"`
	Priority     string   `json:"priority,omitempty"`
	Status       string   `json:"status"`
	SupportLevel int      `json:"support_level"`
	Capabilities []string `json:"capabilities"`
	Languages    []string `json:"languages,omitempty"`
	Description  string   `json:"description,omitempty"`
}

// Registry is a read-only catalog of adapters known to the platform.
type Registry struct {
	Adapters []Adapter
}

// DefaultRegistry returns the built-in catalog. Support levels reflect
// implemented behavior only; planned levels are not advertised as complete.
func DefaultRegistry() Registry {
	r := Registry{}
	add := func(adapter Adapter) {
		if adapter.Capabilities == nil {
			adapter.Capabilities = []string{}
		}
		r.Adapters = append(r.Adapters, adapter)
	}

	// Package managers.
	add(packageManager("npm", "npm", "npm", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM},
		[]string{"JavaScript", "TypeScript"}, "package-lock.json inventory and SBOM generation; remediation planning is next."))
	add(packageManager("pnpm", "pnpm", "npm", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"JavaScript", "TypeScript"}, "Detected through pnpm-lock.yaml and workspace files."))
	add(packageManager("yarn", "Yarn", "npm", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"JavaScript", "TypeScript"}, "Detected through yarn.lock and package.json."))
	add(packageManager("bun", "Bun", "npm", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"JavaScript", "TypeScript"}, "Detected through bun.lock, bun.lockb, or package.json."))
	add(packageManager("pip", "pip requirements", "PyPI", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM},
		[]string{"Python"}, "requirements.txt inventory and SBOM generation."))
	add(packageManager("poetry", "Poetry", "PyPI", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Python"}, "Detected through pyproject.toml and poetry.lock."))
	add(packageManager("uv", "uv", "PyPI", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Python"}, "Detected through pyproject.toml and uv.lock."))
	add(packageManager("pipenv", "Pipenv", "PyPI", "P0", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Python"}, "Detected through Pipfile and Pipfile.lock."))
	add(packageManager("gomod", "Go Modules", "Go", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM},
		[]string{"Go"}, "go.mod inventory and SBOM generation."))
	add(packageManager("maven", "Maven", "Maven", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Java", "Kotlin", "Scala"}, "pom.xml dependency inventory and SBOM generation."))
	add(packageManager("gradle", "Gradle", "Maven", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Java", "Kotlin", "Scala"}, "gradle.lockfile dependency inventory and SBOM generation."))
	add(packageManager("nuget", "NuGet", "NuGet", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"C#"}, "packages.lock.json dependency inventory and SBOM generation."))
	add(packageManager("cargo", "Cargo", "crates.io", "P0", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM},
		[]string{"Rust"}, "Cargo.lock inventory and SBOM generation."))
	add(packageManager("bundler", "RubyGems / Bundler", "RubyGems", "P1", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Ruby"}, "Gemfile.lock dependency inventory and SBOM generation."))
	add(packageManager("composer", "Composer", "Packagist", "P1", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"PHP"}, "composer.lock dependency inventory and SBOM generation."))
	add(packageManager("conan", "Conan", "Conan", "P1", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"C", "C++"}, "Detected through conanfile.txt, conanfile.py, and conan.lock."))
	add(packageManager("vcpkg", "vcpkg", "vcpkg", "P1", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"C", "C++"}, "Detected through vcpkg.json."))
	add(packageManager("swiftpm", "Swift Package Manager", "SwiftURL", "P1", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Swift"}, "Package.resolved dependency inventory and SBOM generation."))
	add(packageManager("cocoapods", "CocoaPods", "CocoaPods", "P1", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Swift", "Objective-C"}, "Detected through Podfile and Podfile.lock."))
	add(packageManager("pub", "Dart Pub", "Pub", "P1", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Dart"}, "pubspec.lock dependency inventory and SBOM generation."))
	add(packageManager("hex", "Elixir Mix / Hex", "Hex", "P1", "implemented", LevelIntelligence,
		[]string{CapDetect, CapDiscover, CapExtractDependencies, CapGenerateSBOM}, []string{"Elixir"}, "mix.lock dependency inventory and SBOM generation."))
	add(packageManager("sbt", "sbt", "Maven", "P1", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Scala"}, "Detected through build.sbt."))
	add(packageManager("container", "Container images", "OCI", "P2", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"Container"}, "Detected through Dockerfiles and Compose files."))
	add(packageManager("terraform", "Terraform providers", "Terraform", "P2", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"HCL"}, "Detected through Terraform configuration and lock files."))
	add(packageManager("github-actions", "GitHub Actions", "GitHubActions", "P2", "discovery_only", LevelDiscovery,
		[]string{CapDetect, CapDiscover}, []string{"YAML"}, "Detected through workflow files."))

	// Languages.
	languages := []struct{ id, name string }{
		{"javascript-typescript", "JavaScript / TypeScript"},
		{"python", "Python"},
		{"go", "Go"},
		{"java-kotlin", "Java / Kotlin"},
		{"csharp", "C# / .NET"},
		{"rust", "Rust"},
		{"ruby", "Ruby"},
		{"php", "PHP"},
		{"c-cpp", "C / C++"},
		{"swift", "Swift"},
		{"dart", "Dart"},
		{"elixir", "Elixir"},
		{"scala", "Scala"},
	}
	for _, language := range languages {
		add(Adapter{
			ID: "language-" + language.id, Name: language.name, Kind: KindLanguage,
			Priority: "P0", Status: "discovery_only", SupportLevel: LevelDiscovery,
			Capabilities: []string{CapDetect}, Description: "Detected from repository file types and manifests.",
		})
	}

	// Framework, build-system, and test-framework adapters are catalogued so
	// skills and execution workers can be attached without changing the core.
	frameworks := []struct{ id, name, ecosystem string }{
		{"nextjs", "Next.js", "JavaScript / TypeScript"},
		{"react", "React", "JavaScript / TypeScript"},
		{"angular", "Angular", "JavaScript / TypeScript"},
		{"vue", "Vue", "JavaScript / TypeScript"},
		{"nestjs", "NestJS", "JavaScript / TypeScript"},
		{"django", "Django", "Python"},
		{"fastapi", "FastAPI", "Python"},
		{"flask", "Flask", "Python"},
		{"spring-boot", "Spring Boot", "Java / Kotlin"},
		{"quarkus", "Quarkus", "Java / Kotlin"},
		{"micronaut", "Micronaut", "Java / Kotlin"},
		{"aspnet-core", "ASP.NET Core", "C# / .NET"},
		{"entity-framework", "Entity Framework", "C# / .NET"},
		{"gin", "Gin", "Go"},
		{"echo", "Echo", "Go"},
		{"fiber", "Fiber", "Go"},
		{"actix", "Actix", "Rust"},
		{"axum", "Axum", "Rust"},
		{"tokio", "Tokio", "Rust"},
		{"laravel", "Laravel", "PHP"},
		{"symfony", "Symfony", "PHP"},
		{"rails", "Ruby on Rails", "Ruby"},
	}
	for _, framework := range frameworks {
		add(Adapter{
			ID: "framework-" + framework.id, Name: framework.name, Kind: KindFramework,
			Ecosystem: framework.ecosystem, Priority: "P2", Status: "planned", SupportLevel: LevelPlanned,
			Capabilities: []string{}, Description: "Framework skill and compatibility adapter planned.",
		})
	}

	for _, item := range []struct{ id, name, priority string }{
		{"node", "Node.js / npm, pnpm, Yarn, Bun", "P0"},
		{"python", "Python / pip, uv, Poetry, Pipenv", "P0"},
		{"go", "Go toolchain", "P0"},
		{"jvm", "JVM / Maven, Gradle, JDK", "P0"},
		{"dotnet", ".NET SDK / NuGet", "P0"},
		{"rust", "Rust / Cargo", "P0"},
		{"ruby", "Ruby / Bundler", "P1"},
		{"php", "PHP / Composer", "P1"},
		{"native", "Native / GCC, Clang, CMake, Conan, vcpkg", "P1"},
		{"custom", "Custom approved execution image", "P1"},
	} {
		add(Adapter{
			ID: "worker-" + item.id, Name: item.name, Kind: KindBuildSystem,
			Priority: item.priority, Status: "planned", SupportLevel: LevelPlanned,
			Capabilities: []string{}, Description: "Isolated execution worker image planned.",
		})
	}

	for _, item := range []struct{ id, name, ecosystem string }{
		{"vitest", "Vitest", "JavaScript / TypeScript"},
		{"playwright", "Playwright", "JavaScript / TypeScript"},
		{"pytest", "pytest", "Python"},
		{"django-tests", "Django test runner", "Python"},
		{"junit", "JUnit", "Java / Kotlin"},
		{"go-test", "go test", "Go"},
		{"cargo-test", "cargo test", "Rust"},
		{"dotnet-test", "dotnet test", "C# / .NET"},
	} {
		add(Adapter{
			ID: "test-" + item.id, Name: item.name, Kind: KindTestFramework,
			Ecosystem: item.ecosystem, Priority: "P1", Status: "planned", SupportLevel: LevelPlanned,
			Capabilities: []string{CapDiscover}, Description: "Test discovery and result interpretation planned.",
		})
	}

	// Security scanners: Betterleaks and the internal SBOM inventory are live.
	add(Adapter{
		ID: "scanner-betterleaks", Name: "Betterleaks", Kind: KindSecurityScanner,
		Priority: "P0", Status: "implemented", SupportLevel: LevelIntelligence,
		Capabilities: []string{CapDetect, CapDiscover}, Description: "Detection-only secret scanning with redaction and HMAC fingerprints.",
	})
	add(Adapter{
		ID: "scanner-internal-sbom", Name: "PurplePanther SBOM", Kind: KindSecurityScanner,
		Priority: "P0", Status: "implemented", SupportLevel: LevelIntelligence,
		Capabilities: []string{CapGenerateSBOM}, Description: "CycloneDX 1.6 and SPDX 2.3 generation from the dependency inventory.",
	})
	add(Adapter{
		ID: "scanner-osv", Name: "OSV-Scanner", Kind: KindSecurityScanner,
		Priority: "P0", Status: "implemented", SupportLevel: LevelIntelligence,
		Capabilities: []string{CapDetect, CapDiscover}, Description: "Offline multi-ecosystem advisory matching in a hardened no-network runner container using a synced local OSV database.",
	})

	return r
}

func packageManager(id, name, ecosystem, priority, status string, level int, capabilities, languages []string, description string) Adapter {
	return Adapter{
		ID: id, Name: name, Kind: KindPackageManager, Ecosystem: ecosystem,
		Priority: priority, Status: status, SupportLevel: level,
		Capabilities: capabilities, Languages: languages, Description: description,
	}
}

// Summary returns grouped counts for the dashboard.
func (r Registry) Summary() map[string]int {
	out := map[string]int{}
	for _, adapter := range r.Adapters {
		out[adapter.Kind]++
	}
	return out
}
