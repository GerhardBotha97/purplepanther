// Package discovery profiles a repository without executing repository code.
// It detects languages, package managers, manifests, projects, workspaces,
// frameworks, build systems, and test frameworks for the adapter layer.
package discovery

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strings"
)

// Manifest is one dependency or workflow file found in a repository.
type Manifest struct {
	Path           string `json:"path"`
	Kind           string `json:"kind"`
	Ecosystem      string `json:"ecosystem"`
	PackageManager string `json:"package_manager"`
	Project        string `json:"project"`
}

// Project is a manifest-rooted component, which may live inside a polyglot
// monorepo.
type Project struct {
	Path            string     `json:"path"`
	Name            string     `json:"name"`
	Languages       []string   `json:"languages"`
	PackageManagers []string   `json:"package_managers"`
	Ecosystems      []string   `json:"ecosystems"`
	Frameworks      []string   `json:"frameworks"`
	Manifests       []Manifest `json:"manifests"`
	Workspace       bool       `json:"workspace"`
}

// Profile is the normalized repository discovery result.
type Profile struct {
	Languages       []string   `json:"languages"`
	PackageManagers []string   `json:"package_managers"`
	Ecosystems      []string   `json:"ecosystems"`
	Frameworks      []string   `json:"frameworks"`
	BuildSystems    []string   `json:"build_systems"`
	TestFrameworks  []string   `json:"test_frameworks"`
	Manifests       []Manifest `json:"manifests"`
	Projects        []Project  `json:"projects"`
	Workspaces      []string   `json:"workspaces"`
	Limitations     []string   `json:"limitations,omitempty"`
}

const maxWalkEntries = 20000

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true,
	"vendor": true, "target": true, "build": true, "dist": true,
	".next": true, ".nuxt": true, ".venv": true, "venv": true,
	"__pycache__": true, ".pytest_cache": true, ".mypy_cache": true,
	".terraform": true, ".gradle": true, "Pods": true, ".dart_tool": true,
	"bin": true, "obj": true,
}

var languageByExt = map[string]string{
	".js": "JavaScript / TypeScript", ".jsx": "JavaScript / TypeScript",
	".mjs": "JavaScript / TypeScript", ".cjs": "JavaScript / TypeScript",
	".ts": "JavaScript / TypeScript", ".tsx": "JavaScript / TypeScript",
	".py": "Python", ".go": "Go",
	".java": "Java / Kotlin", ".kt": "Java / Kotlin", ".kts": "Java / Kotlin",
	".cs": "C# / .NET", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP",
	".c": "C / C++", ".h": "C / C++", ".cc": "C / C++", ".cpp": "C / C++",
	".cxx": "C / C++", ".hpp": "C / C++", ".swift": "Swift", ".dart": "Dart",
	".ex": "Elixir", ".exs": "Elixir", ".scala": "Scala", ".sc": "Scala",
}

type manifestDef struct {
	Kind           string
	Ecosystem      string
	PackageManager string
}

func manifestFor(name, rel string) (manifestDef, bool) {
	base := filepath.Base(rel)
	lowerBase := strings.ToLower(base)
	if strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")) {
		return manifestDef{"workflow", "GitHubActions", "github-actions"}, true
	}
	switch lowerBase {
	case "package.json":
		return manifestDef{"manifest", "npm", "npm"}, true
	case "package-lock.json", "npm-shrinkwrap.json":
		return manifestDef{"lockfile", "npm", "npm"}, true
	case "pnpm-lock.yaml":
		return manifestDef{"lockfile", "npm", "pnpm"}, true
	case "pnpm-workspace.yaml":
		return manifestDef{"workspace", "npm", "pnpm"}, true
	case "yarn.lock":
		return manifestDef{"lockfile", "npm", "yarn"}, true
	case "bun.lock", "bun.lockb":
		return manifestDef{"lockfile", "npm", "bun"}, true
	case "requirements.txt":
		return manifestDef{"manifest", "PyPI", "pip"}, true
	case "pyproject.toml":
		return manifestDef{"manifest", "PyPI", "pip"}, true
	case "poetry.lock":
		return manifestDef{"lockfile", "PyPI", "poetry"}, true
	case "uv.lock":
		return manifestDef{"lockfile", "PyPI", "uv"}, true
	case "pipfile":
		return manifestDef{"manifest", "PyPI", "pipenv"}, true
	case "pipfile.lock":
		return manifestDef{"lockfile", "PyPI", "pipenv"}, true
	case "go.mod":
		return manifestDef{"manifest", "Go", "gomod"}, true
	case "go.sum":
		return manifestDef{"lockfile", "Go", "gomod"}, true
	case "go.work":
		return manifestDef{"workspace", "Go", "gomod"}, true
	case "pom.xml":
		return manifestDef{"manifest", "Maven", "maven"}, true
	case "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle/libs.versions.toml":
		return manifestDef{"manifest", "Maven", "gradle"}, true
	case "packages.lock.json", "packages.config", "nuget.config":
		return manifestDef{"lockfile", "NuGet", "nuget"}, true
	case "cargo.toml":
		return manifestDef{"manifest", "crates.io", "cargo"}, true
	case "cargo.lock":
		return manifestDef{"lockfile", "crates.io", "cargo"}, true
	case "gemfile":
		return manifestDef{"manifest", "RubyGems", "bundler"}, true
	case "gemfile.lock":
		return manifestDef{"lockfile", "RubyGems", "bundler"}, true
	case "composer.json":
		return manifestDef{"manifest", "Packagist", "composer"}, true
	case "composer.lock":
		return manifestDef{"lockfile", "Packagist", "composer"}, true
	case "conanfile.txt", "conanfile.py", "conan.lock":
		return manifestDef{"manifest", "Conan", "conan"}, true
	case "vcpkg.json":
		return manifestDef{"manifest", "vcpkg", "vcpkg"}, true
	case "package.swift":
		return manifestDef{"manifest", "SwiftPM", "swiftpm"}, true
	case "podfile":
		return manifestDef{"manifest", "CocoaPods", "cocoapods"}, true
	case "podfile.lock":
		return manifestDef{"lockfile", "CocoaPods", "cocoapods"}, true
	case "pubspec.yaml":
		return manifestDef{"manifest", "Pub", "pub"}, true
	case "pubspec.lock":
		return manifestDef{"lockfile", "Pub", "pub"}, true
	case "mix.exs":
		return manifestDef{"manifest", "Hex", "hex"}, true
	case "mix.lock":
		return manifestDef{"lockfile", "Hex", "hex"}, true
	case "build.sbt":
		return manifestDef{"manifest", "Maven", "sbt"}, true
	case "dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return manifestDef{"manifest", "OCI", "container"}, true
	case ".terraform.lock.hcl":
		return manifestDef{"lockfile", "Terraform", "terraform"}, true
	}
	switch {
	case strings.HasSuffix(lowerBase, ".csproj"), strings.HasSuffix(lowerBase, ".fsproj"), strings.HasSuffix(lowerBase, ".vbproj"):
		return manifestDef{"manifest", "NuGet", "nuget"}, true
	case strings.HasSuffix(lowerBase, ".sln"):
		return manifestDef{"workspace", "NuGet", "nuget"}, true
	case strings.HasSuffix(lowerBase, ".gemspec"):
		return manifestDef{"manifest", "RubyGems", "bundler"}, true
	case strings.HasPrefix(lowerBase, "dockerfile."):
		return manifestDef{"manifest", "OCI", "container"}, true
	case strings.HasSuffix(lowerBase, ".tf"):
		return manifestDef{"manifest", "Terraform", "terraform"}, true
	}
	_ = name
	return manifestDef{}, false
}

// Analyze walks root and produces a bounded repository profile.
func Analyze(root string) (Profile, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Profile{}, fmt.Errorf("stat discovery root: %w", err)
	}
	if !info.IsDir() {
		return Profile{}, fmt.Errorf("discovery root is not a directory")
	}
	profile := Profile{
		Languages: []string{}, PackageManagers: []string{}, Ecosystems: []string{},
		Frameworks: []string{}, BuildSystems: []string{}, TestFrameworks: []string{},
		Manifests: []Manifest{}, Projects: []Project{}, Workspaces: []string{},
	}
	languages := map[string]bool{}
	packageManagers := map[string]bool{}
	ecosystems := map[string]bool{}
	frameworks := map[string]bool{}
	buildSystems := map[string]bool{}
	testFrameworks := map[string]bool{}
	workspaces := map[string]bool{}
	projectMap := map[string]*Project{}
	languageDirs := map[string]map[string]bool{}

	projectFor := func(dir string) *Project {
		if existing, ok := projectMap[dir]; ok {
			return existing
		}
		name := filepath.Base(dir)
		if dir == "." || name == "." {
			name = "root"
		}
		project := &Project{
			Path: dir, Name: name, Languages: []string{}, PackageManagers: []string{},
			Ecosystems: []string{}, Frameworks: []string{}, Manifests: []Manifest{},
		}
		projectMap[dir] = project
		return project
	}

	entries := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		entries++
		if entries > maxWalkEntries {
			profile.Limitations = append(profile.Limitations, fmt.Sprintf("repository discovery stopped after %d files", maxWalkEntries))
			return fs.SkipAll
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		if dir == "" {
			dir = "."
		}
		if lang, ok := languageByExt[strings.ToLower(filepath.Ext(rel))]; ok {
			languages[lang] = true
			if languageDirs[dir] == nil {
				languageDirs[dir] = map[string]bool{}
			}
			languageDirs[dir][lang] = true
		}
		if strings.HasSuffix(strings.ToLower(rel), "_test.go") {
			testFrameworks["go-test"] = true
		}
		if strings.HasPrefix(filepath.Base(rel), "test_") && strings.HasSuffix(rel, ".py") {
			testFrameworks["pytest"] = true
		}
		if def, ok := manifestFor(filepath.Base(rel), rel); ok {
			projectDir := dir
			if def.Kind == "workflow" {
				projectDir = "."
			}
			project := projectFor(projectDir)
			manifest := Manifest{
				Path: rel, Kind: def.Kind, Ecosystem: def.Ecosystem,
				PackageManager: def.PackageManager, Project: projectDir,
			}
			profile.Manifests = append(profile.Manifests, manifest)
			project.Manifests = append(project.Manifests, manifest)
			packageManagers[def.PackageManager] = true
			ecosystems[def.Ecosystem] = true
			project.PackageManagers = appendUnique(project.PackageManagers, def.PackageManager)
			project.Ecosystems = appendUnique(project.Ecosystems, def.Ecosystem)
			if lang := languageForManifest(def); lang != "" {
				languages[lang] = true
				project.Languages = appendUnique(project.Languages, lang)
			}
			if def.Kind == "workspace" {
				workspaces[rel] = true
				project.Workspace = true
			}
			if strings.Contains(strings.ToLower(rel), "libs.versions.toml") || strings.Contains(strings.ToLower(rel), "settings.gradle") {
				workspaces[rel] = true
				project.Workspace = true
			}
		}
		return nil
	})
	if err != nil {
		return Profile{}, fmt.Errorf("walk repository: %w", err)
	}

	// Attach source files to the nearest manifest-rooted project. Files outside
	// any project belong to the root project.
	if len(projectMap) == 0 {
		projectFor(".")
	}
	for dir, langs := range languageDirs {
		projectDir := nearestProjectDir(dir, projectMap)
		if projectDir == "" {
			projectDir = "."
			projectFor(".")
		}
		project := projectMap[projectDir]
		for lang := range langs {
			project.Languages = appendUnique(project.Languages, lang)
		}
	}
	for dir, project := range projectMap {
		fullDir := filepath.Join(root, filepath.FromSlash(dir))
		detectProjectDetails(fullDir, root, project, frameworks, testFrameworks, workspaces, buildSystems)
		projectMap[dir] = project
	}

	// Refine JavaScript package managers based on lockfiles in each project.
	for dir, project := range projectMap {
		hasJS := false
		jsManagers := []string{}
		for _, manifest := range project.Manifests {
			if manifest.Ecosystem == "npm" {
				hasJS = true
				if manifest.PackageManager != "npm" {
					jsManagers = appendUnique(jsManagers, manifest.PackageManager)
				}
			}
		}
		if hasJS && len(jsManagers) > 0 {
			project.PackageManagers = removeValue(project.PackageManagers, "npm")
			for _, manager := range jsManagers {
				project.PackageManagers = appendUnique(project.PackageManagers, manager)
			}
		}
		hasPythonLock := false
		hasRequirements := false
		for _, manifest := range project.Manifests {
			switch manifest.PackageManager {
			case "poetry", "uv", "pipenv":
				hasPythonLock = true
			case "pip":
				if strings.HasSuffix(strings.ToLower(manifest.Path), "requirements.txt") {
					hasRequirements = true
				}
			}
		}
		if hasPythonLock && !hasRequirements {
			project.PackageManagers = removeValue(project.PackageManagers, "pip")
		}
		projectMap[dir] = project
	}

	// Rebuild top-level ecosystem and package-manager lists from refined
	// projects so a pnpm project does not leave a stray "npm" entry.
	packageManagers = map[string]bool{}
	ecosystems = map[string]bool{}
	for _, project := range projectMap {
		for _, manager := range project.PackageManagers {
			packageManagers[manager] = true
		}
		for _, ecosystem := range project.Ecosystems {
			ecosystems[ecosystem] = true
		}
	}

	for lang := range languages {
		profile.Languages = append(profile.Languages, lang)
	}
	for manager, enabled := range packageManagers {
		if enabled {
			profile.PackageManagers = append(profile.PackageManagers, manager)
		}
	}
	for ecosystem := range ecosystems {
		profile.Ecosystems = append(profile.Ecosystems, ecosystem)
	}
	for framework := range frameworks {
		profile.Frameworks = append(profile.Frameworks, framework)
	}
	for build := range buildSystems {
		profile.BuildSystems = append(profile.BuildSystems, build)
	}
	for test := range testFrameworks {
		profile.TestFrameworks = append(profile.TestFrameworks, test)
	}
	for workspace := range workspaces {
		profile.Workspaces = append(profile.Workspaces, workspace)
	}
	for _, project := range projectMap {
		profile.Projects = append(profile.Projects, *project)
	}
	sort.Strings(profile.Languages)
	sort.Strings(profile.PackageManagers)
	sort.Strings(profile.Ecosystems)
	sort.Strings(profile.Frameworks)
	sort.Strings(profile.BuildSystems)
	sort.Strings(profile.TestFrameworks)
	sort.Strings(profile.Workspaces)
	sort.Slice(profile.Manifests, func(i, j int) bool { return profile.Manifests[i].Path < profile.Manifests[j].Path })
	sort.Slice(profile.Projects, func(i, j int) bool { return profile.Projects[i].Path < profile.Projects[j].Path })
	return profile, nil
}

func nearestProjectDir(dir string, projects map[string]*Project) string {
	for {
		if _, ok := projects[dir]; ok {
			return dir
		}
		if dir == "." || dir == "" {
			return ""
		}
		parent := pathpkg.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func languageForManifest(def manifestDef) string {
	switch def.Ecosystem {
	case "npm":
		return "JavaScript / TypeScript"
	case "PyPI":
		return "Python"
	case "Go":
		return "Go"
	case "Maven":
		return "Java / Kotlin"
	case "NuGet":
		return "C# / .NET"
	case "crates.io":
		return "Rust"
	case "RubyGems":
		return "Ruby"
	case "Packagist":
		return "PHP"
	case "Conan", "vcpkg":
		return "C / C++"
	case "SwiftPM", "CocoaPods":
		return "Swift"
	case "Pub":
		return "Dart"
	case "Hex":
		return "Elixir"
	default:
		return ""
	}
}

func detectProjectDetails(dir, root string, project *Project, frameworks, testFrameworks, workspaces, buildSystems map[string]bool) {
	for _, language := range project.Languages {
		if language == "Python" {
			buildSystems["python"] = true
		}
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(data) > 512*1024 {
			return ""
		}
		return string(data)
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	addFramework := func(value string) {
		frameworks[value] = true
		project.Frameworks = appendUnique(project.Frameworks, value)
	}
	if content := read("package.json"); content != "" {
		var pkg struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		_ = json.Unmarshal([]byte(content), &pkg)
		for name := range pkg.Dependencies {
			switch name {
			case "next":
				addFramework("nextjs")
			case "react":
				addFramework("react")
			case "@angular/core":
				addFramework("angular")
			case "vue":
				addFramework("vue")
			case "@nestjs/core":
				addFramework("nestjs")
			}
		}
		for name := range pkg.DevDependencies {
			switch name {
			case "vitest":
				testFrameworks["vitest"] = true
			case "jest":
				testFrameworks["jest"] = true
			case "playwright", "@playwright/test":
				testFrameworks["playwright"] = true
			}
		}
		if strings.Contains(content, `"workspaces"`) {
			workspaces[filepath.ToSlash(filepath.Join(project.Path, "package.json"))] = true
			project.Workspace = true
		}
		buildSystems["node"] = true
	}
	for _, name := range []string{"next.config.js", "next.config.mjs", "next.config.ts"} {
		if exists(name) {
			addFramework("nextjs")
		}
	}
	if exists("angular.json") {
		addFramework("angular")
	}
	if exists("nuxt.config.ts") || exists("nuxt.config.js") {
		addFramework("vue")
	}
	if exists("manage.py") {
		addFramework("django")
		testFrameworks["django-tests"] = true
	}
	if content := read("requirements.txt") + read("pyproject.toml"); content != "" {
		lower := strings.ToLower(content)
		if strings.Contains(lower, "django") {
			addFramework("django")
		}
		if strings.Contains(lower, "fastapi") {
			addFramework("fastapi")
		}
		if strings.Contains(lower, "flask") {
			addFramework("flask")
		}
		if strings.Contains(lower, "pytest") {
			testFrameworks["pytest"] = true
		}
	}
	if content := read("go.mod"); content != "" {
		if strings.Contains(content, "github.com/gin-gonic/gin") {
			addFramework("gin")
		}
		if strings.Contains(content, "github.com/labstack/echo") {
			addFramework("echo")
		}
		if strings.Contains(content, "github.com/gofiber/fiber") {
			addFramework("fiber")
		}
		buildSystems["go"] = true
	}
	if content := read("pom.xml") + read("build.gradle") + read("build.gradle.kts"); content != "" {
		lower := strings.ToLower(content)
		if strings.Contains(lower, "spring-boot") || strings.Contains(lower, "springframework.boot") {
			addFramework("spring-boot")
		}
		if strings.Contains(lower, "quarkus") {
			addFramework("quarkus")
		}
		if strings.Contains(lower, "micronaut") {
			addFramework("micronaut")
		}
		if strings.Contains(lower, "junit") {
			testFrameworks["junit"] = true
		}
		buildSystems["jvm"] = true
	}
	if content := read("Cargo.toml"); content != "" {
		lower := strings.ToLower(content)
		if strings.Contains(lower, "actix-web") {
			addFramework("actix")
		}
		if strings.Contains(lower, "axum") {
			addFramework("axum")
		}
		if strings.Contains(lower, "tokio") {
			addFramework("tokio")
		}
		if strings.Contains(lower, "[workspace]") {
			workspaces[filepath.ToSlash(filepath.Join(project.Path, "Cargo.toml"))] = true
			project.Workspace = true
		}
		buildSystems["rust"] = true
	}
	if content := read("Gemfile"); content != "" {
		if strings.Contains(content, "rails") {
			addFramework("rails")
		}
		buildSystems["ruby"] = true
	}
	if content := read("composer.json"); content != "" {
		if strings.Contains(content, "laravel/framework") {
			addFramework("laravel")
		}
		if strings.Contains(content, "symfony/") {
			addFramework("symfony")
		}
		buildSystems["php"] = true
	}
	for _, manifest := range project.Manifests {
		if manifest.PackageManager == "nuget" {
			if data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(manifest.Path))); err == nil {
				content := string(data)
				if strings.Contains(content, "Microsoft.NET.Sdk.Web") || strings.Contains(content, "Microsoft.AspNetCore") {
					addFramework("aspnet-core")
				}
				if strings.Contains(content, "EntityFrameworkCore") {
					addFramework("entity-framework")
				}
				if strings.Contains(strings.ToLower(content), "xunit") || strings.Contains(strings.ToLower(content), "nunit") || strings.Contains(strings.ToLower(content), "mstest") {
					testFrameworks["dotnet-test"] = true
				}
			}
			buildSystems["dotnet"] = true
		}
	}
	_ = testFrameworks
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func removeValue(values []string, target string) []string {
	out := values[:0]
	for _, value := range values {
		if value != target {
			out = append(out, value)
		}
	}
	return out
}
