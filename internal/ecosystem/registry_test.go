package ecosystem

import "testing"

func TestDefaultRegistryContainsCoreEcosystems(t *testing.T) {
	registry := DefaultRegistry()
	seen := map[string]Adapter{}
	for _, adapter := range registry.Adapters {
		seen[adapter.ID] = adapter
	}
	for _, id := range []string{"npm", "pip", "gomod", "maven", "gradle", "nuget", "cargo", "bundler", "composer", "conan", "vcpkg", "swiftpm", "cocoapods", "pub", "hex", "sbt"} {
		adapter, ok := seen[id]
		if !ok {
			t.Errorf("missing package manager adapter %q", id)
			continue
		}
		if adapter.Kind != KindPackageManager {
			t.Errorf("adapter %q has kind %q", id, adapter.Kind)
		}
		if adapter.SupportLevel < LevelDiscovery {
			t.Errorf("adapter %q should be at least discovery level", id)
		}
	}
	if seen["npm"].SupportLevel != LevelIntelligence {
		t.Fatalf("npm should be level 2, got %d", seen["npm"].SupportLevel)
	}
	if seen["framework-nextjs"].Status != "planned" {
		t.Fatalf("framework adapter should be planned until skills are implemented")
	}
	if registry.Summary()[KindPackageManager] < 20 {
		t.Fatalf("unexpected package manager count: %d", registry.Summary()[KindPackageManager])
	}
}
