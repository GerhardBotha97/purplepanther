// Package sbom renders deterministic CycloneDX and SPDX JSON from a normalized
// dependency inventory.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/purplepanther/purplepanther/internal/sca"
)

// Format names are stored with artifacts.
const (
	CycloneDXJSON = "cyclonedx-json"
	SPDXJSON      = "spdx-json"
)

// CycloneDX renders a CycloneDX 1.6 JSON document.
func CycloneDX(inventory sca.Inventory, revision string) ([]byte, error) {
	components := make([]map[string]any, 0, len(inventory.Packages))
	for _, pkg := range sortedPackages(inventory) {
		component := map[string]any{
			"type":    "library",
			"name":    pkg.Name,
			"version": pkg.Version,
			"bom-ref": reference(pkg),
		}
		if pkg.PURL != "" {
			component["purl"] = pkg.PURL
		}
		if pkg.License != "" {
			component["licenses"] = []map[string]any{{"license": map[string]string{"id": pkg.License}}}
		}
		components = append(components, component)
	}
	document := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuidFromHash(revision, inventory),
		"version":      1,
		"metadata": map[string]any{
			"tools": []map[string]any{{"name": "purplepanther", "version": "dev"}},
		},
		"components": components,
	}
	return json.MarshalIndent(document, "", "  ")
}

// SPDX renders an SPDX 2.3 JSON document.
func SPDX(inventory sca.Inventory, revision string) ([]byte, error) {
	packages := make([]map[string]any, 0, len(inventory.Packages))
	relationships := []map[string]string{}
	for _, pkg := range sortedPackages(inventory) {
		id := "SPDXRef-Package-" + stableID(pkg)
		license := pkg.License
		if license == "" {
			license = "NOASSERTION"
		}
		item := map[string]any{
			"SPDXID":           id,
			"name":             pkg.Name,
			"versionInfo":      pkg.Version,
			"downloadLocation": "NOASSERTION",
			"filesAnalyzed":    false,
			"licenseConcluded": license,
			"licenseDeclared":  license,
			"copyrightText":    "NOASSERTION",
		}
		if pkg.PURL != "" {
			item["externalRefs"] = []map[string]string{{
				"referenceCategory": "PACKAGE-MANAGER",
				"referenceType":     "purl",
				"referenceLocator":  pkg.PURL,
			}}
		}
		packages = append(packages, item)
		relationships = append(relationships, map[string]string{
			"spdxElementId":      "SPDXRef-DOCUMENT",
			"relationshipType":   "DESCRIBES",
			"relatedSpdxElement": id,
		})
	}
	document := map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              "purplepanther-sbom",
		"documentNamespace": "https://purplepanther.local/spdx/" + inventoryID(inventory),
		"creationInfo": map[string]any{
			"created":  time.Now().UTC().Format(time.RFC3339),
			"creators": []string{"Tool: purplepanther-dev"},
		},
		"packages":      packages,
		"relationships": relationships,
	}
	return json.MarshalIndent(document, "", "  ")
}

func sortedPackages(inventory sca.Inventory) []sca.Package {
	packages := append([]sca.Package(nil), inventory.Packages...)
	sort.SliceStable(packages, func(i, j int) bool {
		if packages[i].PURL != packages[j].PURL {
			return packages[i].PURL < packages[j].PURL
		}
		return packages[i].Name+packages[i].Version < packages[j].Name+packages[j].Version
	})
	return packages
}

func reference(pkg sca.Package) string {
	if pkg.PURL != "" {
		return pkg.PURL
	}
	return pkg.Ecosystem + ":" + pkg.Name + "@" + pkg.Version
}

func stableID(pkg sca.Package) string {
	sum := sha256.Sum256([]byte(reference(pkg)))
	return strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func uuidFromHash(revision string, inventory sca.Inventory) string {
	value := inventoryHash(revision, inventory)
	return fmt.Sprintf("%s-%s-%s-%s-%s", value[0:8], value[8:12], value[12:16], value[16:20], value[20:32])
}

func inventoryID(inventory sca.Inventory) string {
	return strings.ToUpper(inventoryHash("", inventory)[:16])
}

func inventoryHash(revision string, inventory sca.Inventory) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(revision))
	for _, pkg := range sortedPackages(inventory) {
		_, _ = hash.Write([]byte(reference(pkg)))
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}
