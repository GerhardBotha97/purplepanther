// Package jobs defines durable job payloads shared by the API and worker.
package jobs

// ScanPullRequest requests a scan of one pull request revision.
type ScanPullRequest struct {
	OrganizationID string `json:"organization_id"`
	RepositoryID   string `json:"repository_id"`
	InstallationID int64  `json:"installation_id"`
	Owner          string `json:"owner"`
	Repo           string `json:"repo"`
	Number         int    `json:"number"`
	HeadSHA        string `json:"head_sha"`
	BaseSHA        string `json:"base_sha"`
	HeadRef        string `json:"head_ref,omitempty"`
	BaseRef        string `json:"base_ref,omitempty"`
	Action         string `json:"action"`
}

// ScanDemo requests a local demo scan without GitHub integration.
type ScanDemo struct {
	OrganizationID string `json:"organization_id"`
	RepositoryID   string `json:"repository_id"`
	Path           string `json:"path"`
	Revision       string `json:"revision"`
}
