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
	HeadRepoOwner  string `json:"head_repo_owner,omitempty"`
	HeadRepoName   string `json:"head_repo_name,omitempty"`
	HeadRepoFull   string `json:"head_repo_full_name,omitempty"`
	Title          string `json:"title,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	Author         string `json:"author,omitempty"`
	State          string `json:"state,omitempty"`
	Draft          bool   `json:"draft,omitempty"`
	Action         string `json:"action"`
}

// ScanRepository requests a full repository scan.
type ScanRepository struct {
	OrganizationID string `json:"organization_id"`
	RepositoryID   string `json:"repository_id"`
	InstallationID int64  `json:"installation_id"`
	Owner          string `json:"owner"`
	Repo           string `json:"repo"`
	Ref            string `json:"ref,omitempty"`
	CommitSHA      string `json:"commit_sha,omitempty"`
	Mode           string `json:"mode,omitempty"`
	HistoryDepth   int    `json:"history_depth,omitempty"`
}

// ScanDemo requests a local demo scan without GitHub integration.
type ScanDemo struct {
	OrganizationID string `json:"organization_id"`
	RepositoryID   string `json:"repository_id"`
	Path           string `json:"path"`
	Revision       string `json:"revision"`
}

// RemediatePullRequest requests a fix pull request for one recorded
// remediation offer.
type RemediatePullRequest struct {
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
	HeadRepoOwner  string `json:"head_repo_owner,omitempty"`
	HeadRepoName   string `json:"head_repo_name,omitempty"`
	HeadRepoFull   string `json:"head_repo_full_name,omitempty"`
	RemediationID  string `json:"remediation_id"`
}
