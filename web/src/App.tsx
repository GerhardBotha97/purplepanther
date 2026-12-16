import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import type { RepositoryGraphRecord } from "./graph/types";
import {
  Activity,
  AlertTriangle,
  Bot,
  BookOpenText,
  Boxes,
  CheckCircle2,
  ChevronRight,
  Copy,
  Database,
  ExternalLink,
  Eye,
  EyeOff,
  FileJson,
  FolderGit2,
  GitPullRequest,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  PackageSearch,
  Play,
  RefreshCw,
  Scale,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ScrollText,
  Trash2,
  UserRound,
  Users,
  Wrench,
  X,
} from "lucide-react";

const FunctionalityGraph = lazy(() => import("./graph/FunctionalityGraph"));

type Role = "admin" | "maintainer" | "viewer";

type Principal = {
  id: string;
  username?: string;
  name: string;
  email?: string;
  role: Role;
  repositories?: string[];
  auth_type: string;
};

type Overview = {
  repositories: number;
  findings: number;
  open_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  open_jobs: number;
  scans_7d: number;
  findings_7d: number;
};

type Repository = {
  id: string;
  owner: string;
  name: string;
  full_name: string;
  default_branch: string;
  private: boolean;
  archived: boolean;
  created_at: string;
  graph_id?: string;
  graph_revision?: string;
  graph_updated_at?: string;
  graph_nodes?: number;
  graph_edges?: number;
  graph_subsystems?: number;
  graph_status?: string;
  graph_error?: string;
  open_findings?: number;
};

type RepositorySettings = {
  repository_id: string;
  enforcement: boolean;
  severity_threshold: string;
  denied_licenses: string[];
  updated_at?: string;
};

type RepositoryDetail = Repository & {
  findings: number;
  scans: number;
  sboms: number;
};

type Finding = {
  id: string;
  repository_id: string;
  engine: string;
  fingerprint: string;
  title: string;
  severity: string;
  detected_severity?: string;
  severity_adjusted?: boolean;
  status: string;
  cwe?: string;
  confidence?: number;
  path?: string;
  start_line?: number;
  end_line?: number;
  first_seen_at: string;
  last_seen_at: string;
};

type FindingDetail = Finding & {
  repository_name: string;
  description?: string;
  severity_override_reason?: string;
  decision_expires_at?: string;
  evidence?: Record<string, unknown>;
};

type FindingsPageResponse = {
  findings: Finding[];
  pagination: {
    limit: number;
    offset: number;
    total: number;
  };
};

type AIRun = {
  id: string;
  scan_run_id: string;
  provider: string;
  model: string;
  skill: string;
  prompt_version: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  status: string;
  error?: string;
  started_at: string;
  finished_at?: string;
};

type ScanRun = {
  id: string;
  repository_id: string;
  kind: string;
  status: string;
  outcome?: string;
  head_revision?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
};

type Job = {
  id: string;
  kind: string;
  status: string;
  attempts: number;
  max_attempts: number;
  created_at: string;
  finished_at?: string;
};

type Dependency = {
  id: string;
  ecosystem: string;
  name: string;
  version: string;
  purl?: string;
  scope: string;
  source_file?: string;
  direct: boolean;
};

type SBOM = {
  id: string;
  repository_id: string;
  format: string;
  spec_version: string;
  digest: string;
  size_bytes: number;
  created_at: string;
};

type LicenseFinding = {
  id: string;
  package: string;
  version: string;
  license?: string;
  status: string;
  provenance: string;
};

type RemediationItem = {
  id: string;
  finding_id?: string;
  engine: string;
  title: string;
  severity: string;
  path?: string;
  start_line?: number;
  status: string;
  detail?: string;
};

type VerificationProject = {
  path: string;
  runner: string;
  commands: string[];
  network?: boolean;
};

type VerificationConfig = {
  repository_id?: string;
  enabled: boolean;
  projects: VerificationProject[];
  updated_by?: string;
  updated_at?: string;
};

type VerificationRun = {
  id: string;
  repository_id: string;
  remediation_id?: string;
  scan_run_id?: string;
  trigger?: string;
  base_revision?: string;
  head_revision?: string;
  status: string;
  summary: string;
  result?: Record<string, unknown>;
  created_at: string;
};

type AdvisorySyncStats = {
  packages?: number;
  advisories?: number;
  upserted?: number;
  withdrawn?: number;
  duration_ms?: number;
  osv_db?: {
    enabled?: boolean;
    ecosystems?: string[];
    downloaded?: number;
    not_modified?: number;
    errors?: string[];
    reason?: string;
  };
};

type AdvisorySyncRun = {
  id: string;
  source: string;
  generation?: string;
  status: string;
  error?: string;
  stats?: AdvisorySyncStats;
  started_at: string;
  finished_at?: string;
};

type Remediation = {
  id: string;
  repository_id: string;
  repository_name: string;
  scan_run_id?: string;
  pull_request_number?: number;
  head_revision?: string;
  head_ref?: string;
  base_ref?: string;
  trigger: string;
  status: string;
  requested_by?: string;
  findings_count: number;
  fixed_count: number;
  manual_count: number;
  comment_url?: string;
  fix_pull_request_number?: number;
  fix_pull_request_url?: string;
  branch_name?: string;
  summary?: string;
  error?: string;
  created_at: string;
  requested_at?: string;
  started_at?: string;
  finished_at?: string;
  updated_at: string;
  items: RemediationItem[];
  verification?: VerificationRun;
};

type PullRequestReview = {
  id: string;
  repository_id: string;
  repository_name: string;
  number: number;
  title: string;
  html_url: string;
  author?: string;
  head_ref?: string;
  base_ref?: string;
  head_revision?: string;
  state: string;
  draft: boolean;
  comment_id?: number;
  comment_url?: string;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  informational_count: number;
  highest_severity?: string;
  actionable: boolean;
  remediation_id?: string;
  remediation_status?: string;
  fix_pull_request_number?: number;
  fix_pull_request_url?: string;
  last_scanned_at: string;
  created_at: string;
  updated_at: string;
};

type APIToken = {
  id: string;
  name: string;
  role: Role;
  repositories?: string[] | null;
  organization_id: string;
  created_at: string;
  last_used_at?: string;
  expires_at?: string;
  revoked_at?: string;
};

type CreatedToken = APIToken & { token: string };

type AuditEvent = {
  id: string;
  actor: string;
  action: string;
  target?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
};

type UserSummary = {
  id: string;
  username: string;
  display_name: string;
  email?: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at?: string;
};

type UserSession = {
  id: string;
  created_at: string;
  last_used_at?: string;
  expires_at: string;
  revoked_at?: string;
  current: boolean;
};

type AppSettings = {
  auth_mode: string;
  role: Role;
  oidc_configured: boolean;
  github_configured?: boolean;
  enforcement: boolean;
  block_severity: string;
  block_ai_sast: boolean;
  ai_configured: boolean;
  ai_source?: "none" | "environment" | "organization";
  ai_model?: string;
  ai_provider?: string;
  notifications_configured: boolean;
  check_name: string;
  ai_check_name: string;
  history_scan_depth?: number;
};

type ModelSettings = {
  provider: string;
  enabled: boolean;
  base_url: string;
  model: string;
  api_key_set: boolean;
  api_key_last4?: string;
  updated_by?: string;
  updated_at?: string;
};

type ReviewGuidance = {
  id?: string;
  repository_id?: string;
  review_focus: string;
  review_instructions: string;
  ignore_instructions: string;
  ignored_paths: string[];
  updated_by?: string;
  updated_at?: string;
};

type ReviewGuidanceResponse = {
  organization: ReviewGuidance;
  repository: ReviewGuidance;
  effective: ReviewGuidance;
};

type EcosystemAdapter = {
  id: string;
  name: string;
  kind: string;
  ecosystem?: string;
  priority?: string;
  status: string;
  support_level: number;
  capabilities: string[];
  languages?: string[];
  description?: string;
};

type EcosystemResponse = {
  adapters: EcosystemAdapter[];
  summary: Record<string, number>;
  levels: { level: number; name: string }[];
};

type DiscoveredManifest = {
  path: string;
  kind: string;
  ecosystem: string;
  package_manager: string;
  project: string;
};

type DiscoveredProject = {
  path: string;
  name: string;
  languages: string[];
  package_managers: string[];
  ecosystems: string[];
  frameworks: string[];
  manifests: DiscoveredManifest[];
  workspace: boolean;
};

type RepositoryDiscovery = {
  languages?: string[];
  package_managers?: string[];
  ecosystems?: string[];
  frameworks?: string[];
  build_systems?: string[];
  test_frameworks?: string[];
  manifests?: DiscoveredManifest[];
  projects?: DiscoveredProject[];
  workspaces?: string[];
  limitations?: string[];
};

type RepositoryProfileRecord = {
  id: string;
  repository_id: string;
  scan_run_id?: string;
  revision?: string;
  profile: RepositoryDiscovery;
  created_at: string;
};

type ProviderPreset = {
  id: string;
  label: string;
  short: string;
  color: string;
  baseUrl: string;
  protocol: "openai" | "anthropic";
  kind: "cloud" | "gateway" | "local" | "custom";
  keyRequired: boolean;
  hint: string;
  models: string[];
};

const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    id: "openai",
    label: "OpenAI",
    short: "OA",
    color: "#10a37f",
    baseUrl: "https://api.openai.com/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Uses the OpenAI Chat Completions API. Load models after entering your key.",
    models: ["gpt-5.4", "gpt-5.4-mini", "gpt-5.2", "gpt-4.1", "gpt-4.1-mini"],
  },
  {
    id: "anthropic",
    label: "Anthropic",
    short: "AN",
    color: "#d97757",
    baseUrl: "https://api.anthropic.com/v1",
    protocol: "anthropic",
    kind: "cloud",
    keyRequired: true,
    hint: "Uses the native Anthropic Messages API with x-api-key. Tool use and verification are supported.",
    models: ["claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"],
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    short: "OR",
    color: "#6366f1",
    baseUrl: "https://openrouter.ai/api/v1",
    protocol: "openai",
    kind: "gateway",
    keyRequired: true,
    hint: "One key for many upstream models. OpenRouter model IDs look like anthropic/claude-sonnet-4.5.",
    models: ["anthropic/claude-sonnet-4.5", "openai/gpt-5.4", "google/gemini-2.5-pro", "deepseek/deepseek-chat"],
  },
  {
    id: "ollama",
    label: "Ollama",
    short: "OL",
    color: "#e5e7eb",
    baseUrl: "http://host.docker.internal:11434/v1",
    protocol: "openai",
    kind: "local",
    keyRequired: false,
    hint: "Local runtime. From the worker container use host.docker.internal, not localhost. Make Ollama listen on 0.0.0.0.",
    models: ["qwen2.5-coder:7b", "llama3.2", "deepseek-r1:8b", "codellama:13b"],
  },
  {
    id: "opencode",
    label: "OpenCode Zen",
    short: "OC",
    color: "#f59e0b",
    baseUrl: "https://opencode.ai/zen/v1",
    protocol: "openai",
    kind: "gateway",
    keyRequired: true,
    hint: "OpenCode Zen through its OpenAI Chat Completions surface. Prefer chat-completions models; Responses- or Messages-only models need a different gateway.",
    models: ["deepseek-v4-flash", "glm-5", "kimi-k2.5", "minimax-m2.5", "qwen3-coder"],
  },
  {
    id: "opencode-go",
    label: "OpenCode Go",
    short: "GO",
    color: "#0ea5e9",
    baseUrl: "https://opencode.ai/inference/go/openai/v1",
    protocol: "openai",
    kind: "gateway",
    keyRequired: true,
    hint: "OpenCode Go subscription through its OpenAI Chat Completions endpoint. The stored OpenCode key is kept when switching from OpenCode Zen.",
    models: ["deepseek-v4.1-flash", "deepseek-v4-pro", "kimi-k3", "glm-5.3", "gpt-6-luna", "qwen3.8-flash"],
  },
  {
    id: "google",
    label: "Google Gemini",
    short: "GG",
    color: "#4285f4",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Uses Gemini's OpenAI-compatible endpoint.",
    models: ["gemini-2.5-pro", "gemini-2.5-flash"],
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    short: "DS",
    color: "#4d6bfe",
    baseUrl: "https://api.deepseek.com/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Direct DeepSeek API.",
    models: ["deepseek-chat", "deepseek-reasoner"],
  },
  {
    id: "groq",
    label: "Groq",
    short: "GQ",
    color: "#f55036",
    baseUrl: "https://api.groq.com/openai/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Low-latency hosted inference with an OpenAI-compatible API.",
    models: ["llama-3.3-70b-versatile", "qwen/qwen3-32b"],
  },
  {
    id: "mistral",
    label: "Mistral",
    short: "MI",
    color: "#ff7000",
    baseUrl: "https://api.mistral.ai/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Mistral's OpenAI-compatible chat API.",
    models: ["mistral-large-latest", "codestral-latest", "mistral-small-latest"],
  },
  {
    id: "xai",
    label: "xAI",
    short: "XA",
    color: "#ffffff",
    baseUrl: "https://api.x.ai/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "xAI Grok models through the OpenAI-compatible API.",
    models: ["grok-4", "grok-3", "grok-3-mini"],
  },
  {
    id: "together",
    label: "Together",
    short: "TO",
    color: "#0f6fff",
    baseUrl: "https://api.together.xyz/v1",
    protocol: "openai",
    kind: "cloud",
    keyRequired: true,
    hint: "Together AI's hosted open-model catalog.",
    models: [],
  },
  {
    id: "lmstudio",
    label: "LM Studio",
    short: "LM",
    color: "#8b5cf6",
    baseUrl: "http://host.docker.internal:1234/v1",
    protocol: "openai",
    kind: "local",
    keyRequired: false,
    hint: "Local OpenAI-compatible server. Use host.docker.internal from the worker container.",
    models: [],
  },
  {
    id: "vllm",
    label: "vLLM",
    short: "VL",
    color: "#10b981",
    baseUrl: "http://host.docker.internal:8000/v1",
    protocol: "openai",
    kind: "local",
    keyRequired: false,
    hint: "Self-hosted vLLM OpenAI-compatible server. Use host.docker.internal from the worker container.",
    models: [],
  },
  {
    id: "custom",
    label: "Custom",
    short: "CU",
    color: "#94a3b8",
    baseUrl: "",
    protocol: "openai",
    kind: "custom",
    keyRequired: false,
    hint: "Any OpenAI-compatible endpoint, including a corporate gateway or proxy.",
    models: [],
  },
];

type Page =
  | "overview"
  | "account"
  | "repositories"
  | "repository"
  | "graph"
  | "prs"
  | "findings"
  | "sast"
  | "guidance"
  | "sca"
  | "secrets"
  | "remediations"
  | "dependencies"
  | "ecosystems"
  | "sboms"
  | "licenses"
  | "scans"
  | "audit"
  | "users"
  | "tokens"
  | "settings";

type NavItem = { id: Page; label: string; icon: LucideIcon; admin?: boolean };
type NavGroup = { label: string; items: NavItem[] };

const TOKEN_KEY = "purplepanther_token";

const navGroups: NavGroup[] = [
  {
    label: "Workspace",
    items: [
      { id: "overview", label: "Overview", icon: LayoutDashboard },
      { id: "repositories", label: "Repositories", icon: FolderGit2 },
      { id: "graph", label: "Functionality graph", icon: Network },
      { id: "account", label: "Account", icon: UserRound },
    ],
  },
  {
    label: "Application Security",
    items: [
      { id: "prs", label: "PRs", icon: GitPullRequest },
      { id: "findings", label: "All findings", icon: ShieldAlert },
      { id: "sast", label: "AI SAST", icon: Bot },
      { id: "guidance", label: "Review guidance", icon: BookOpenText },
      { id: "sca", label: "SCA", icon: PackageSearch },
      { id: "secrets", label: "Secrets", icon: Lock },
      { id: "remediations", label: "Remediations", icon: Wrench },
    ],
  },
  {
    label: "Supply Chain",
    items: [
      { id: "dependencies", label: "Dependencies", icon: Boxes },
      { id: "ecosystems", label: "Ecosystems", icon: Layers },
      { id: "sboms", label: "SBOMs", icon: FileJson },
      { id: "licenses", label: "Licenses", icon: Scale },
    ],
  },
  {
    label: "Operations",
    items: [
      { id: "scans", label: "Scans & jobs", icon: Activity },
      { id: "audit", label: "Audit log", icon: ScrollText, admin: true },
    ],
  },
  {
    label: "Administration",
    items: [
      { id: "users", label: "Users", icon: Users, admin: true },
      { id: "tokens", label: "API tokens", icon: KeyRound, admin: true },
      { id: "settings", label: "Settings", icon: Settings },
    ],
  },
];

const pageMeta: Record<Page, { title: string; subtitle: string }> = {
  overview: { title: "Overview", subtitle: "Security posture, recent findings, and scan activity." },
  account: { title: "Account", subtitle: "Password, active sessions, and personal security." },
  repositories: { title: "Repositories", subtitle: "Repository-scoped configuration and access." },
  repository: { title: "Repository", subtitle: "Policy, findings, and scan history for one repository." },
  graph: { title: "Functionality graph", subtitle: "Explore repository functionality and see where vulnerabilities concentrate in 3D." },
  prs: { title: "Pull requests", subtitle: "Open pull requests with PurplePanther review comments." },
  findings: { title: "All findings", subtitle: "One triage queue across deterministic and AI analyzers." },
  sast: { title: "AI SAST", subtitle: "Advisory, evidence-backed security analysis." },
  guidance: { title: "Review guidance", subtitle: "Prompts, review focus, and false-positive exclusions for organization and repository scopes." },
  sca: { title: "Software composition analysis", subtitle: "Known vulnerable dependencies and fixed-version evidence." },
  secrets: { title: "Secrets", subtitle: "Detection-only findings with redacted evidence." },
  remediations: { title: "Remediations", subtitle: "Fix now requests, generated fix pull requests, and manual follow-up." },
  dependencies: { title: "Dependencies", subtitle: "Revision-scoped package inventory across ecosystems." },
  ecosystems: { title: "Ecosystems", subtitle: "Adapter registry, support levels, and remediation capabilities." },
  sboms: { title: "SBOM artifacts", subtitle: "CycloneDX and SPDX documents ready for download." },
  licenses: { title: "License policy", subtitle: "Allowed, denied, and missing license evidence." },
  scans: { title: "Scans & jobs", subtitle: "Queue health, scan history, and worker execution." },
  audit: { title: "Audit log", subtitle: "Immutable policy, access, and triage decisions." },
  users: { title: "Users", subtitle: "Add people, assign roles, reset passwords, and remove access." },
  tokens: { title: "API tokens", subtitle: "Create scoped machine credentials and revoke access." },
  settings: { title: "Settings", subtitle: "Authentication, enforcement, and AI model configuration." },
};

const hashPages = new Set<Page>([
  "overview", "account", "repositories", "graph", "prs", "findings", "sast", "guidance",
  "sca", "secrets", "remediations", "dependencies", "ecosystems", "sboms",
  "licenses", "scans", "audit", "users", "tokens", "settings",
]);

function pageFromHash(): Page {
  const value = window.location.hash.replace(/^#/, "").split("?")[0] as Page;
  return hashPages.has(value) ? value : "overview";
}

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function csrfCookie(): string {
  const match = document.cookie.match(/(?:^|;\s*)pp_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body) headers.set("Content-Type", "application/json");
  const method = (init?.method ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = csrfCookie();
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
  // Legacy sessionStorage bearer is no longer written by login; keep reading it
  // only so pre-existing API-token automation keeps working.
  const legacyToken = sessionStorage.getItem(TOKEN_KEY);
  if (legacyToken) headers.set("Authorization", `Bearer ${legacyToken}`);
  const response = await fetch(path, { credentials: "same-origin", ...init, headers });
  if (response.status === 401) {
    throw new ApiError(401, "Authentication required");
  }
  if (!response.ok) {
    let message = `${path} returned ${response.status}`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // Keep the status-based message.
    }
    throw new ApiError(response.status, message);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

function roleRank(role?: Role): number {
  if (role === "admin") return 3;
  if (role === "maintainer") return 2;
  if (role === "viewer") return 1;
  return 0;
}

function authLabel(value?: string): string {
  switch ((value ?? "").toLowerCase()) {
    case "user_session":
    case "cookie_session":
      return "Username & password session";
    case "development":
      return "Development session";
    case "token":
    case "api_token":
      return "API token";
    case "local":
      return "Username & password";
    default:
      return value ? value.replaceAll("_", " ") : "Unknown";
  }
}

function App() {
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [repositories, setRepositories] = useState<Repository[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scanRuns, setScanRuns] = useState<ScanRun[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [aiRuns, setAIRuns] = useState<AIRun[]>([]);
  const [dependencies, setDependencies] = useState<Dependency[]>([]);
  const [sboms, setSBOMs] = useState<SBOM[]>([]);
  const [licenses, setLicenses] = useState<LicenseFinding[]>([]);
  const [remediations, setRemediations] = useState<Remediation[]>([]);
  const [pullRequests, setPullRequests] = useState<PullRequestReview[]>([]);
  const [advisorySyncRuns, setAdvisorySyncRuns] = useState<AdvisorySyncRun[]>([]);
  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [sessions, setSessions] = useState<UserSession[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [page, setPage] = useState<Page>(() => pageFromHash());
  const [selectedRepository, setSelectedRepository] = useState<Repository | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<string | null>(null);
  const [findingsVersion, setFindingsVersion] = useState(0);
  const [authRequired, setAuthRequired] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [toast, setToast] = useState("");
  const [demoRunning, setDemoRunning] = useState(false);
  const [syncingGitHub, setSyncingGitHub] = useState(false);
  const [scanningRepository, setScanningRepository] = useState<string | null>(null);
  const [navOpen, setNavOpen] = useState(false);
  const toastTimer = useRef<number | null>(null);

  const canMaintain = roleRank(principal?.role) >= 2;
  const canAdmin = roleRank(principal?.role) >= 3;

  const notify = useCallback((message: string) => {
    setToast(message);
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => {
      toastTimer.current = null;
      setToast("");
    }, 3200);
  }, []);

  useEffect(() => {
    const onHashChange = () => setPage(pageFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => () => {
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
  }, []);

  const loadData = useCallback(async (me: Principal) => {
    const canMaintainNow = roleRank(me.role) >= 2;
    const canAdminNow = roleRank(me.role) >= 3;
    const [overviewData, repositoryData, findingData, scanData, dependencyData, sbomData, licenseData, remediationData, pullRequestData, settingsData, sessionData] =
      await Promise.all([
        api<Overview>("/api/v1/overview"),
        api<{ repositories: Repository[] }>("/api/v1/repositories"),
        api<{ findings: Finding[] }>("/api/v1/findings"),
        api<{ scan_runs: ScanRun[] }>("/api/v1/scan-runs"),
        api<{ dependencies: Dependency[] }>("/api/v1/dependencies"),
        api<{ sboms: SBOM[] }>("/api/v1/sboms"),
        api<{ licenses: LicenseFinding[] }>("/api/v1/licenses"),
        api<{ remediations: Remediation[] }>("/api/v1/remediations?limit=100"),
        api<{ pull_requests: PullRequestReview[] }>("/api/v1/pull-requests?state=open&limit=100"),
        api<AppSettings>("/api/v1/settings"),
        api<{ sessions: UserSession[] }>("/api/v1/auth/sessions"),
      ]);
    setOverview(overviewData);
    setRepositories(repositoryData.repositories ?? []);
    setFindings(findingData.findings ?? []);
    setScanRuns(scanData.scan_runs ?? []);
    setDependencies(dependencyData.dependencies ?? []);
    setSBOMs(sbomData.sboms ?? []);
    setLicenses(licenseData.licenses ?? []);
    setRemediations(remediationData.remediations ?? []);
    setPullRequests(pullRequestData.pull_requests ?? []);
    setSettings(settingsData);
    setSessions(sessionData.sessions ?? []);

    if (canMaintainNow) {
      const [jobsData, aiData, advisoryData] = await Promise.all([
        api<{ jobs: Job[] }>("/api/v1/jobs"),
        api<{ ai_runs: AIRun[] }>("/api/v1/ai-runs"),
        api<{ advisory_sync_runs: AdvisorySyncRun[] }>("/api/v1/advisory-sync?limit=25")
          .catch(() => ({ advisory_sync_runs: [] as AdvisorySyncRun[] })),
      ]);
      setJobs(jobsData.jobs ?? []);
      setAIRuns(aiData.ai_runs ?? []);
      setAdvisorySyncRuns(advisoryData.advisory_sync_runs ?? []);
    } else {
      setJobs([]);
      setAIRuns([]);
      setAdvisorySyncRuns([]);
    }
    if (canAdminNow) {
      const [tokenData, userData, auditData] = await Promise.all([
        api<{ tokens: APIToken[] }>("/api/v1/tokens"),
        api<{ users: UserSummary[] }>("/api/v1/users"),
        api<{ events: AuditEvent[] }>("/api/v1/audit-events"),
      ]);
      setTokens(tokenData.tokens ?? []);
      setUsers(userData.users ?? []);
      setAuditEvents(auditData.events ?? []);
    } else {
      setTokens([]);
      setUsers([]);
      setAuditEvents([]);
    }
  }, []);

  const bootstrap = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const me = await api<Principal>("/api/v1/auth/me");
      setPrincipal(me);
      await loadData(me);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        setAuthRequired(true);
      } else {
        setError(cause instanceof Error ? cause.message : "Unable to load PurplePanther");
      }
    } finally {
      setLoading(false);
    }
  }, [loadData]);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const refresh = useCallback(async () => {
    if (!principal) {
      void bootstrap();
      return;
    }
    setLoading(true);
    setError("");
    try {
      await loadData(principal);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to refresh");
    } finally {
      setLoading(false);
    }
  }, [bootstrap, loadData, principal]);

  const syncGitHub = useCallback(async () => {
    if (!canAdmin) return;
    setSyncingGitHub(true);
    setError("");
    try {
      const result = await api<{ installations: number; repositories: number; warnings?: string[] }>("/api/v1/integrations/github/sync", { method: "POST" });
      notify(`Synced ${result.installations} installation(s) and ${result.repositories} repositories`);
      await refresh();
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "GitHub sync failed");
    } finally {
      setSyncingGitHub(false);
    }
  }, [canAdmin, notify, refresh]);

  const loadRepositoryGraph = useCallback(
    (repositoryId: string) => api<RepositoryGraphRecord>(`/api/v1/repositories/${repositoryId}/graph`),
    [],
  );

  const requestRepositoryGraph = useCallback(async (repositoryId: string) => {
    await api(`/api/v1/repositories/${repositoryId}/graph`, { method: "POST" });
  }, []);

  const scanRepository = useCallback(async (repository: Repository, mode?: "in_depth", historyDepth?: number) => {
    if (!canMaintain) return;
    setScanningRepository(repository.id);
    setError("");
    try {
      const body: Record<string, unknown> = {};
      if (mode) body.mode = mode;
      if (historyDepth !== undefined && historyDepth > 0) body.history_depth = historyDepth;
      const result = await api<{ job_id: string; status: string }>(`/api/v1/repositories/${repository.id}/scan`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      notify(result.status === "already_queued" ? "A scan is already queued for this repository" : "Repository scan queued");
      await refresh();
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "Unable to start repository scan");
    } finally {
      setScanningRepository(null);
    }
  }, [canMaintain, notify, refresh]);

  const runDemo = useCallback(async () => {
    if (!canMaintain) return;
    setDemoRunning(true);
    setError("");
    try {
      await api<{ job_id: string }>("/api/v1/dev/demo-scan", { method: "POST" });
      notify("Demo scan enqueued");
      window.setTimeout(() => void refresh(), 1800);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to start demo scan");
    } finally {
      setDemoRunning(false);
    }
  }, [canMaintain, notify, refresh]);

  const signOut = async () => {
    try {
      await api("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // Local session cleanup still proceeds.
    }
    sessionStorage.removeItem(TOKEN_KEY);
    window.location.reload();
  };

  if (authRequired) {
    return (
      <AuthScreen
        onAuthenticated={() => {
          setAuthRequired(false);
          void bootstrap();
        }}
      />
    );
  }

  if (loading && !principal) {
    return <BootScreen />;
  }

  if (error && !principal) {
    return (
      <div className="center-screen">
        <div className="auth-card">
          <div className="brand">
            <span className="brand-mark">P</span>
            <div>
              <strong>PurplePanther</strong>
              <small>Unable to start</small>
            </div>
          </div>
          <p>{error}</p>
          <button type="button" className="button" onClick={() => void bootstrap()}>Retry</button>
        </div>
      </div>
    );
  }

  const availableGroups = navGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => !item.admin || canAdmin),
    }))
    .filter((group) => group.items.length > 0);

  const activeMeta = pageMeta[page];

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      {loading ? <div className="loading-bar" role="progressbar" aria-label="Refreshing console data" /> : null}
      <aside className={navOpen ? "sidebar nav-open" : "sidebar"}>
        <div className="brand">
          <span className="brand-mark">P</span>
          <div>
            <strong>PurplePanther</strong>
            <small>Application security</small>
          </div>
        </div>
        <button
          type="button"
          className="nav-toggle"
          aria-expanded={navOpen}
          aria-controls="primary-nav"
          onClick={() => setNavOpen((open) => !open)}
        >
          {navOpen ? "Close menu" : "Menu"}
        </button>

        <nav className="nav-groups" id="primary-nav" aria-label="Primary">
          {availableGroups.map((group) => (
            <div className="nav-group" key={group.label}>
              <span className="nav-label">{group.label}</span>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={item.id === page ? "nav-item active" : "nav-item"}
                    aria-current={item.id === page ? "page" : undefined}
                    onClick={() => {
                      setPage(item.id);
                      setNavOpen(false);
                      if (window.location.hash !== `#${item.id}`) {
                        window.location.hash = item.id;
                      }
                    }}
                  >
                    <Icon size={16} strokeWidth={1.8} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="identity">
            <span className="avatar">{(principal?.name || "?").slice(0, 1).toUpperCase()}</span>
            <div>
              <strong>{principal?.name}</strong>
              <small>
                {principal?.auth_type === "development"
                  ? "Development session"
                  : principal?.auth_type === "user_session" || principal?.auth_type === "cookie_session"
                    ? "User session"
                    : "API token session"}
              </small>
            </div>
          </div>
          <div className="role-row">
            <RoleBadge role={principal?.role ?? "viewer"} />
            <button type="button" className="icon-button" title="Sign out" aria-label="Sign out" onClick={() => void signOut()}>
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <main className="main" id="main-content">
        <header className="topbar">
          <div>
            <p className="eyebrow">PurplePanther</p>
            <h1>{activeMeta.title}</h1>
            <p className="subtitle">{activeMeta.subtitle}</p>
          </div>
          <div className="topbar-actions">
            {canMaintain && principal?.auth_type === "development" ? (
              <button type="button" className="button secondary" onClick={() => void runDemo()} disabled={demoRunning}>
                <Play size={15} />
                {demoRunning ? "Starting…" : "Run demo scan"}
              </button>
            ) : null}
            <button type="button" className="button" onClick={() => void refresh()} disabled={loading}>
              <RefreshCw size={15} className={loading ? "spin" : ""} />
              Refresh
            </button>
          </div>
        </header>

        {error ? (
          <div className="alert" role="alert">
            <AlertTriangle size={16} />
            <span>{error}</span>
            <button type="button" className="icon-button" aria-label="Dismiss error" onClick={() => setError("")}><X size={14} /></button>
          </div>
        ) : null}

        {page === "overview" ? (
          <OverviewPage
            overview={overview}
            findings={findings}
            scanRuns={scanRuns}
            canMaintain={canMaintain}
            onDemo={() => void runDemo()}
            onSelectFinding={setSelectedFinding}
            onOpenFindings={() => {
              setPage("findings");
              if (window.location.hash !== "#findings") window.location.hash = "findings";
            }}
          />
        ) : null}
        {page === "account" ? (
          <AccountPage
            principal={principal}
            sessions={sessions}
            onChanged={() => void refresh()}
            onSignOut={() => void signOut()}
            notify={notify}
          />
        ) : null}
        {page === "repositories" ? (
          <RepositoriesPage
            repositories={repositories}
            canAdmin={canAdmin}
            canMaintain={canMaintain}
            githubConfigured={!!settings?.github_configured}
            syncing={syncingGitHub}
            scanningId={scanningRepository}
            onSync={() => void syncGitHub()}
            onScan={(repository) => void scanRepository(repository)}
            onSelect={(repository) => {
              setSelectedRepository(repository);
              setPage("repository");
            }}
          />
        ) : null}
        {page === "repository" && selectedRepository ? (
          <RepositoryDetailPage
            repository={selectedRepository}
            findings={findings.filter((finding) => finding.repository_id === selectedRepository.id)}
            scanRuns={scanRuns.filter((run) => run.repository_id === selectedRepository.id)}
            canAdmin={canAdmin}
            canMaintain={canMaintain}
            githubConfigured={!!settings?.github_configured}
            scanning={scanningRepository === selectedRepository.id}
            onScan={(historyDepth) => void scanRepository(selectedRepository, undefined, historyDepth)}
            onInDepthScan={(historyDepth) => void scanRepository(selectedRepository, "in_depth", historyDepth)}
            defaultHistoryDepth={settings?.history_scan_depth ?? 0}
            onOpenGraph={() => {
              setSelectedRepository(selectedRepository);
              setPage("graph");
              if (window.location.hash !== `#graph?repo=${selectedRepository.id}`) {
                window.location.hash = `graph?repo=${selectedRepository.id}`;
              }
            }}
            onBack={() => setPage("repositories")}
            onSelectFinding={setSelectedFinding}
            onChanged={() => void refresh()}
            notify={notify}
          />
        ) : null}
        {page === "graph" ? (
          <Suspense
            fallback={
              <div className="page-stack">
                <section className="panel" aria-busy="true">
                  <div className="skeleton-block" />
                </section>
              </div>
            }
          >
            <FunctionalityGraph
              repositories={repositories}
              initialRepositoryId={selectedRepository?.id}
              findings={findings}
              refreshKey={scanRuns.length}
              canRequestGraph={canMaintain}
              loadGraph={loadRepositoryGraph}
              onRequestGraph={requestRepositoryGraph}
              onRefresh={() => void refresh()}
              onRepositoryChange={(repo) => {
                const match = repositories.find((item) => item.id === repo.id);
                if (match) setSelectedRepository(match);
              }}
              onSelectFinding={setSelectedFinding}
            />
          </Suspense>
        ) : null}
        {page === "prs" ? <PullRequestsPage pullRequests={pullRequests} /> : null}
        {page === "findings" ? (
          <FindingsPage
            title="All findings"
            description="Deterministic and AI findings share one queue; evidence and enforcement stay distinct."
            onSelect={setSelectedFinding}
            canTriage={canMaintain}
            onChanged={() => void refresh()}
            notify={notify}
            refreshToken={findingsVersion}
          />
        ) : null}
        {page === "sast" ? (
          <FindingsPage
            title="AI SAST"
            description="Advisory findings with confidence, anchors, and model provenance."
            engine="ai_sast"
            onSelect={setSelectedFinding}
            canTriage={canMaintain}
            onChanged={() => void refresh()}
            notify={notify}
            refreshToken={findingsVersion}
          />
        ) : null}
        {page === "guidance" ? (
          <GuidancePage
            repositories={repositories}
            canMaintain={canMaintain}
            canAdmin={canAdmin}
            notify={notify}
          />
        ) : null}
        {page === "sca" ? (
          <FindingsPage
            title="Software composition analysis"
            description="Known vulnerable dependencies and advisory-backed fixed versions."
            engine="sca"
            onSelect={setSelectedFinding}
            canTriage={canMaintain}
            onChanged={() => void refresh()}
            notify={notify}
            refreshToken={findingsVersion}
          />
        ) : null}
        {page === "secrets" ? (
          <FindingsPage
            title="Secrets"
            description="Detection-only findings. Raw secret values never enter durable storage."
            engine="betterleaks"
            onSelect={setSelectedFinding}
            canTriage={canMaintain}
            onChanged={() => void refresh()}
            notify={notify}
            refreshToken={findingsVersion}
          />
        ) : null}
        {page === "remediations" ? (
          <RemediationsPage
            remediations={remediations}
            canMaintain={canMaintain}
            onChanged={() => void refresh()}
            notify={notify}
          />
        ) : null}
        {page === "dependencies" ? <DependenciesPage dependencies={dependencies} /> : null}
        {page === "ecosystems" ? <EcosystemsPage /> : null}
        {page === "sboms" ? <SBOMsPage sboms={sboms} repositories={repositories} /> : null}
        {page === "licenses" ? <LicensesPage licenses={licenses} /> : null}
        {page === "scans" ? <ScansPage scanRuns={scanRuns} jobs={jobs} aiRuns={aiRuns} advisorySyncRuns={advisorySyncRuns} canMaintain={canMaintain} /> : null}
        {page === "audit" ? <AuditPage events={auditEvents} /> : null}
        {page === "users" ? (
          <UsersPage
            users={users}
            principal={principal}
            canAdmin={canAdmin}
            onChanged={() => void refresh()}
            notify={notify}
          />
        ) : null}
        {page === "tokens" ? (
          <TokensPage
            tokens={tokens}
            repositories={repositories}
            canAdmin={canAdmin}
            onChanged={() => void refresh()}
            notify={notify}
          />
        ) : null}
        {page === "settings" ? (
          <SettingsPage
            settings={settings}
            principal={principal}
            canAdmin={canAdmin}
            onChanged={() => void refresh()}
            notify={notify}
          />
        ) : null}
      </main>

      {selectedFinding ? (
        <FindingDrawer
          id={selectedFinding}
          repositories={repositories}
          canTriage={canMaintain}
          onClose={() => setSelectedFinding(null)}
          onChanged={() => {
            void refresh();
            setFindingsVersion((value) => value + 1);
          }}
          notify={notify}
        />
      ) : null}

      <div className="toast-region" role="status" aria-live="polite" aria-atomic="true">
        {toast ? (
          <div className="toast">
            <CheckCircle2 size={16} />
            <span>{toast}</span>
          </div>
        ) : null}
      </div>
    </div>
  );
}

function BootScreen() {
  return (
    <div className="center-screen">
      <div className="boot" role="status" aria-live="polite">
        <span className="brand-mark">P</span>
        <div>
          <strong>PurplePanther</strong>
          <small>Loading workspace…</small>
        </div>
      </div>
    </div>
  );
}

function AuthScreen({ onAuthenticated }: { onAuthenticated: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      await api("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      onAuthenticated();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign in");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="center-screen">
      <form className="auth-card" onSubmit={(event) => void submit(event)}>
        <div className="brand">
          <span className="brand-mark">P</span>
          <div>
            <strong>PurplePanther</strong>
            <small>Secure workspace access</small>
          </div>
        </div>
        <div>
          <h1 className="auth-title">Sign in</h1>
          <p>Use your PurplePanther account.</p>
        </div>

        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}

        <label>
          Username
          <input
            name="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            placeholder="admin"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            autoFocus
          />
        </label>
        <label>
          Password
          <input
            name="password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="••••••••••"
            autoComplete="current-password"
            required
          />
        </label>

        <button className="button" type="submit" disabled={loading || !username.trim() || !password}>
          <Lock size={15} />
          {loading ? "Signing in…" : "Sign in"}
        </button>
        <p className="fineprint">
          API tokens are for CLI and automation clients. They are managed under Administration → API tokens.
        </p>
      </form>
    </div>
  );
}

function OverviewPage({
  overview,
  findings,
  scanRuns,
  canMaintain,
  onDemo,
  onSelectFinding,
  onOpenFindings,
}: {
  overview: Overview | null;
  findings: Finding[];
  scanRuns: ScanRun[];
  canMaintain: boolean;
  onDemo: () => void;
  onSelectFinding: (id: string) => void;
  onOpenFindings: () => void;
}) {
  const severityCounts: Record<string, number> = {
    critical: overview?.critical ?? 0,
    high: overview?.high ?? 0,
    medium: overview?.medium ?? 0,
    low: overview?.low ?? 0,
    unknown: overview?.unknown ?? 0,
  };
  const severityTotal = Object.values(severityCounts).reduce((sum, count) => sum + count, 0);
  const recentFindings = findings.slice(0, 7);
  const recentScans = scanRuns.slice(0, 7);
  const recentFindingSearch = useTableFilter(recentFindings, (finding) =>
    searchableText(finding.title, finding.engine, finding.severity, finding.status, finding.cwe, location(finding)),
  );
  const recentScanSearch = useTableFilter(recentScans, (run) =>
    searchableText(run.kind, run.status, run.outcome, run.head_revision, duration(run.started_at, run.finished_at)),
  );

  return (
    <div className="page-stack">
      <section className="metrics">
        <MetricCard icon={FolderGit2} label="Repositories" value={overview?.repositories ?? 0} tone="violet" />
        <MetricCard icon={ShieldAlert} label="All findings" value={overview?.findings ?? 0} tone="rose" />
        <MetricCard icon={ShieldCheck} label="Open findings" value={overview?.open_findings ?? 0} tone="cyan" />
        <MetricCard icon={Activity} label="Queued jobs" value={overview?.open_jobs ?? 0} tone="amber" />
      </section>

      {findings.length === 0 ? (
        <EmptyPanel
          icon={Play}
          title="Start the walkthrough"
          body="The seeded demo repository contains a SQL injection, a secret canary, vulnerable dependencies, and a denied license."
          action={canMaintain ? <button type="button" className="button" onClick={onDemo}><Play size={15} /> Run demo scan</button> : null}
        />
      ) : null}

      <div className="two-column">
        <section className="panel">
          <PanelHeading
            title="Latest findings"
            subtitle="Select a finding to inspect evidence and triage."
            action={findings.length > 0 ? (
              <button type="button" className="text-button" onClick={onOpenFindings}>
                View all <ChevronRight size={14} />
              </button>
            ) : undefined}
          />
          <TableFilter
            label="Filter recent findings"
            name="overview_findings_filter"
            query={recentFindingSearch.query}
            onQueryChange={recentFindingSearch.setQuery}
            total={recentFindings.length}
            filtered={recentFindingSearch.filtered.length}
            onClear={recentFindingSearch.clearQuery}
          />
          {recentFindingSearch.filtered.length === 0 ? (
            <TableEmptyState onClear={recentFindingSearch.clearQuery} body="Clear the search to see recent findings." />
          ) : (
            <FindingsTable findings={recentFindingSearch.filtered} onSelect={onSelectFinding} compact />
          )}
        </section>

        <section className="panel">
          <PanelHeading title="Scan activity" subtitle="Recent worker executions." />
          <TableFilter
            label="Filter recent scans"
            name="overview_scans_filter"
            query={recentScanSearch.query}
            onQueryChange={recentScanSearch.setQuery}
            total={recentScans.length}
            filtered={recentScanSearch.filtered.length}
            onClear={recentScanSearch.clearQuery}
          />
          {recentScanSearch.filtered.length === 0 ? (
            <TableEmptyState onClear={recentScanSearch.clearQuery} body="Clear the search to see recent scans." />
          ) : (
            <ScanTable scanRuns={recentScanSearch.filtered} compact />
          )}
        </section>
      </div>

      <section className="panel">
        <PanelHeading
          title="Severity posture"
          subtitle="Current open finding distribution."
          action={<span className="count-pill">Last 7 days: {plural(overview?.scans_7d ?? 0, "scan")} · {plural(overview?.findings_7d ?? 0, "new finding")}</span>}
        />
        <div className="severity-grid">
          {(["critical", "high", "medium", "low", "unknown"] as const).map((severity) => {
            const count = severityCounts[severity];
            const share = severityTotal > 0 ? Math.round((count / severityTotal) * 100) : 0;
            return (
              <div className="severity-tile" key={severity}>
                <SeverityBadge value={severity} />
                <strong>{count}</strong>
                <span>{share}% of open</span>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}

function sessionStatus(session: UserSession): "active" | "expired" | "revoked" {
  if (session.revoked_at) return "revoked";
  if (new Date(session.expires_at).getTime() <= Date.now()) return "expired";
  return "active";
}

function AccountPage({
  principal,
  sessions,
  onChanged,
  onSignOut,
  notify,
}: {
  principal: Principal | null;
  sessions: UserSession[];
  onChanged: () => void;
  onSignOut: () => void;
  notify: (message: string) => void;
}) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState("");
  const [sessionError, setSessionError] = useState("");
  const [saving, setSaving] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [sessionState, setSessionState] = useState("all");
  const sessionSearch = useTableFilter(sessions, (session) =>
    searchableText(
      session.id,
      sessionStatus(session),
      session.current ? "current" : "other",
      formatDate(session.created_at),
      session.last_used_at ? formatDate(session.last_used_at) : "",
      formatDate(session.expires_at),
    ),
  );
  const visibleSessions = useMemo(
    () => sessionState === "all"
      ? sessionSearch.filtered
      : sessionSearch.filtered.filter((session) => sessionStatus(session) === sessionState),
    [sessionSearch.filtered, sessionState],
  );
  const activeSessions = sessions.filter((session) => sessionStatus(session) === "active");
  const currentSession = sessions.find((session) => session.current) ?? null;
  const otherActiveSessions = activeSessions.filter((session) => !session.current);
  const clearSessionFilters = () => {
    sessionSearch.clearQuery();
    setSessionState("all");
  };

  const changePassword = async () => {
    setSaving(true);
    setError("");
    try {
      await api("/api/v1/auth/password", {
        method: "POST",
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      setCurrentPassword("");
      setNewPassword("");
      notify("Password changed; other sessions revoked");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to change password");
    } finally {
      setSaving(false);
    }
  };

  const revoke = async (session: UserSession) => {
    if (!window.confirm(session.current ? "Sign out of this session?" : "Revoke this session?")) return;
    setSessionError("");
    try {
      await api(`/api/v1/auth/sessions/${session.id}`, { method: "DELETE" });
      if (session.current) {
        onSignOut();
        return;
      }
      notify("Session revoked");
      onChanged();
    } catch (cause) {
      setSessionError(cause instanceof Error ? cause.message : "Unable to revoke session");
    }
  };

  const signOutOtherSessions = async () => {
    if (otherActiveSessions.length === 0) return;
    if (!window.confirm(`Sign out ${plural(otherActiveSessions.length, "other active session")}?`)) return;
    setRevoking(true);
    setSessionError("");
    try {
      const results = await Promise.allSettled(
        otherActiveSessions.map((session) => api(`/api/v1/auth/sessions/${session.id}`, { method: "DELETE" })),
      );
      const failed = results.filter((result) => result.status === "rejected").length;
      if (failed > 0) throw new Error(`${failed} of ${otherActiveSessions.length} sessions could not be revoked`);
      notify(otherActiveSessions.length === 1 ? "Other session signed out" : "Other sessions signed out");
      onChanged();
    } catch (cause) {
      setSessionError(cause instanceof Error ? cause.message : "Unable to sign out other sessions");
    } finally {
      setRevoking(false);
    }
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading title="Profile" subtitle="Your current workspace identity." />
        <div className="detail-grid">
          <Detail label="Name" value={principal?.name ?? "Unknown"} />
          <Detail label="Username" value={principal?.username ?? "—"} mono />
          <Detail label="Role" value={principal?.role ?? "viewer"} />
          <Detail label="Authentication" value={authLabel(principal?.auth_type)} />
        </div>
      </section>

      <section className="panel">
        <PanelHeading title="Change password" subtitle="Changing your password revokes all other browser sessions." />
        <div className="form-grid">
          <label>
            Current password
            <input name="current_password" type="password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} autoComplete="current-password" />
          </label>
          <label>
            New password
            <input name="new_password" type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} autoComplete="new-password" placeholder="At least 10 characters" />
          </label>
        </div>
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        <div className="form-actions">
          <button type="button" className="button" onClick={() => void changePassword()} disabled={saving || !currentPassword || newPassword.length < 10}>
            <Lock size={15} />
            {saving ? "Updating…" : "Update password"}
          </button>
        </div>
      </section>

      <section className="panel">
        <PanelHeading
          title="Active sessions"
          subtitle="Your current browser session. Other sessions stay collapsed until you need them."
          action={<span className="count-pill">{otherActiveSessions.length > 0 ? `${otherActiveSessions.length} other active` : "Only this browser"}</span>}
        />
        {sessionError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {sessionError}</div> : null}
        <div className="session-current">
          <div className="badge-row">
            <span className="chip chip-success">Current session</span>
            {currentSession ? <span className="mono subtle">{currentSession.id.slice(0, 10)}</span> : null}
          </div>
          {currentSession ? (
            <div className="detail-grid">
              <Detail label="Signed in" value={formatDate(currentSession.created_at)} />
              <Detail label="Last used" value={currentSession.last_used_at ? formatDate(currentSession.last_used_at) : "—"} />
              <Detail label="Expires" value={formatDate(currentSession.expires_at)} />
              <Detail label="Other active sessions" value={String(otherActiveSessions.length)} />
            </div>
          ) : (
            <p className="subtle">Current session details are unavailable for this authentication mode.</p>
          )}
        </div>
        {otherActiveSessions.length > 0 ? (
          <div className="session-other">
            <div>
              <strong>{plural(otherActiveSessions.length, "other active session")}</strong>
              <p className="subtle">Sign out sessions you do not recognize, or expand the history to revoke them individually.</p>
            </div>
            <button type="button" className="button secondary compact-button" onClick={() => void signOutOtherSessions()} disabled={revoking}>
              {revoking ? "Signing out…" : "Sign out other sessions"}
            </button>
          </div>
        ) : (
          <div className="readonly-banner"><CheckCircle2 size={15} /> No other active sessions.</div>
        )}
        <details className="session-history">
          <summary>Session history ({sessions.length})</summary>
          <div className="session-history-body">
            <TableFilter
              label="Filter sessions"
              name="session_filter"
              query={sessionSearch.query}
              onQueryChange={sessionSearch.setQuery}
              total={sessions.length}
              filtered={visibleSessions.length}
              onClear={clearSessionFilters}
            >
              <select name="session_status" value={sessionState} onChange={(event) => setSessionState(event.target.value)} aria-label="Session status">
                <option value="all">All statuses</option>
                <option value="active">Active</option>
                <option value="expired">Expired</option>
                <option value="revoked">Revoked</option>
              </select>
            </TableFilter>
            {visibleSessions.length === 0 ? (
              <TableEmptyState onClear={clearSessionFilters} body="Clear the session filters to see the full history." />
            ) : (
              <div className="table-wrap">
                <table className="table compact">
                  <thead><tr><th>Session</th><th>Created</th><th>Last used</th><th>Expires</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {visibleSessions.map((session) => {
                      const state = sessionStatus(session);
                      return (
                        <tr key={session.id}>
                          <td className="mono">
                            {session.id.slice(0, 10)}
                            {session.current ? <span className="chip chip-success" style={{ marginLeft: 8 }}>Current</span> : null}
                          </td>
                          <td className="subtle date-cell">{formatDate(session.created_at)}</td>
                          <td className="subtle date-cell">{session.last_used_at ? formatDate(session.last_used_at) : "—"}</td>
                          <td className="subtle date-cell">{formatDate(session.expires_at)}</td>
                          <td>
                            {state === "revoked"
                              ? <span className="chip chip-muted">Revoked</span>
                              : state === "expired"
                                ? <span className="chip chip-warn">Expired</span>
                                : <span className="chip chip-success">Active</span>}
                          </td>
                          <td>
                            {state === "active" ? (
                              <button type="button" className="icon-button danger" title="Revoke session" aria-label={`Revoke session ${session.id.slice(0, 10)}`} onClick={() => void revoke(session)}>
                                <Trash2 size={15} />
                              </button>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </details>
      </section>
    </div>
  );
}

function RepositoryDetailPage({
  repository,
  findings,
  scanRuns,
  canAdmin,
  canMaintain,
  githubConfigured,
  scanning,
  onScan,
  onInDepthScan,
  onOpenGraph,
  onBack,
  onSelectFinding,
  onChanged,
  notify,
  defaultHistoryDepth,
}: {
  repository: Repository;
  findings: Finding[];
  scanRuns: ScanRun[];
  canAdmin: boolean;
  canMaintain: boolean;
  githubConfigured: boolean;
  scanning: boolean;
  onScan: (historyDepth?: number) => void;
  onInDepthScan: (historyDepth?: number) => void;
  onOpenGraph: () => void;
  onBack: () => void;
  onSelectFinding: (id: string) => void;
  onChanged: () => void;
  notify: (message: string) => void;
  defaultHistoryDepth: number;
}) {
  const [detail, setDetail] = useState<RepositoryDetail | null>(null);
  const [settings, setSettings] = useState<RepositorySettings | null>(null);
  const [profile, setProfile] = useState<RepositoryProfileRecord | null>(null);
  const [verification, setVerification] = useState<VerificationConfig | null>(null);
  const [verificationRuns, setVerificationRuns] = useState<VerificationRun[]>([]);
  const [verificationError, setVerificationError] = useState("");
  const [savingVerification, setSavingVerification] = useState(false);
  const [denied, setDenied] = useState("");
  const [historyDepth, setHistoryDepth] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [findingSeverity, setFindingSeverity] = useState("all");
  const [findingStatus, setFindingStatus] = useState("all");
  const findingSearch = useTableFilter(findings, (finding) =>
    searchableText(finding.title, finding.engine, finding.severity, finding.status, finding.cwe, location(finding), finding.path),
  );
  const filteredFindings = useMemo(
    () => findingSearch.filtered.filter((finding) => {
      if (findingSeverity !== "all" && finding.severity !== findingSeverity) return false;
      if (findingStatus !== "all" && finding.status !== findingStatus) return false;
      return true;
    }),
    [findingSearch.filtered, findingSeverity, findingStatus],
  );
  const findingSeverities = useMemo(() => Array.from(new Set(findings.map((finding) => finding.severity))).sort(), [findings]);
  const findingStatuses = useMemo(() => Array.from(new Set(findings.map((finding) => finding.status))).sort(), [findings]);
  const clearFindingFilters = () => {
    findingSearch.clearQuery();
    setFindingSeverity("all");
    setFindingStatus("all");
  };

  const parsedHistoryDepth = historyDepth.trim() === "" ? undefined : Number(historyDepth);
  const historyDepthValid = parsedHistoryDepth === undefined
    || (Number.isInteger(parsedHistoryDepth) && parsedHistoryDepth >= 0 && parsedHistoryDepth <= 5000);
  const requestedHistoryDepth = parsedHistoryDepth !== undefined && parsedHistoryDepth > 0 ? parsedHistoryDepth : undefined;

  useEffect(() => {
    let active = true;
    Promise.all([
      api<RepositoryDetail>(`/api/v1/repositories/${repository.id}`),
      api<RepositorySettings>(`/api/v1/repositories/${repository.id}/settings`),
      api<RepositoryProfileRecord>(`/api/v1/repositories/${repository.id}/profile`).catch(() => null),
      api<VerificationConfig>(`/api/v1/repositories/${repository.id}/verification`).catch(() => null),
      api<{ verification_runs: VerificationRun[] }>(`/api/v1/repositories/${repository.id}/verification/runs?limit=25`).catch(() => ({ verification_runs: [] })),
    ])
      .then(([detailData, settingsData, profileData, verificationData, verificationRunsData]) => {
        if (!active) return;
        setDetail(detailData);
        setSettings(settingsData);
        setProfile(profileData);
        setVerification(verificationData);
        setVerificationRuns(verificationRunsData.verification_runs ?? []);
        setDenied(settingsData.denied_licenses.join(", "));
      })
      .catch((cause) => {
        if (active) setError(cause instanceof Error ? cause.message : "Unable to load repository");
      });
    return () => {
      active = false;
    };
  }, [repository.id]);

  const saveSettings = async () => {
    if (!settings) return;
    setSaving(true);
    setError("");
    try {
      const updated = await api<RepositorySettings>(`/api/v1/repositories/${repository.id}/settings`, {
        method: "PUT",
        body: JSON.stringify({
          enforcement: settings.enforcement,
          severity_threshold: settings.severity_threshold,
          denied_licenses: denied.split(",").map((value) => value.trim()).filter(Boolean),
        }),
      });
      setSettings(updated);
      setDenied(updated.denied_licenses.join(", "));
      notify("Repository policy saved");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save repository policy");
    } finally {
      setSaving(false);
    }
  };

  const updateVerificationProject = (index: number, patch: Partial<VerificationProject>) => {
    setVerification((current) => current ? {
      ...current,
      projects: current.projects.map((project, itemIndex) => itemIndex === index ? { ...project, ...patch } : project),
    } : current);
  };

  const saveVerification = async () => {
    if (!verification) return;
    setSavingVerification(true);
    setVerificationError("");
    try {
      const projects = verification.projects.map((project) => ({
        ...project,
        commands: project.commands.map((command) => command.trim()).filter(Boolean),
      }));
      const updated = await api<VerificationConfig>(`/api/v1/repositories/${repository.id}/verification`, {
        method: "PUT",
        body: JSON.stringify({ enabled: verification.enabled, projects }),
      });
      setVerification(updated);
      notify("Verification runner settings saved");
      onChanged();
    } catch (cause) {
      setVerificationError(cause instanceof Error ? cause.message : "Unable to save verification settings");
    } finally {
      setSavingVerification(false);
    }
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <div className="repo-detail-head">
          <button type="button" className="text-button" onClick={onBack}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} aria-hidden="true" /> Back to repositories</button>
          <div className="repo-detail-title">
            <span className="repo-icon"><FolderGit2 size={19} /></span>
            <div>
              <h2>{repository.full_name}</h2>
              <p>{repository.private ? "Private" : "Public"} · default branch {repository.default_branch} · {repository.id.slice(0, 8)}</p>
            </div>
          </div>
          <div className="repo-detail-actions">
            <button type="button" className="button secondary" onClick={onOpenGraph}>
              <Network size={14} />
              Functionality graph
            </button>
            {canMaintain ? (
              <>
                <label
                  className="repo-history-control"
                  title={`Optional Git history scan depth (0-5000). Leave empty or 0 to use the server default${defaultHistoryDepth > 0 ? ` (${defaultHistoryDepth})` : " (disabled)"}.`}
                >
                  <span>History depth</span>
                  <input
                    name="history_depth"
                    type="number"
                    min={0}
                    max={5000}
                    step={1}
                    value={historyDepth}
                    onChange={(event) => setHistoryDepth(event.target.value)}
                    placeholder={defaultHistoryDepth > 0 ? String(defaultHistoryDepth) : "Off"}
                    aria-label="Git history scan depth"
                    aria-invalid={!historyDepthValid}
                    autoComplete="off"
                    inputMode="numeric"
                  />
                </label>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => onInDepthScan(requestedHistoryDepth)}
                  disabled={scanning || !githubConfigured || repository.archived || !historyDepthValid}
                  title="Deeper repository-only AI SAST scan with larger context and more verification steps"
                >
                  <Bot size={14} />
                  {scanning ? "Queuing…" : "In-depth scan"}
                </button>
                <button
                  type="button"
                  className="button"
                  onClick={() => onScan(requestedHistoryDepth)}
                  disabled={scanning || !githubConfigured || repository.archived || !historyDepthValid}
                >
                  <Play size={14} />
                  {scanning ? "Queuing…" : "Scan repository"}
                </button>
                {!historyDepthValid ? <span className="field-warning">History depth must be 0–5000</span> : null}
              </>
            ) : null}
          </div>
        </div>
        <div className="metrics compact-metrics">
          <MetricCard icon={ShieldAlert} label="Findings" value={detail?.findings ?? findings.length} tone="rose" />
          <MetricCard icon={Activity} label="Scans" value={detail?.scans ?? scanRuns.length} tone="amber" />
          <MetricCard icon={FileJson} label="SBOMs" value={detail?.sboms ?? 0} tone="cyan" />
          <MetricCard icon={Lock} label="Enforcement" value={settings ? (settings.enforcement ? "On" : "Off") : "—"} tone="violet" />
        </div>
      </section>

      <section className="panel">
        <PanelHeading title="Repository policy" subtitle="Organization PR blocking policy applies by default. Enable the override below to use a different threshold for this repository." />
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        {settings ? (
          <>
            <label className="checkbox-row policy-checkbox">
              <input
                type="checkbox"
                name="enforcement"
                checked={settings.enforcement}
                disabled={!canAdmin}
                onChange={(event) => setSettings({ ...settings, enforcement: event.target.checked })}
              />
              Override organization blocking threshold for this repository
            </label>
            <div className="form-grid policy-fields">
              <label>
                Repository blocking threshold
                <select
                  name="severity_threshold"
                  value={settings.severity_threshold}
                  disabled={!canAdmin}
                  onChange={(event) => setSettings({ ...settings, severity_threshold: event.target.value })}
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>
              <label>
                Denied licenses
                <input
                  name="denied_licenses"
                  value={denied}
                  disabled={!canAdmin}
                  onChange={(event) => setDenied(event.target.value)}
                  placeholder="AGPL-3.0-only, GPL-3.0-only"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
            </div>
            <p className="subtle">When the override is off, this repository inherits the organization blocking policy configured in Settings. Denied licenses apply to this repository's license policy.</p>
            {canAdmin ? (
              <div className="form-actions">
                <button type="button" className="button" onClick={() => void saveSettings()} disabled={saving}>
                  <CheckCircle2 size={15} />
                  {saving ? "Saving…" : "Save policy"}
                </button>
              </div>
            ) : (
              <div className="readonly-banner"><Eye size={15} /> Only administrators can change repository policy.</div>
            )}
          </>
        ) : <div className="skeleton-block" />}
      </section>

      <section className="panel">
        <PanelHeading
          title="Verification runner"
          subtitle="PurplePanther runs trusted baseline and candidate commands in ephemeral containers before opening a fix pull request."
        />
        {verificationError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {verificationError}</div> : null}
        {verification ? (
          canAdmin ? (
            <>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  name="verification_enabled"
                  checked={verification.enabled}
                  onChange={(event) => setVerification({ ...verification, enabled: event.target.checked })}
                />
                Require verification before Fix now opens a pull request
              </label>
              <div className="verification-list">
                {verification.projects.map((project, index) => (
                  <div className="verification-project" key={index}>
                    <div className="form-grid">
                      <label>
                        Project path
                        <input
                          name={`verification_project_${index}_path`}
                          value={project.path}
                          placeholder=". or apps/web"
                          autoComplete="off"
                          spellCheck={false}
                          onChange={(event) => updateVerificationProject(index, { path: event.target.value })}
                        />
                      </label>
                      <label>
                        Runner
                        <select
                          name={`verification_project_${index}_runner`}
                          value={project.runner}
                          onChange={(event) => updateVerificationProject(index, { runner: event.target.value })}
                        >
                          <option value="python">Python</option>
                          <option value="node">Node.js</option>
                          <option value="go">Go</option>
                          <option value="rust">Rust</option>
                        </select>
                      </label>
                    </div>
                    <label>
                      Commands — one per line
                      <textarea
                        name={`verification_project_${index}_commands`}
                        value={project.commands.join("\n")}
                        placeholder="python -m pytest -q"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => updateVerificationProject(index, { commands: event.target.value.split("\n") })}
                      />
                    </label>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        name={`verification_project_${index}_network`}
                        checked={!!project.network}
                        onChange={(event) => updateVerificationProject(index, { network: event.target.checked })}
                      />
                      Allow network access for dependency install/tests (reduces container isolation)
                    </label>
                    <button
                      type="button"
                      className="text-button"
                      onClick={() => setVerification({ ...verification, projects: verification.projects.filter((_, itemIndex) => itemIndex !== index) })}
                    >
                      Remove project
                    </button>
                  </div>
                ))}
              </div>
              <div className="form-actions">
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setVerification({ ...verification, projects: [...verification.projects, { path: ".", runner: "python", commands: [], network: false }] })}
                >
                  Add project
                </button>
                <button type="button" className="button" onClick={() => void saveVerification()} disabled={savingVerification}>
                  <CheckCircle2 size={15} />
                  {savingVerification ? "Saving…" : "Save verification"}
                </button>
              </div>
              <p className="subtle">
                Baseline commands run on the original PR revision; candidate commands run after fixes. Failures block the fix PR.
                Commands execute inside temporary non-root, read-only containers with network disabled unless enabled above.
              </p>
            </>
          ) : (
            <>
              <div className="detail-grid">
                <Detail label="Status" value={verification.enabled ? "Required for fix PRs" : "Not required"} />
                <Detail label="Projects" value={verification.projects.length ? verification.projects.map((project) => `${project.path} (${project.runner})`).join(", ") : "None"} />
              </div>
              <div className="readonly-banner"><Eye size={15} /> Only administrators can change verification runner settings.</div>
            </>
          )
        ) : <div className="skeleton-block" />}
      </section>

      <section className="panel">
        <PanelHeading
          title="Verification runs"
          subtitle="Recent baseline and candidate verification outcomes for this repository."
          action={<span className="count-pill">{plural(verificationRuns.length, "run")}</span>}
        />
        <VerificationRunsTable runs={verificationRuns} />
      </section>

      <section className="panel">
        <PanelHeading
          title="Detected ecosystems"
          subtitle="Languages, package managers, projects, and manifests discovered during the latest repository scan."
          action={profile ? <span className="count-pill">{plural(profile.profile.projects?.length ?? 0, "project")}</span> : undefined}
        />
        {!profile ? (
          <div className="readonly-banner"><Layers size={15} /> No discovery profile yet. Run a repository scan to profile languages, manifests, and projects.</div>
        ) : (
          <>
            <div className="detail-grid">
              <Detail label="Languages" value={(profile.profile.languages ?? []).join(", ") || "—"} />
              <Detail label="Package managers" value={(profile.profile.package_managers ?? []).join(", ") || "—"} />
              <Detail label="Frameworks" value={(profile.profile.frameworks ?? []).join(", ") || "—"} />
              <Detail label="Build systems" value={(profile.profile.build_systems ?? []).join(", ") || "—"} />
              <Detail label="Test frameworks" value={(profile.profile.test_frameworks ?? []).join(", ") || "—"} />
              <Detail label="Manifests" value={String(profile.profile.manifests?.length ?? 0)} />
            </div>
            {(profile.profile.projects ?? []).length > 0 ? (
              <div className="profile-projects">
                {(profile.profile.projects ?? []).map((project) => (
                  <article className="profile-project" key={project.path}>
                    <div>
                      <strong>{project.path === "." ? "root" : project.path}</strong>
                      <small>{project.languages.join(", ") || "—"}</small>
                    </div>
                    <div className="badge-row">
                      {project.package_managers.map((manager) => <span className="chip chip-soft" key={manager}>{manager}</span>)}
                      {project.frameworks.map((framework) => <span className="chip chip-soft" key={framework}>{framework}</span>)}
                      {project.workspace ? <span className="chip chip-muted">workspace</span> : null}
                    </div>
                  </article>
                ))}
              </div>
            ) : null}
            {(profile.profile.limitations ?? []).length > 0 ? (
              <div className="readonly-banner"><AlertTriangle size={15} /> {profile.profile.limitations!.join("; ")}</div>
            ) : null}
          </>
        )}
      </section>

      <section className="panel">
        <PanelHeading
          title="Findings"
          subtitle="Current findings for this repository."
          action={<span className="count-pill">{plural(findings.length, "finding")}</span>}
        />
        {findings.length === 0 ? (
          <EmptyPanel icon={ShieldAlert} title="No findings yet" body="Run a repository scan to populate findings for this repository." />
        ) : (
          <>
            <TableFilter
              label="Filter repository findings"
              name="repo_finding_filter"
              query={findingSearch.query}
              onQueryChange={findingSearch.setQuery}
              total={findings.length}
              filtered={filteredFindings.length}
              onClear={clearFindingFilters}
            >
              <select name="repo_finding_severity" value={findingSeverity} onChange={(event) => setFindingSeverity(event.target.value)} aria-label="Finding severity">
                <option value="all">All severities</option>
                {findingSeverities.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
              <select name="repo_finding_status" value={findingStatus} onChange={(event) => setFindingStatus(event.target.value)} aria-label="Finding status">
                <option value="all">All statuses</option>
                {findingStatuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
              </select>
            </TableFilter>
            {filteredFindings.length === 0 ? (
              <TableEmptyState onClear={clearFindingFilters} body="Clear the finding filters to see every finding for this repository." />
            ) : (
              <>
                <FindingsTable findings={filteredFindings.slice(0, 20)} onSelect={onSelectFinding} />
                {filteredFindings.length > 20 ? (
                  <p className="subtle table-limit-note">Showing the first 20 of {filteredFindings.length} matching findings.</p>
                ) : null}
              </>
            )}
          </>
        )}
      </section>

      <section className="panel">
        <PanelHeading
          title="Scan history"
          subtitle="Recent executions for this repository."
          action={<span className="count-pill">{plural(scanRuns.length, "run")}</span>}
        />
        <ScanTable scanRuns={scanRuns} limit={10} />
      </section>
    </div>
  );
}

function RepositoriesPage({
  repositories,
  canAdmin,
  canMaintain,
  githubConfigured,
  syncing,
  scanningId,
  onSync,
  onScan,
  onSelect,
}: {
  repositories: Repository[];
  canAdmin: boolean;
  canMaintain: boolean;
  githubConfigured: boolean;
  syncing: boolean;
  scanningId: string | null;
  onSync: () => void;
  onScan: (repository: Repository) => void;
  onSelect: (repository: Repository) => void;
}) {
  const [query, setQuery] = useState("");
  const [visibility, setVisibility] = useState("all");
  const [mapFilter, setMapFilter] = useState("all");
  const [sort, setSort] = useState("name");

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    const list = repositories.filter((repository) => {
      if (term && !repository.full_name.toLowerCase().includes(term)) return false;
      if (visibility === "public" && repository.private) return false;
      if (visibility === "private" && !repository.private) return false;
      const mapStatus = repository.graph_status ?? (repository.graph_id ? "ready" : "pending");
      if (mapFilter === "ready" && mapStatus !== "ready") return false;
      if (mapFilter === "failed" && mapStatus !== "failed") return false;
      if (mapFilter === "pending" && !["pending", "building"].includes(mapStatus)) return false;
      return true;
    });
    return [...list].sort((a, b) => {
      if (sort === "risk") {
        const diff = (b.open_findings ?? 0) - (a.open_findings ?? 0);
        if (diff !== 0) return diff;
      }
      if (sort === "updated") {
        const aTime = a.graph_updated_at ? Date.parse(a.graph_updated_at) : 0;
        const bTime = b.graph_updated_at ? Date.parse(b.graph_updated_at) : 0;
        if (bTime !== aTime) return bTime - aTime;
      }
      return a.full_name.localeCompare(b.full_name);
    });
  }, [repositories, query, visibility, mapFilter, sort]);

  const hasActiveFilters = query.trim() !== "" || visibility !== "all" || mapFilter !== "all";
  const clearFilters = () => {
    setQuery("");
    setVisibility("all");
    setMapFilter("all");
  };

  return (
    <section className="panel">
      <PanelHeading
        title="Connected repositories"
        subtitle="Repository access is scoped by the GitHub App installation and API token."
        action={canAdmin ? (
          <button type="button" className="button secondary" onClick={onSync} disabled={syncing || !githubConfigured}>
            <RefreshCw size={14} className={syncing ? "spin" : ""} />
            {syncing ? "Syncing…" : "Sync GitHub"}
          </button>
        ) : undefined}
      />
      {!githubConfigured ? (
        <div className="readonly-banner"><Lock size={15} /> GitHub App is not configured. Set PURPLEPANTHER_GITHUB_* to sync installed repositories.</div>
      ) : null}
      {repositories.length === 0 ? (
        <EmptyPanel icon={FolderGit2} title="No repositories yet" body="Install the GitHub App and sync repositories, or run the demo scan to create a repository record." />
      ) : (
        <>
          <div className="filter-bar repo-filter-bar">
            <div className="search-box">
              <Search size={15} />
              <input
                name="repository_search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search repositories…"
                aria-label="Search repositories"
                autoComplete="off"
                spellCheck={false}
              />
              {query ? (
                <button type="button" className="search-clear" aria-label="Clear repository search" onClick={() => setQuery("")}>
                  <X size={14} />
                </button>
              ) : null}
            </div>
            <select value={visibility} onChange={(event) => setVisibility(event.target.value)} aria-label="Visibility">
              <option value="all">Public & private</option>
              <option value="public">Public</option>
              <option value="private">Private</option>
            </select>
            <select value={mapFilter} onChange={(event) => setMapFilter(event.target.value)} aria-label="Map status">
              <option value="all">All map states</option>
              <option value="ready">Map ready</option>
              <option value="pending">Map pending</option>
              <option value="failed">Map failed</option>
            </select>
            <select value={sort} onChange={(event) => setSort(event.target.value)} aria-label="Sort repositories">
              <option value="name">Sort: Name</option>
              <option value="risk">Sort: Open findings</option>
              <option value="updated">Sort: Recently mapped</option>
            </select>
            <span className="count-pill" role="status" aria-live="polite">{filtered.length} of {repositories.length}</span>
          </div>
          {filtered.length === 0 ? (
            <EmptyPanel
              icon={Search}
              title="No matching repositories"
              body="Clear the filters to see all connected repositories."
              action={hasActiveFilters ? <button type="button" className="button secondary" onClick={clearFilters}>Clear filters</button> : undefined}
            />
          ) : (
            <div className="repo-grid">
              {filtered.map((repository) => {
                const mapStatus = repository.graph_status ?? (repository.graph_id ? "ready" : "pending");
                const mapLabel = mapStatus === "ready" ? "Map ready" : mapStatus === "building" ? "Building map" : mapStatus === "failed" ? "Map failed" : "Map pending";
                return (
                  <article className="repo-card" key={repository.id}>
                    <div className="repo-card-top">
                      <span className="repo-icon"><FolderGit2 size={17} /></span>
                      <div className="repo-card-chips">
                        <span className={repository.private ? "chip chip-muted" : "chip chip-soft"}>
                          {repository.private ? "Private" : "Public"}
                        </span>
                        <span className={`chip repo-map-chip ${mapStatus}`}>{mapLabel}</span>
                      </div>
                    </div>
                    <button type="button" className="repo-title-button" onClick={() => onSelect(repository)}>
                      {repository.full_name}
                    </button>
                    <small>Default branch · {repository.default_branch}</small>
                    <div className="repo-card-meta">
                      {repository.open_findings ? `${repository.open_findings} open ${repository.open_findings === 1 ? "finding" : "findings"}` : "No open findings"}
                    </div>
                    <div className="repo-card-foot">
                      <span className="mono">{repository.id.slice(0, 8)}</span>
                      <div className="repo-card-actions">
                        {canMaintain ? (
                          <button
                            type="button"
                            className="button secondary compact-button"
                            onClick={() => onScan(repository)}
                            disabled={!githubConfigured || repository.archived || scanningId === repository.id}
                          >
                            <Play size={12} />
                            {scanningId === repository.id ? "Queuing" : "Scan"}
                          </button>
                        ) : null}
                        <button type="button" className="text-button" onClick={() => onSelect(repository)}>
                          Open
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}
    </section>
  );
}

function pullRequestReviewStatus(pr: PullRequestReview): { label: string; tone: string } {
  switch ((pr.remediation_status || "").toLowerCase()) {
    case "offered":
      return { label: "Fix offered", tone: "offered" };
    case "queued":
      return { label: "Fix queued", tone: "queued" };
    case "running":
      return { label: "Fix running", tone: "running" };
    case "partial":
      return { label: "Fix PR open", tone: "partial" };
    case "succeeded":
      return { label: "Fix PR ready", tone: "succeeded" };
    case "manual_required":
      return { label: "Manual review", tone: "manual_required" };
    case "failed":
      return { label: "Fix failed", tone: "failed" };
    case "cancelled":
      return { label: "Fix cancelled", tone: "cancelled" };
    default:
      if (pr.findings_count === 0) {
        return { label: "Clean", tone: "succeeded" };
      }
      return { label: "Comment only", tone: "open" };
  }
}

function PullRequestsPage({ pullRequests }: { pullRequests: PullRequestReview[] }) {
  const prSearch = useTableFilter(pullRequests, (pr) =>
    searchableText(
      pr.title,
      pr.repository_name,
      pr.number,
      pr.author,
      pullRequestReviewStatus(pr).label,
      pr.draft ? "draft" : "",
      pr.head_ref,
      pr.head_revision,
      pr.findings_count,
      pr.critical_count,
      pr.high_count,
      pr.medium_count,
      pr.low_count,
      pr.informational_count,
    ),
  );
  const [reviewFilter, setReviewFilter] = useState("all");
  const reviewOptions = useMemo(
    () => Array.from(new Set(pullRequests.map((pr) => pullRequestReviewStatus(pr).label))).sort(),
    [pullRequests],
  );
  const filteredPullRequests = useMemo(
    () => reviewFilter === "all"
      ? prSearch.filtered
      : prSearch.filtered.filter((pr) => pullRequestReviewStatus(pr).label === reviewFilter),
    [prSearch.filtered, reviewFilter],
  );
  const clearFilters = () => {
    prSearch.clearQuery();
    setReviewFilter("all");
  };

  return (
    <section className="panel">
      <PanelHeading
        title="Pull requests"
        subtitle="Open pull requests where PurplePanther has published a review comment."
        action={<span className="count-pill">{plural(pullRequests.length, "open pull request")}</span>}
      />
      {pullRequests.length === 0 ? (
        <EmptyPanel
          icon={GitPullRequest}
          title="No open pull requests"
          body="When a pull request is opened in an onboarded repository, PurplePanther scans it and adds it here with links to the PR and its review comment."
        />
      ) : (
        <>
          <TableFilter
            label="Filter pull requests"
            name="pr_filter"
            query={prSearch.query}
            onQueryChange={prSearch.setQuery}
            total={pullRequests.length}
            filtered={filteredPullRequests.length}
            onClear={clearFilters}
          >
            <select name="pr_review_filter" value={reviewFilter} onChange={(event) => setReviewFilter(event.target.value)} aria-label="Review status">
              <option value="all">All review states</option>
              {reviewOptions.map((option) => <option key={option} value={option}>{option}</option>)}
            </select>
          </TableFilter>
          {filteredPullRequests.length === 0 ? (
            <TableEmptyState onClear={clearFilters} body="Clear the pull request filters to see all open reviews." />
          ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Pull request</th>
                <th>Review</th>
                <th>Severity</th>
                <th>Head</th>
                <th>Last scanned</th>
                <th>Links</th>
              </tr>
            </thead>
            <tbody>
              {filteredPullRequests.map((pr) => {
                const status = pullRequestReviewStatus(pr);
                const severities = [
                  { key: "critical", label: "critical", count: pr.critical_count },
                  { key: "high", label: "high", count: pr.high_count },
                  { key: "medium", label: "medium", count: pr.medium_count },
                  { key: "low", label: "low", count: pr.low_count },
                  { key: "informational", label: "info", count: pr.informational_count },
                ].filter((item) => item.count > 0);
                return (
                  <tr key={pr.id}>
                    <td>
                      <a className="row-link" href={pr.html_url} target="_blank" rel="noreferrer">
                        {pr.title || `Pull request #${pr.number}`}
                      </a>
                      <div className="subtle">
                        <span className="mono">{pr.repository_name}#{pr.number}</span>
                        {pr.author ? ` · @${pr.author}` : ""}
                      </div>
                    </td>
                    <td>
                      <div className="badge-row">
                        <span className={`badge status-${status.tone}`}>{status.label}</span>
                        {pr.draft ? <span className="chip chip-muted">Draft</span> : null}
                      </div>
                      <div className="subtle">{plural(pr.findings_count, "finding")}</div>
                    </td>
                    <td>
                      {severities.length > 0 ? (
                        <div className="badge-row">
                          {severities.map((item) => (
                            <span className={`badge severity-${item.key}`} key={item.key}>
                              {item.count} {item.label}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="subtle">None</span>
                      )}
                    </td>
                    <td>
                      <div className="mono">{pr.head_revision ? pr.head_revision.slice(0, 10) : "—"}</div>
                      <div className="subtle mono">{pr.head_ref || "—"}</div>
                    </td>
                    <td className="subtle">{formatDate(pr.last_scanned_at)}</td>
                    <td>
                      <div className="badge-row">
                        <a className="link" href={pr.html_url} target="_blank" rel="noreferrer">Open PR</a>
                        {pr.comment_url ? (
                          <a className="link" href={pr.comment_url} target="_blank" rel="noreferrer">View comment</a>
                        ) : null}
                        {pr.fix_pull_request_url ? (
                          <a className="link" href={pr.fix_pull_request_url} target="_blank" rel="noreferrer">
                            {pr.fix_pull_request_number ? `Fix PR #${pr.fix_pull_request_number}` : "Fix PR"}
                          </a>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
          )}
        </>
      )}
    </section>
  );
}

function FindingsPage({
  title,
  description,
  engine,
  onSelect,
  canTriage,
  onChanged,
  notify,
  refreshToken = 0,
}: {
  title: string;
  description: string;
  engine?: string;
  onSelect: (id: string) => void;
  canTriage: boolean;
  onChanged: () => void;
  notify: (message: string) => void;
  refreshToken?: number;
}) {
  const filterStorageKey = `purplepanther_findings_filters:${engine ?? "all"}`;
  const savedFilters = useMemo(() => {
    try {
      return JSON.parse(window.localStorage.getItem(filterStorageKey) ?? "{}") as {
        query?: string;
        severity?: string;
        status?: string;
        limit?: number;
      };
    } catch {
      return {};
    }
  }, [filterStorageKey]);
  const [query, setQuery] = useState(savedFilters.query ?? "");
  const [severity, setSeverity] = useState(savedFilters.severity ?? "all");
  const [status, setStatus] = useState(savedFilters.status ?? "all");
  const [limit, setLimit] = useState(savedFilters.limit && [25, 50, 100].includes(savedFilters.limit) ? savedFilters.limit : 25);
  const [offset, setOffset] = useState(0);
  const [rows, setRows] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [dataError, setDataError] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [bulkStatus, setBulkStatus] = useState("confirmed");
  const [bulkReason, setBulkReason] = useState("");
  const [bulkExpiry, setBulkExpiry] = useState("");
  const [bulkSaving, setBulkSaving] = useState(false);

  const loadPage = useCallback(async () => {
    setLoading(true);
    setDataError("");
    try {
      const params = new URLSearchParams({
        limit: String(limit),
        offset: String(offset),
      });
      if (query.trim()) params.set("q", query.trim());
      if (severity !== "all") params.set("severity", severity);
      if (status !== "all") params.set("status", status);
      if (engine) params.set("engine", engine);
      const data = await api<FindingsPageResponse>(`/api/v1/findings?${params.toString()}`);
      const nextRows = data.findings ?? [];
      const nextTotal = data.pagination?.total ?? 0;
      setRows(nextRows);
      setTotal(nextTotal);
      if (nextTotal > 0 && offset >= nextTotal) {
        setOffset(Math.max(0, Math.floor((nextTotal - 1) / limit) * limit));
      }
    } catch (cause) {
      setRows([]);
      setTotal(0);
      setDataError(cause instanceof Error ? cause.message : "Unable to load findings");
    } finally {
      setLoading(false);
    }
  }, [engine, limit, offset, query, severity, status]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadPage();
    }, query.trim() ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [loadPage, query, refreshToken]);

  useEffect(() => {
    setOffset(0);
    setSelected([]);
  }, [engine]);

  const updateQuery = (value: string) => {
    setQuery(value);
    setOffset(0);
    setSelected([]);
  };

  const updateSeverity = (value: string) => {
    setSeverity(value);
    setOffset(0);
    setSelected([]);
  };

  const updateStatus = (value: string) => {
    setStatus(value);
    setOffset(0);
    setSelected([]);
  };

  const changePage = (next: number) => {
    setSelected([]);
    setOffset(Math.max(0, next));
  };

  const changeLimit = (next: number) => {
    setSelected([]);
    setLimit(next);
    setOffset(0);
  };

  const hasActiveFilters = query.trim() !== "" || severity !== "all" || status !== "all";
  const clearFilters = () => {
    updateQuery("");
    setSeverity("all");
    setStatus("all");
    setOffset(0);
    setSelected([]);
  };
  const pageCount = Math.max(1, Math.ceil(total / limit));
  const currentPage = Math.min(pageCount, Math.floor(offset / limit) + 1);
  const firstRow = total === 0 ? 0 : offset + 1;
  const lastRow = Math.min(offset + rows.length, total);

  useEffect(() => {
    setSelected([]);
  }, [offset, limit, refreshToken]);

  useEffect(() => {
    try {
      window.localStorage.setItem(filterStorageKey, JSON.stringify({ query, severity, status, limit }));
    } catch {
      // Ignore storage failures (private browsing/quota).
    }
  }, [filterStorageKey, query, severity, status, limit]);

  const allSelected = rows.length > 0 && rows.every((finding) => selected.includes(finding.id));
  const toggleAll = () => {
    if (allSelected) {
      setSelected([]);
    } else {
      setSelected(rows.map((finding) => finding.id));
    }
  };
  const toggle = (id: string) => {
    setSelected((current) => current.includes(id) ? current.filter((value) => value !== id) : [...current, id]);
  };
  const requiresDetails = bulkStatus === "risk_accepted" || bulkStatus === "suppressed";
  const bulkExpiryValid = !requiresDetails || (!!bulkExpiry && new Date(bulkExpiry).getTime() > Date.now());
  const applyBulk = async () => {
    if (!canTriage || selected.length === 0) return;
    if (requiresDetails && (!bulkReason.trim() || !bulkExpiryValid)) return;
    setBulkSaving(true);
    try {
      const result = await api<{ updated: number; failed: number }>("/api/v1/findings/bulk", {
        method: "PATCH",
        body: JSON.stringify({
          ids: selected,
          status: bulkStatus,
          reason: bulkReason,
          expires_at: bulkExpiry ? new Date(bulkExpiry).toISOString() : null,
        }),
      });
      notify(`${result.updated} findings updated${result.failed ? `, ${result.failed} failed` : ""}`);
      setSelected([]);
      setBulkReason("");
      setBulkExpiry("");
      onChanged();
      await loadPage();
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "Bulk update failed");
    } finally {
      setBulkSaving(false);
    }
  };

  return (
    <section className="panel" aria-busy={loading}>
      <div className="list-topline" aria-label={title}>
        <span className="subtle">{description}</span>
        <span className="count-pill" role="status" aria-live="polite">
          {loading ? "Loading findings…" : plural(total, "finding")}
        </span>
      </div>
      <div className="filter-bar">
        <div className="search-box">
          <Search size={15} aria-hidden="true" />
          <input
            name="finding_search"
            value={query}
            onChange={(event) => updateQuery(event.target.value)}
            placeholder="Search title, path, or CWE…"
            aria-label="Search findings"
            autoComplete="off"
            spellCheck={false}
          />
          {query ? (
            <button type="button" className="search-clear" aria-label="Clear finding search" onClick={() => updateQuery("")}>
              <X size={14} />
            </button>
          ) : null}
        </div>
        <select value={severity} onChange={(event) => updateSeverity(event.target.value)} aria-label="Severity">
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="unknown">Unknown</option>
        </select>
        <select value={status} onChange={(event) => updateStatus(event.target.value)} aria-label="Status">
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="in_review">In review</option>
          <option value="confirmed">Confirmed</option>
          <option value="false_positive">False positive</option>
          <option value="risk_accepted">Risk accepted</option>
          <option value="suppressed">Suppressed</option>
          <option value="remediated">Remediated</option>
          <option value="reopened">Reopened</option>
        </select>
      </div>
      {dataError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {dataError}</div> : null}
      {canTriage && selected.length > 0 ? (
        <div className="bulk-bar">
          <strong>{selected.length} selected on this page</strong>
          <select value={bulkStatus} onChange={(event) => setBulkStatus(event.target.value)} aria-label="Bulk status">
            <option value="open">Open</option>
            <option value="in_review">In review</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">False positive</option>
            <option value="risk_accepted">Risk accepted</option>
            <option value="suppressed">Suppressed</option>
            <option value="remediated">Remediated</option>
            <option value="reopened">Reopened</option>
          </select>
          <input
            name="bulk_reason"
            value={bulkReason}
            onChange={(event) => setBulkReason(event.target.value)}
            placeholder="Reason"
            aria-label="Bulk reason"
            autoComplete="off"
          />
          <input
            name="bulk_expiry"
            type="datetime-local"
            value={bulkExpiry}
            onChange={(event) => setBulkExpiry(event.target.value)}
            aria-label="Bulk expiry"
          />
          <button type="button" className="button" onClick={() => void applyBulk()} disabled={bulkSaving || (requiresDetails && (!bulkReason.trim() || !bulkExpiryValid))}>
            {bulkSaving ? "Applying…" : "Apply"}
          </button>
          <button type="button" className="text-button" onClick={() => setSelected([])}>Clear selection</button>
        </div>
      ) : null}
      {loading ? (
        <div className="skeleton-block" role="status" aria-label="Loading findings" />
      ) : rows.length === 0 ? (
        <EmptyPanel
          icon={ShieldAlert}
          title="No matching findings"
          body={hasActiveFilters ? "Clear the current filters to see the full queue." : "Run a scan to populate this view."}
          action={hasActiveFilters ? <button type="button" className="button secondary" onClick={clearFilters}>Clear filters</button> : undefined}
        />
      ) : (
        <>
          <FindingsTable
            findings={rows}
            onSelect={onSelect}
            selectable={canTriage}
            selected={selected}
            onToggle={toggle}
            onToggleAll={toggleAll}
            allSelected={allSelected}
          />
          <div className="pagination">
            <span role="status" aria-live="polite">
              Showing {firstRow}–{lastRow} of {total} · Page {currentPage} of {pageCount}
            </span>
            <div className="pagination-actions">
              <select aria-label="Rows per page" value={limit} onChange={(event) => changeLimit(Number(event.target.value))}>
                <option value={25}>25 rows</option>
                <option value={50}>50 rows</option>
                <option value={100}>100 rows</option>
              </select>
              <button type="button" className="button secondary" disabled={offset === 0} onClick={() => changePage(offset - limit)}>Previous</button>
              <button type="button" className="button secondary" disabled={offset + limit >= total} onClick={() => changePage(offset + limit)}>Next</button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

function FindingsTable({
  findings,
  onSelect,
  compact = false,
  selectable = false,
  selected = [],
  onToggle,
  onToggleAll,
  allSelected = false,
}: {
  findings: Finding[];
  onSelect: (id: string) => void;
  compact?: boolean;
  selectable?: boolean;
  selected?: string[];
  onToggle?: (id: string) => void;
  onToggleAll?: () => void;
  allSelected?: boolean;
}) {
  return (
    <div className="table-wrap">
      <table className={compact ? "table compact findings-compact" : "table findings-table"}>
        <thead>
          <tr>
            {selectable ? (
              <th className="checkbox-cell">
                <input type="checkbox" checked={allSelected} onChange={onToggleAll} aria-label="Select all findings on this page" />
              </th>
            ) : null}
            <th>Severity</th>
            <th>Finding</th>
            <th className={compact ? "col-engine" : undefined}>Engine</th>
            {compact ? null : <th>Location</th>}
            {compact ? null : <th>Confidence</th>}
            <th>Status</th>
            <th className={compact ? "col-seen" : undefined}>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((finding) => (
            <tr key={finding.id}>
              {selectable ? (
                <td className="checkbox-cell">
                  <input
                    type="checkbox"
                    checked={selected.includes(finding.id)}
                    onChange={() => onToggle?.(finding.id)}
                    aria-label={`Select ${finding.title}`}
                  />
                </td>
              ) : null}
              <td><SeverityBadge value={finding.severity} /></td>
              <td>
                <button
                  type="button"
                  className="finding-title row-link"
                  title={finding.title}
                  onClick={() => onSelect(finding.id)}
                >
                  {finding.title}
                </button>
                {finding.cwe ? <span className="mono subtle">{finding.cwe}</span> : null}
              </td>
              <td className={compact ? "col-engine" : undefined}><EngineBadge engine={finding.engine} /></td>
              {compact ? null : <td className="mono location-cell">{location(finding)}</td>}
              {compact ? null : <td>{confidence(finding.confidence)}</td>}
              <td><StatusBadge value={finding.status} /></td>
              <td className={compact ? "subtle date-cell col-seen" : "subtle date-cell"}>{formatDate(finding.last_seen_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DependenciesPage({ dependencies }: { dependencies: Dependency[] }) {
  const dependencySearch = useTableFilter(dependencies, (dependency) =>
    searchableText(
      dependency.ecosystem,
      dependency.name,
      dependency.version,
      dependency.purl,
      dependency.scope,
      dependency.source_file,
      dependency.direct ? "direct" : "transitive",
    ),
  );
  const [ecosystem, setEcosystem] = useState("all");
  const [scope, setScope] = useState("all");
  const ecosystems = useMemo(() => Array.from(new Set(dependencies.map((dependency) => dependency.ecosystem))).sort(), [dependencies]);
  const filtered = useMemo(
    () => dependencySearch.filtered.filter((dependency) => {
      if (ecosystem !== "all" && dependency.ecosystem !== ecosystem) return false;
      if (scope === "direct" && !dependency.direct) return false;
      if (scope === "transitive" && dependency.direct) return false;
      return true;
    }),
    [dependencySearch.filtered, ecosystem, scope],
  );
  const clearFilters = () => {
    dependencySearch.clearQuery();
    setEcosystem("all");
    setScope("all");
  };

  return (
    <section className="panel">
      <PanelHeading title="Dependency inventory" subtitle="Latest revision-scoped snapshot across supported ecosystems." action={<span className="count-pill">{plural(dependencies.length, "package")}</span>} />
      {dependencies.length === 0 ? (
        <EmptyPanel icon={Boxes} title="No inventory yet" body="Run a scan to parse npm, Python, Go, or Cargo dependency files." />
      ) : (
        <>
          <TableFilter
            label="Filter dependencies"
            name="dependency_filter"
            query={dependencySearch.query}
            onQueryChange={dependencySearch.setQuery}
            total={dependencies.length}
            filtered={filtered.length}
            onClear={clearFilters}
          >
            <select name="dependency_ecosystem" value={ecosystem} onChange={(event) => setEcosystem(event.target.value)} aria-label="Ecosystem">
              <option value="all">All ecosystems</option>
              {ecosystems.map((value) => <option key={value} value={value}>{value}</option>)}
            </select>
            <select name="dependency_scope" value={scope} onChange={(event) => setScope(event.target.value)} aria-label="Dependency scope">
              <option value="all">All scopes</option>
              <option value="direct">Direct</option>
              <option value="transitive">Transitive</option>
            </select>
          </TableFilter>
          {filtered.length === 0 ? (
            <TableEmptyState onClear={clearFilters} body="Clear the dependency filters to see the full inventory." />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Scope</th><th>Source</th><th>Type</th></tr></thead>
                <tbody>
                  {filtered.map((dependency) => (
                    <tr key={`${dependency.id}-${dependency.source_file}`}>
                      <td><span className="chip chip-soft">{dependency.ecosystem}</span></td>
                      <td className="mono">{dependency.name}</td>
                      <td className="mono">{dependency.version}</td>
                      <td>{dependency.scope}</td>
                      <td className="mono subtle">{dependency.source_file || "—"}</td>
                      <td>{dependency.direct ? "Direct" : "Transitive"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function SBOMsPage({ sboms, repositories }: { sboms: SBOM[]; repositories: Repository[] }) {
  const repoNames = useMemo(() => new Map(repositories.map((repository) => [repository.id, repository.full_name])), [repositories]);
  const sbomSearch = useTableFilter(sboms, (artifact) =>
    searchableText(
      artifact.format,
      artifact.spec_version,
      repoNames.get(artifact.repository_id),
      artifact.repository_id,
      formatBytes(artifact.size_bytes),
      artifact.id,
    ),
  );
  const [format, setFormat] = useState("all");
  const formats = useMemo(() => Array.from(new Set(sboms.map((artifact) => artifact.format))).sort(), [sboms]);
  const filtered = useMemo(
    () => format === "all" ? sbomSearch.filtered : sbomSearch.filtered.filter((artifact) => artifact.format === format),
    [format, sbomSearch.filtered],
  );
  const clearFilters = () => {
    sbomSearch.clearQuery();
    setFormat("all");
  };

  return (
    <section className="panel">
      <PanelHeading title="SBOM artifacts" subtitle="Bounded, revision-scoped CycloneDX and SPDX documents." action={<span className="count-pill">{plural(sboms.length, "artifact")}</span>} />
      {sboms.length === 0 ? (
        <EmptyPanel icon={FileJson} title="No SBOMs yet" body="Run a scan to generate CycloneDX 1.6 and SPDX 2.3 JSON." />
      ) : (
        <>
          <TableFilter
            label="Filter SBOM artifacts"
            name="sbom_filter"
            query={sbomSearch.query}
            onQueryChange={sbomSearch.setQuery}
            total={sboms.length}
            filtered={filtered.length}
            onClear={clearFilters}
          >
            <select name="sbom_format" value={format} onChange={(event) => setFormat(event.target.value)} aria-label="SBOM format">
              <option value="all">All formats</option>
              {formats.map((value) => <option key={value} value={value}>{value}</option>)}
            </select>
          </TableFilter>
          {filtered.length === 0 ? (
            <TableEmptyState onClear={clearFilters} body="Clear the artifact filters to see all SBOMs." />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Format</th><th>Spec</th><th>Repository</th><th>Size</th><th>Created</th><th>Download</th></tr></thead>
                <tbody>
                  {filtered.map((artifact) => (
                    <tr key={artifact.id}>
                      <td><span className="chip chip-soft">{artifact.format}</span></td>
                      <td className="mono">{artifact.spec_version}</td>
                      <td>{repoNames.get(artifact.repository_id) ?? artifact.repository_id.slice(0, 8)}</td>
                      <td>{formatBytes(artifact.size_bytes)}</td>
                      <td className="subtle date-cell">{formatDate(artifact.created_at)}</td>
                      <td><a className="link" href={`/api/v1/sboms/${artifact.id}`}>Download JSON</a></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function LicensesPage({ licenses }: { licenses: LicenseFinding[] }) {
  const licenseSearch = useTableFilter(licenses, (license) =>
    searchableText(license.status, license.package, license.version, license.license, license.provenance),
  );
  const [status, setStatus] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(licenses.map((license) => license.status))).sort(), [licenses]);
  const filtered = useMemo(
    () => status === "all" ? licenseSearch.filtered : licenseSearch.filtered.filter((license) => license.status === status),
    [licenseSearch.filtered, status],
  );
  const clearFilters = () => {
    licenseSearch.clearQuery();
    setStatus("all");
  };

  return (
    <section className="panel">
      <PanelHeading title="License policy" subtitle="Denied, missing, and allowed license evidence from the latest inventory." action={<span className="count-pill">{plural(licenses.length, "observation")}</span>} />
      {licenses.length === 0 ? (
        <EmptyPanel icon={Scale} title="No license findings" body="Run a scan to evaluate declared and detected license metadata." />
      ) : (
        <>
          <TableFilter
            label="Filter license observations"
            name="license_filter"
            query={licenseSearch.query}
            onQueryChange={licenseSearch.setQuery}
            total={licenses.length}
            filtered={filtered.length}
            onClear={clearFilters}
          >
            <select name="license_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="License status">
              <option value="all">All statuses</option>
              {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
            </select>
          </TableFilter>
          {filtered.length === 0 ? (
            <TableEmptyState onClear={clearFilters} body="Clear the license filters to see all observations." />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Status</th><th>Package</th><th>License</th><th>Provenance</th></tr></thead>
                <tbody>
                  {filtered.map((license) => (
                    <tr key={license.id}>
                      <td><StatusBadge value={license.status} /></td>
                      <td className="mono">{license.package}@{license.version}</td>
                      <td className="mono">{license.license || "—"}</td>
                      <td>{license.provenance}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function RemediationsPage({
  remediations,
  canMaintain,
  onChanged,
  notify,
}: {
  remediations: Remediation[];
  canMaintain: boolean;
  onChanged: () => void;
  notify: (message: string) => void;
}) {
  const [requesting, setRequesting] = useState<string | null>(null);
  const [copying, setCopying] = useState<string | null>(null);
  const [remediationStatus, setRemediationStatus] = useState("all");
  const remediationSearch = useTableFilter(remediations, (remediation) =>
    searchableText(
      remediation.summary,
      remediation.repository_name,
      remediation.status,
      remediation.pull_request_number,
      remediation.branch_name,
      remediation.findings_count,
      remediation.fixed_count,
      remediation.manual_count,
      ...(remediation.items ?? []).flatMap((item) => [
        item.engine,
        item.severity,
        item.title,
        item.path,
        item.status,
        item.detail,
      ]),
    ),
  );
  const remediationStatuses = useMemo(
    () => Array.from(new Set(remediations.map((remediation) => remediation.status))).sort(),
    [remediations],
  );
  const filteredRemediations = useMemo(
    () => remediationStatus === "all"
      ? remediationSearch.filtered
      : remediationSearch.filtered.filter((remediation) => remediation.status === remediationStatus),
    [remediationSearch.filtered, remediationStatus],
  );
  const clearRemediationFilters = () => {
    remediationSearch.clearQuery();
    setRemediationStatus("all");
  };

  const requestFix = async (id: string) => {
    if (!canMaintain) return;
    setRequesting(id);
    try {
      const result = await api<{ status: string }>(`/api/v1/remediations/${id}/request`, { method: "POST" });
      notify(result.status === "already_requested" ? "Remediation was already requested" : "Fix now queued");
      onChanged();
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "Unable to request remediation");
    } finally {
      setRequesting(null);
    }
  };

  const copyFix = async (id: string) => {
    setCopying(id);
    try {
      const result = await api<{ prompt: string }>(`/api/v1/remediations/${id}/fix-prompt`);
      await navigator.clipboard.writeText(result.prompt);
      notify("Fix prompt copied");
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "Unable to copy fix prompt");
    } finally {
      setCopying(null);
    }
  };

  return (
    <section className="panel">
      <PanelHeading
        title="Remediations"
        subtitle="Medium-or-higher findings get Fix now and Copy fix actions; fix pull requests and manual follow-up are recorded here."
        action={<span className="count-pill">{plural(remediations.length, "record")}</span>}
      />
      {remediations.length === 0 ? (
        <EmptyPanel
          icon={Wrench}
          title="No remediation records yet"
          body="Pull request scans with medium-or-higher findings publish Fix now and Copy fix actions. Requesting a fix records the remediation and its fix pull request here."
        />
      ) : (
        <>
          <TableFilter
            label="Filter remediations"
            name="remediation_filter"
            query={remediationSearch.query}
            onQueryChange={remediationSearch.setQuery}
            total={remediations.length}
            filtered={filteredRemediations.length}
            onClear={clearRemediationFilters}
          >
            <select name="remediation_status" value={remediationStatus} onChange={(event) => setRemediationStatus(event.target.value)} aria-label="Remediation status">
              <option value="all">All statuses</option>
              {remediationStatuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
            </select>
          </TableFilter>
          {filteredRemediations.length === 0 ? (
            <TableEmptyState onClear={clearRemediationFilters} body="Clear the remediation filters to see all records." />
          ) : (
            <div className="remediation-list">
              {filteredRemediations.map((remediation, index) => (
            <article className="remediation-card" key={remediation.id}>
              <div className="remediation-head">
                <div>
                  <div className="badge-row">
                    <StatusBadge value={remediation.status} />
                    <span className="chip chip-soft">{remediation.repository_name}</span>
                    {remediation.pull_request_number ? <span className="chip">PR #{remediation.pull_request_number}</span> : null}
                    {remediation.head_revision ? <span className="chip chip-muted mono">{remediation.head_revision.slice(0, 10)}</span> : null}
                  </div>
                  <h3>{remediation.summary || `Remediation for PR #${remediation.pull_request_number ?? "?"}`}</h3>
                  <p className="subtle">
                    {plural(remediation.findings_count, "finding")} · {plural(remediation.fixed_count, "automated fix", "automated fixes")} · {remediation.manual_count} manual · updated {formatDate(remediation.updated_at)}
                  </p>
                </div>
                <div className="topbar-actions">
                  {remediation.comment_url ? (
                    <a className="button secondary compact-button" href={remediation.comment_url} target="_blank" rel="noreferrer">PR comment</a>
                  ) : null}
                  {remediation.fix_pull_request_url ? (
                    <a className="button secondary compact-button" href={remediation.fix_pull_request_url} target="_blank" rel="noreferrer">
                      {remediation.fix_pull_request_number ? `Fix PR #${remediation.fix_pull_request_number}` : "Fix pull request"}
                    </a>
                  ) : null}
                  {remediation.status === "offered" || remediation.status === "failed" ? (
                    <button
                      type="button"
                      className="button secondary compact-button"
                      disabled={copying === remediation.id}
                      onClick={() => void copyFix(remediation.id)}
                    >
                      <Copy size={14} />
                      {copying === remediation.id ? "Copying…" : "Copy fix"}
                    </button>
                  ) : null}
                  {canMaintain && (remediation.status === "offered" || remediation.status === "failed") ? (
                    <button
                      type="button"
                      className="button compact-button"
                      disabled={requesting === remediation.id}
                      onClick={() => void requestFix(remediation.id)}
                    >
                      <Wrench size={14} />
                      {requesting === remediation.id ? "Queueing…" : "Fix now"}
                    </button>
                  ) : null}
                </div>
              </div>
              {remediation.error ? <div className="alert" role="alert"><AlertTriangle size={15} /> {remediation.error}</div> : null}
              {remediation.verification ? (
                <div className="badge-row">
                  <span className="subtle">Verification</span>
                  <StatusBadge value={remediation.verification.status} />
                  <span className="subtle">{remediation.verification.summary}</span>
                </div>
              ) : null}
              {remediation.branch_name ? (
                <p className="subtle mono">branch: {remediation.branch_name}</p>
              ) : null}
              {remediation.items?.length ? (
                <details className="remediation-items" open={index === 0}>
                  <summary>View {plural(remediation.items.length, "finding")} and automated outcomes</summary>
                  <RemediationItemsTable items={remediation.items} />
                </details>
              ) : null}
            </article>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}

function RemediationItemsTable({ items }: { items: RemediationItem[] }) {
  const itemSearch = useTableFilter(items, (item) =>
    searchableText(item.engine, item.severity, item.title, item.path, item.start_line, item.status, item.detail),
  );
  return (
    <>
      <TableFilter
        label="Filter remediation findings"
        name={`remediation_item_filter_${items[0]?.id ?? "items"}`}
        query={itemSearch.query}
        onQueryChange={itemSearch.setQuery}
        total={items.length}
        filtered={itemSearch.filtered.length}
        onClear={itemSearch.clearQuery}
      />
      {itemSearch.filtered.length === 0 ? (
        <TableEmptyState onClear={itemSearch.clearQuery} body="Clear the finding filter to see every outcome in this remediation." />
      ) : (
        <div className="table-wrap">
          <table className="table compact">
            <thead>
              <tr><th>Engine</th><th>Severity</th><th>Finding</th><th>Outcome</th><th>Detail</th></tr>
            </thead>
            <tbody>
              {itemSearch.filtered.map((item) => (
                <tr key={item.id}>
                  <td><EngineBadge engine={item.engine} /></td>
                  <td><SeverityBadge value={item.severity} /></td>
                  <td>
                    <div className="finding-title">{item.title}</div>
                    <div className="subtle mono">{item.path ? `${item.path}${item.start_line ? `:${item.start_line}` : ""}` : "—"}</div>
                  </td>
                  <td><StatusBadge value={item.status} /></td>
                  <td className="subtle">{item.detail || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function verificationRunTrigger(run: VerificationRun): string {
  return run.trigger || (run.remediation_id ? "remediation" : "pull_request");
}

function verificationRunRevision(run: VerificationRun): string {
  return run.base_revision || run.head_revision
    ? `${(run.base_revision || "—").slice(0, 8)} → ${(run.head_revision || "—").slice(0, 8)}`
    : run.scan_run_id ? `scan ${run.scan_run_id.slice(0, 8)}` : "—";
}

function VerificationRunsTable({ runs }: { runs: VerificationRun[] }) {
  const runSearch = useTableFilter(runs, (run) =>
    searchableText(run.status, verificationRunTrigger(run), verificationRunRevision(run), run.summary, run.id),
  );
  const [status, setStatus] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(runs.map((run) => run.status))).sort(), [runs]);
  const filtered = useMemo(
    () => status === "all" ? runSearch.filtered : runSearch.filtered.filter((run) => run.status === status),
    [runSearch.filtered, status],
  );
  const clearFilters = () => {
    runSearch.clearQuery();
    setStatus("all");
  };

  if (runs.length === 0) {
    return (
      <EmptyPanel
        icon={ShieldCheck}
        title="No verification runs yet"
        body="PR scans and Fix now remediation record baseline/candidate verification outcomes here."
      />
    );
  }
  return (
    <>
      <TableFilter
        label="Filter verification runs"
        name="verification_run_filter"
        query={runSearch.query}
        onQueryChange={runSearch.setQuery}
        total={runs.length}
        filtered={filtered.length}
        onClear={clearFilters}
      >
        <select name="verification_run_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Verification status">
          <option value="all">All statuses</option>
          {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
      </TableFilter>
      {filtered.length === 0 ? (
        <TableEmptyState onClear={clearFilters} body="Clear the verification filters to see all runs." />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Status</th><th>Trigger</th><th>Revision</th><th>Summary</th><th>Created</th></tr></thead>
            <tbody>
              {filtered.map((run) => (
                <tr key={run.id}>
                  <td><StatusBadge value={run.status} /></td>
                  <td>{verificationRunTrigger(run).replaceAll("_", " ")}</td>
                  <td className="mono subtle">{verificationRunRevision(run)}</td>
                  <td className="subtle">{run.summary || "—"}</td>
                  <td className="subtle date-cell">{formatDate(run.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function ScansPage({ scanRuns, jobs, aiRuns, advisorySyncRuns, canMaintain }: { scanRuns: ScanRun[]; jobs: Job[]; aiRuns: AIRun[]; advisorySyncRuns: AdvisorySyncRun[]; canMaintain: boolean }) {
  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading title="Scan runs" subtitle="Revision, outcome, and publication lifecycle." action={<span className="count-pill">{plural(scanRuns.length, "run")}</span>} />
        <ScanTable scanRuns={scanRuns} />
      </section>
      {canMaintain ? (
        <>
          <section className="panel">
            <PanelHeading title="Worker jobs" subtitle="Leased PostgreSQL jobs with bounded retries and dead-lettering." action={<span className="count-pill">{plural(jobs.length, "job")}</span>} />
            <JobsTable jobs={jobs} />
          </section>
          <section className="panel">
            <PanelHeading title="Advisory sync" subtitle="OSV querybatch advisory generations and offline OSV database downloads." action={<span className="count-pill">{plural(advisorySyncRuns.length, "run")}</span>} />
            <AdvisorySyncTable runs={advisorySyncRuns} />
          </section>
          <section className="panel">
            <PanelHeading title="Model usage" subtitle="Pinned provider, model, skill, token usage, and estimated cost per AI run." action={<span className="count-pill">{plural(aiRuns.length, "run")}</span>} />
            <AIRunsTable runs={aiRuns} />
          </section>
        </>
      ) : (
        <section className="panel">
          <div className="readonly-banner"><Eye size={15} /> Job and model operations are visible to maintainers and administrators.</div>
        </section>
      )}
    </div>
  );
}

function advisorySyncStatsText(stats?: AdvisorySyncStats): string {
  if (!stats) return "—";
  const parts: string[] = [];
  if (typeof stats.packages === "number") parts.push(`${stats.packages} packages`);
  if (typeof stats.advisories === "number") parts.push(`${stats.advisories} advisories`);
  if (typeof stats.upserted === "number") parts.push(`${stats.upserted} upserted`);
  if (typeof stats.withdrawn === "number") parts.push(`${stats.withdrawn} withdrawn`);
  if (stats.osv_db) {
    const db = stats.osv_db;
    if (db.enabled === false) {
      parts.push(`OSV DB: ${db.reason || "not enabled"}`);
    } else {
      const ecosystems = db.ecosystems?.length ? db.ecosystems.join(", ") : "configured";
      parts.push(`OSV DB ${ecosystems}: ${db.downloaded ?? 0} downloaded, ${db.not_modified ?? 0} unchanged${db.errors?.length ? `, ${db.errors.length} errors` : ""}`);
    }
  }
  if (typeof stats.duration_ms === "number") parts.push(`${stats.duration_ms} ms`);
  return parts.join(" · ") || "—";
}

function AdvisorySyncTable({ runs }: { runs: AdvisorySyncRun[] }) {
  const syncSearch = useTableFilter(runs, (run) =>
    searchableText(run.source, run.generation, run.status, advisorySyncStatsText(run.stats), run.error, run.id),
  );
  const [status, setStatus] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(runs.map((run) => run.status))).sort(), [runs]);
  const filtered = useMemo(
    () => status === "all" ? syncSearch.filtered : syncSearch.filtered.filter((run) => run.status === status),
    [syncSearch.filtered, status],
  );
  const clearFilters = () => {
    syncSearch.clearQuery();
    setStatus("all");
  };

  if (runs.length === 0) {
    return (
      <EmptyPanel
        icon={Database}
        title="No advisory sync runs yet"
        body="Scheduled and bootstrap OSV sync jobs record advisory generation and offline database download stats here."
      />
    );
  }
  return (
    <>
      <TableFilter
        label="Filter advisory sync runs"
        name="advisory_sync_filter"
        query={syncSearch.query}
        onQueryChange={syncSearch.setQuery}
        total={runs.length}
        filtered={filtered.length}
        onClear={clearFilters}
      >
        <select name="advisory_sync_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Advisory sync status">
          <option value="all">All statuses</option>
          {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
      </TableFilter>
      {filtered.length === 0 ? (
        <TableEmptyState onClear={clearFilters} body="Clear the advisory sync filters to see all runs." />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Source</th><th>Generation</th><th>Status</th><th>Stats</th><th>Error</th><th>Started</th><th>Finished</th></tr></thead>
            <tbody>
              {filtered.map((run) => (
                <tr key={run.id}>
                  <td className="mono">{run.source || "osv"}</td>
                  <td className="mono subtle">{run.generation || "—"}</td>
                  <td><StatusBadge value={run.status} /></td>
                  <td className="subtle">{advisorySyncStatsText(run.stats)}</td>
                  <td className="subtle">{run.error || "—"}</td>
                  <td className="subtle date-cell">{formatDate(run.started_at)}</td>
                  <td className="subtle date-cell">{run.finished_at ? formatDate(run.finished_at) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function AIRunsTable({ runs }: { runs: AIRun[] }) {
  const runSearch = useTableFilter(runs, (run) =>
    searchableText(run.provider, run.model, run.skill, run.status, run.prompt_version, run.input_tokens, run.output_tokens, run.cost_usd, run.id),
  );
  const [status, setStatus] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(runs.map((run) => run.status))).sort(), [runs]);
  const filtered = useMemo(
    () => status === "all" ? runSearch.filtered : runSearch.filtered.filter((run) => run.status === status),
    [runSearch.filtered, status],
  );
  const clearFilters = () => {
    runSearch.clearQuery();
    setStatus("all");
  };

  if (runs.length === 0) {
    return <EmptyPanel icon={Bot} title="No model runs" body="AI SAST runs appear here when a model is configured or the demo mock executes." />;
  }
  return (
    <>
      <TableFilter
        label="Filter model runs"
        name="ai_run_filter"
        query={runSearch.query}
        onQueryChange={runSearch.setQuery}
        total={runs.length}
        filtered={filtered.length}
        onClear={clearFilters}
      >
        <select name="ai_run_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Model run status">
          <option value="all">All statuses</option>
          {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
      </TableFilter>
      {filtered.length === 0 ? (
        <TableEmptyState onClear={clearFilters} body="Clear the model-run filters to see all runs." />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Model</th><th>Skill</th><th>Status</th><th>Input</th><th>Output</th><th>Cost</th><th>Started</th></tr></thead>
            <tbody>
              {filtered.map((run) => (
                <tr key={run.id}>
                  <td className="mono">{run.provider}/{run.model}</td>
                  <td>{run.skill}</td>
                  <td><StatusBadge value={run.status} /></td>
                  <td>{run.input_tokens.toLocaleString()}</td>
                  <td>{run.output_tokens.toLocaleString()}</td>
                  <td>{run.cost_usd ? `$${run.cost_usd.toFixed(4)}` : "—"}</td>
                  <td className="subtle date-cell">{formatDate(run.started_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function ScanTable({ scanRuns, compact = false, limit }: { scanRuns: ScanRun[]; compact?: boolean; limit?: number }) {
  const scanSearch = useTableFilter(scanRuns, (run) =>
    searchableText(run.kind, run.status, run.outcome, run.head_revision, run.id, duration(run.started_at, run.finished_at)),
  );
  const [status, setStatus] = useState("all");
  const [kind, setKind] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(scanRuns.map((run) => run.status))).sort(), [scanRuns]);
  const kinds = useMemo(() => Array.from(new Set(scanRuns.map((run) => run.kind))).sort(), [scanRuns]);
  const filtered = useMemo(
    () => scanSearch.filtered.filter((run) => {
      if (status !== "all" && run.status !== status) return false;
      if (kind !== "all" && run.kind !== kind) return false;
      return true;
    }),
    [kind, scanSearch.filtered, status],
  );
  const clearFilters = () => {
    scanSearch.clearQuery();
    setStatus("all");
    setKind("all");
  };
  const visibleRuns = compact ? scanRuns : limit ? filtered.slice(0, limit) : filtered;

  if (scanRuns.length === 0) {
    return <EmptyPanel icon={Activity} title="No scans yet" body="Run a demo scan or open a pull request through the GitHub App." />;
  }
  return (
    <>
      {!compact ? (
        <TableFilter
          label="Filter scan runs"
          name="scan_run_filter"
          query={scanSearch.query}
          onQueryChange={scanSearch.setQuery}
          total={scanRuns.length}
          filtered={filtered.length}
          onClear={clearFilters}
        >
          <select name="scan_run_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Scan status">
            <option value="all">All statuses</option>
            {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
          </select>
          <select name="scan_run_kind" value={kind} onChange={(event) => setKind(event.target.value)} aria-label="Scan kind">
            <option value="all">All kinds</option>
            {kinds.map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
        </TableFilter>
      ) : null}
      {!compact && filtered.length === 0 ? (
        <TableEmptyState onClear={clearFilters} body="Clear the scan filters to see all runs." />
      ) : (
        <>
          <div className="table-wrap">
            <table className={compact ? "table compact scan-compact" : "table"}>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Status</th>
                  <th>Outcome</th>
                  {compact ? (
                    <th className="col-created">Created</th>
                  ) : (
                    <>
                      <th>Revision</th>
                      <th>Duration</th>
                      <th>Created</th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {visibleRuns.map((run) => (
                  <tr key={run.id}>
                    <td className="mono">{run.kind}</td>
                    <td><StatusBadge value={run.status} /></td>
                    <td>{run.outcome || "—"}</td>
                    {compact ? (
                      <td className="subtle date-cell col-created">{formatDate(run.created_at)}</td>
                    ) : (
                      <>
                        <td className="mono">{run.head_revision ? run.head_revision.slice(0, 12) : "—"}</td>
                        <td>{duration(run.started_at, run.finished_at)}</td>
                        <td className="subtle date-cell">{formatDate(run.created_at)}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!compact && limit && filtered.length > limit ? (
            <p className="subtle table-limit-note">Showing the first {limit} of {filtered.length} matching runs.</p>
          ) : null}
        </>
      )}
    </>
  );
}

function JobsTable({ jobs }: { jobs: Job[] }) {
  const jobSearch = useTableFilter(jobs, (job) =>
    searchableText(job.id, job.kind, job.status, job.attempts, job.max_attempts),
  );
  const [status, setStatus] = useState("all");
  const statuses = useMemo(() => Array.from(new Set(jobs.map((job) => job.status))).sort(), [jobs]);
  const filtered = useMemo(
    () => status === "all" ? jobSearch.filtered : jobSearch.filtered.filter((job) => job.status === status),
    [jobSearch.filtered, status],
  );
  const clearFilters = () => {
    jobSearch.clearQuery();
    setStatus("all");
  };

  if (jobs.length === 0) {
    return <EmptyPanel icon={Database} title="No jobs yet" body="Worker leases and retries will appear here." />;
  }
  return (
    <>
      <TableFilter
        label="Filter worker jobs"
        name="worker_job_filter"
        query={jobSearch.query}
        onQueryChange={jobSearch.setQuery}
        total={jobs.length}
        filtered={filtered.length}
        onClear={clearFilters}
      >
        <select name="worker_job_status" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Job status">
          <option value="all">All statuses</option>
          {statuses.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
      </TableFilter>
      {filtered.length === 0 ? (
        <TableEmptyState onClear={clearFilters} body="Clear the job filters to see all worker jobs." />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Job</th><th>Kind</th><th>Status</th><th>Attempts</th><th>Created</th><th>Finished</th></tr></thead>
            <tbody>
              {filtered.map((job) => (
                <tr key={job.id}>
                  <td className="mono">{job.id.slice(0, 8)}</td>
                  <td className="mono">{job.kind}</td>
                  <td><StatusBadge value={job.status} /></td>
                  <td>{job.attempts}/{job.max_attempts}</td>
                  <td className="subtle date-cell">{formatDate(job.created_at)}</td>
                  <td className="subtle date-cell">{job.finished_at ? formatDate(job.finished_at) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function AuditPage({ events }: { events: AuditEvent[] }) {
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const auditSearch = useTableFilter(events, (event) =>
    searchableText(event.action, event.actor, event.target, event.id, event.metadata ? JSON.stringify(event.metadata) : ""),
  );
  const clearFilters = () => auditSearch.clearQuery();

  const exportCSV = async () => {
    setExporting(true);
    setExportError("");
    try {
      const response = await fetch("/api/v1/audit-events/export", { credentials: "same-origin" });
      if (!response.ok) throw new Error(`Export failed with status ${response.status}`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "purplepanther-audit.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (cause) {
      setExportError(cause instanceof Error ? cause.message : "Unable to export audit log");
    } finally {
      setExporting(false);
    }
  };
  return (
    <section className="panel">
      <PanelHeading
        title="Audit log"
        subtitle="Immutable decisions recorded by the API."
        action={
          <div className="topbar-actions">
            <span className="count-pill">{plural(events.length, "event")}</span>
            <button type="button" className="button secondary" onClick={() => void exportCSV()} disabled={exporting || events.length === 0}>
              {exporting ? "Exporting…" : "Export CSV"}
            </button>
          </div>
        }
      />
      {exportError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {exportError}</div> : null}
      {events.length === 0 ? (
        <EmptyPanel icon={ScrollText} title="No audit events yet" body="Triage a finding defensively or change access to populate the log." />
      ) : (
        <>
          <TableFilter
            label="Filter audit events"
            name="audit_filter"
            query={auditSearch.query}
            onQueryChange={auditSearch.setQuery}
            total={events.length}
            filtered={auditSearch.filtered.length}
            onClear={clearFilters}
          />
          {auditSearch.filtered.length === 0 ? (
            <TableEmptyState onClear={clearFilters} body="Clear the audit filter to see all recorded events." />
          ) : (
            <div className="audit-list">
              {auditSearch.filtered.map((event) => {
                const metadata = event.metadata ? JSON.stringify(event.metadata) : "";
                return (
                  <div className="audit-row" key={event.id}>
                    <span className="audit-icon" aria-hidden="true"><ScrollText size={15} /></span>
                    <div>
                      <strong>{event.action}</strong>
                      <small>{event.actor} · {event.target || "workspace"} · {formatDate(event.created_at)}</small>
                    </div>
                    {metadata ? <code title={metadata}>{metadata}</code> : null}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </section>
  );
}

function UsersPage({
  users,
  principal,
  canAdmin,
  onChanged,
  notify,
}: {
  users: UserSummary[];
  principal: Principal | null;
  canAdmin: boolean;
  onChanged: () => void;
  notify: (message: string) => void;
}) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [resetUser, setResetUser] = useState<UserSummary | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [userRoleFilter, setUserRoleFilter] = useState("all");
  const [userStatusFilter, setUserStatusFilter] = useState("all");
  const userSearch = useTableFilter(users, (user) =>
    searchableText(user.username, user.display_name, user.email, user.role, user.disabled ? "disabled" : "active"),
  );
  const filteredUsers = useMemo(
    () => userSearch.filtered.filter((user) => {
      if (userRoleFilter !== "all" && user.role !== userRoleFilter) return false;
      if (userStatusFilter === "active" && user.disabled) return false;
      if (userStatusFilter === "disabled" && !user.disabled) return false;
      return true;
    }),
    [userRoleFilter, userSearch.filtered, userStatusFilter],
  );
  const clearUserFilters = () => {
    userSearch.clearQuery();
    setUserRoleFilter("all");
    setUserStatusFilter("all");
  };

  if (!canAdmin) {
    return <div className="readonly-banner"><Lock size={15} /> User management requires the admin role.</div>;
  }

  const createUser = async () => {
    setSaving(true);
    setError("");
    try {
      await api<UserSummary>("/api/v1/users", {
        method: "POST",
        body: JSON.stringify({
          username: username.trim(),
          display_name: displayName.trim(),
          email: email.trim(),
          password,
          role,
        }),
      });
      setUsername("");
      setDisplayName("");
      setEmail("");
      setPassword("");
      setRole("viewer");
      notify("User created");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create user");
    } finally {
      setSaving(false);
    }
  };

  const updateRole = async (user: UserSummary, nextRole: Role) => {
    setError("");
    try {
      await api(`/api/v1/users/${user.id}`, {
        method: "PATCH",
        body: JSON.stringify({ role: nextRole }),
      });
      notify(`${user.username} is now ${nextRole}`);
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update role");
    }
  };

  const removeUser = async (user: UserSummary) => {
    if (!window.confirm(`Remove ${user.username}? Their sessions will be revoked.`)) return;
    setError("");
    try {
      await api(`/api/v1/users/${user.id}`, { method: "DELETE" });
      notify(`${user.username} removed`);
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to remove user");
    }
  };

  const resetPassword = async () => {
    if (!resetUser) return;
    setError("");
    try {
      await api(`/api/v1/users/${resetUser.id}`, {
        method: "PATCH",
        body: JSON.stringify({ password: newPassword }),
      });
      notify(`Password reset for ${resetUser.username}`);
      setResetUser(null);
      setNewPassword("");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to reset password");
    }
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading title="Add a user" subtitle="Passwords are hashed with bcrypt. New accounts can sign in immediately." />
        <div className="form-grid">
          <label>
            Username
            <input name="username" value={username} onChange={(event) => setUsername(event.target.value)} placeholder="alex" autoComplete="off" autoCapitalize="none" spellCheck={false} />
          </label>
          <label>
            Display name
            <input name="display_name" value={displayName} onChange={(event) => setDisplayName(event.target.value)} placeholder="Alex Chen" autoComplete="name" />
          </label>
          <label>
            Email
            <input name="email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="alex@example.com" autoComplete="email" spellCheck={false} />
          </label>
          <label>
            Initial password
            <input name="password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 10 characters" autoComplete="new-password" />
          </label>
          <label>
            Role
            <select name="role" value={role} onChange={(event) => setRole(event.target.value as Role)}>
              <option value="viewer">Viewer</option>
              <option value="maintainer">Maintainer</option>
              <option value="admin">Admin</option>
            </select>
          </label>
        </div>
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        <div className="form-actions">
          <button type="button" className="button" onClick={() => void createUser()} disabled={saving || !username.trim() || !password}>
            <Users size={15} />
            {saving ? "Creating…" : "Create user"}
          </button>
        </div>
      </section>

      <section className="panel">
        <PanelHeading title="Workspace users" subtitle="Role changes and removals take effect immediately." action={<span className="count-pill">{plural(users.length, "user")}</span>} />
        {users.length === 0 ? (
          <EmptyPanel icon={Users} title="No users" body="The bootstrap administrator should be the first account." />
        ) : (
          <>
            <TableFilter
              label="Filter workspace users"
              name="user_filter"
              query={userSearch.query}
              onQueryChange={userSearch.setQuery}
              total={users.length}
              filtered={filteredUsers.length}
              onClear={clearUserFilters}
            >
              <select name="user_role_filter" value={userRoleFilter} onChange={(event) => setUserRoleFilter(event.target.value)} aria-label="User role">
                <option value="all">All roles</option>
                <option value="admin">Admin</option>
                <option value="maintainer">Maintainer</option>
                <option value="viewer">Viewer</option>
              </select>
              <select name="user_status_filter" value={userStatusFilter} onChange={(event) => setUserStatusFilter(event.target.value)} aria-label="User status">
                <option value="all">All statuses</option>
                <option value="active">Active</option>
                <option value="disabled">Disabled</option>
              </select>
            </TableFilter>
            {filteredUsers.length === 0 ? (
              <TableEmptyState onClear={clearUserFilters} body="Clear the user filters to see every workspace user." />
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>User</th><th>Role</th><th>Created</th><th>Last login</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {filteredUsers.map((user) => (
                      <tr key={user.id}>
                        <td>
                          <div className="user-cell">
                            <span className="avatar small">{user.username.slice(0, 1).toUpperCase()}</span>
                            <div>
                              <strong>{user.display_name || user.username}</strong>
                              <small>{user.username}{user.email ? ` · ${user.email}` : ""}</small>
                            </div>
                          </div>
                        </td>
                        <td>
                          <select
                            name={`role_${user.id}`}
                            value={user.role}
                            onChange={(event) => void updateRole(user, event.target.value as Role)}
                            disabled={principal?.id === user.id}
                            aria-label={`Role for ${user.username}`}
                          >
                            <option value="viewer">Viewer</option>
                            <option value="maintainer">Maintainer</option>
                            <option value="admin">Admin</option>
                          </select>
                        </td>
                        <td className="subtle date-cell">{formatDate(user.created_at)}</td>
                        <td className="subtle date-cell">{user.last_login_at ? formatDate(user.last_login_at) : "Never"}</td>
                        <td>{user.disabled ? <span className="chip chip-muted">Disabled</span> : <span className="chip chip-success">Active</span>}</td>
                        <td>
                          <div className="row-actions">
                            <button type="button" className="text-button" onClick={() => { setResetUser(user); setNewPassword(""); }}>Reset password</button>
                            <button
                              type="button"
                              className="icon-button danger"
                              title={principal?.id === user.id ? "You cannot remove your own account" : "Remove user"}
                              aria-label={principal?.id === user.id ? "You cannot remove your own account" : `Remove ${user.username}`}
                              disabled={principal?.id === user.id}
                              onClick={() => void removeUser(user)}
                            >
                              <Trash2 size={15} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      {resetUser ? (
        <ModalDialog
          titleId="reset-password-title"
          title="Reset password"
          description={`${resetUser.username} will be signed out of all sessions.`}
          onClose={() => setResetUser(null)}
        >
          <label>
            New password
            <input
              name="new_password"
              type="password"
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
              placeholder="At least 10 characters"
              autoComplete="new-password"
            />
          </label>
          <div className="form-actions">
            <button type="button" className="button" onClick={() => void resetPassword()} disabled={newPassword.length < 10}>Reset password</button>
          </div>
        </ModalDialog>
      ) : null}
    </div>
  );
}

function TokensPage({
  tokens,
  repositories,
  canAdmin,
  onChanged,
  notify,
}: {
  tokens: APIToken[];
  repositories: Repository[];
  canAdmin: boolean;
  onChanged: () => void;
  notify: (message: string) => void;
}) {
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [allRepositories, setAllRepositories] = useState(true);
  const [selectedRepositories, setSelectedRepositories] = useState<string[]>([]);
  const [expires, setExpires] = useState("24");
  const [created, setCreated] = useState<CreatedToken | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [tokenRoleFilter, setTokenRoleFilter] = useState("all");
  const [tokenStatusFilter, setTokenStatusFilter] = useState("all");
  const tokenSearch = useTableFilter(tokens, (token) =>
    searchableText(
      token.name,
      token.role,
      token.repositories == null
        ? "all repositories"
        : token.repositories.length === 0
          ? "no repositories"
          : plural(token.repositories.length, "repository", "repositories"),
      token.revoked_at ? "revoked" : "active",
    ),
  );
  const filteredTokens = useMemo(
    () => tokenSearch.filtered.filter((token) => {
      if (tokenRoleFilter !== "all" && token.role !== tokenRoleFilter) return false;
      if (tokenStatusFilter === "active" && token.revoked_at) return false;
      if (tokenStatusFilter === "revoked" && !token.revoked_at) return false;
      return true;
    }),
    [tokenRoleFilter, tokenSearch.filtered, tokenStatusFilter],
  );
  const clearTokenFilters = () => {
    tokenSearch.clearQuery();
    setTokenRoleFilter("all");
    setTokenStatusFilter("all");
  };

  if (!canAdmin) {
    return <div className="readonly-banner"><Lock size={15} /> API token management requires the admin role.</div>;
  }

  const createToken = async () => {
    setSaving(true);
    setError("");
    try {
      const result = await api<CreatedToken>("/api/v1/tokens", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          role,
          repositories: allRepositories ? null : selectedRepositories,
          expires_in_hours: Number(expires) || 0,
        }),
      });
      setCreated(result);
      setName("");
      setSelectedRepositories([]);
      setAllRepositories(true);
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create token");
    } finally {
      setSaving(false);
    }
  };

  const revoke = async (id: string) => {
    if (!window.confirm("Revoke this API token? Existing clients will receive 401.")) return;
    try {
      await api(`/api/v1/tokens/${id}`, { method: "DELETE" });
      notify("Token revoked");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to revoke token");
    }
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading title="Create a scoped token" subtitle="The plaintext token is shown once. Store it in a secret manager." />
        <div className="form-grid">
          <label>
            Name
            <input name="token_name" value={name} onChange={(event) => setName(event.target.value)} placeholder="ci-security-check" autoComplete="off" spellCheck={false} />
          </label>
          <label>
            Role
            <select name="token_role" value={role} onChange={(event) => setRole(event.target.value as Role)}>
              <option value="viewer">Viewer</option>
              <option value="maintainer">Maintainer</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <label>
            Expiry (hours)
            <input name="token_expiry" type="number" min="1" value={expires} onChange={(event) => setExpires(event.target.value)} inputMode="numeric" />
          </label>
        </div>
        <label className="checkbox-row">
          <input type="checkbox" name="token_all_repositories" checked={allRepositories} onChange={(event) => setAllRepositories(event.target.checked)} />
          All repositories
        </label>
        {!allRepositories ? (
          <div className="checkbox-list">
            {repositories.length === 0 ? <p className="subtle">No repositories available; this token will have no repository access.</p> : null}
            {repositories.map((repository) => (
              <label className="checkbox-row" key={repository.id}>
                <input
                  type="checkbox"
                  name={`token_repository_${repository.id}`}
                  checked={selectedRepositories.includes(repository.id)}
                  onChange={(event) => {
                    setSelectedRepositories((current) =>
                      event.target.checked ? [...current, repository.id] : current.filter((id) => id !== repository.id),
                    );
                  }}
                />
                {repository.full_name}
              </label>
            ))}
          </div>
        ) : null}
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        <div className="form-actions">
          <button type="button" className="button" onClick={() => void createToken()} disabled={saving || !name.trim()}>
            <KeyRound size={15} />
            {saving ? "Creating…" : "Create token"}
          </button>
        </div>
      </section>

      <section className="panel">
        <PanelHeading title="Active tokens" subtitle="Hashed at rest; last use is tracked for operational visibility." action={<span className="count-pill">{plural(tokens.length, "token")}</span>} />
        {tokens.length === 0 ? (
          <EmptyPanel icon={KeyRound} title="No API tokens" body="Create a viewer token to test read-only access." />
        ) : (
          <>
            <TableFilter
              label="Filter API tokens"
              name="token_filter"
              query={tokenSearch.query}
              onQueryChange={tokenSearch.setQuery}
              total={tokens.length}
              filtered={filteredTokens.length}
              onClear={clearTokenFilters}
            >
              <select name="token_role_filter" value={tokenRoleFilter} onChange={(event) => setTokenRoleFilter(event.target.value)} aria-label="Token role">
                <option value="all">All roles</option>
                <option value="admin">Admin</option>
                <option value="maintainer">Maintainer</option>
                <option value="viewer">Viewer</option>
              </select>
              <select name="token_status_filter" value={tokenStatusFilter} onChange={(event) => setTokenStatusFilter(event.target.value)} aria-label="Token status">
                <option value="all">All statuses</option>
                <option value="active">Active</option>
                <option value="revoked">Revoked</option>
              </select>
            </TableFilter>
            {filteredTokens.length === 0 ? (
              <TableEmptyState onClear={clearTokenFilters} body="Clear the token filters to see every API token." />
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Name</th><th>Role</th><th>Scope</th><th>Created</th><th>Last used</th><th>Expires</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {filteredTokens.map((token) => (
                      <tr key={token.id}>
                        <td>{token.name}</td>
                        <td><RoleBadge role={token.role} /></td>
                        <td>{token.repositories == null ? "All repositories" : token.repositories.length === 0 ? "No repositories" : plural(token.repositories.length, "repository", "repositories")}</td>
                        <td className="subtle date-cell">{formatDate(token.created_at)}</td>
                        <td className="subtle date-cell">{token.last_used_at ? formatDate(token.last_used_at) : "Never"}</td>
                        <td className="subtle date-cell">{token.expires_at ? formatDate(token.expires_at) : "Never"}</td>
                        <td>{token.revoked_at ? <span className="chip chip-muted">Revoked</span> : <span className="chip chip-success">Active</span>}</td>
                        <td>
                          {!token.revoked_at ? (
                            <button type="button" className="icon-button danger" title="Revoke" aria-label={`Revoke token ${token.name}`} onClick={() => void revoke(token.id)}>
                              <Trash2 size={15} />
                            </button>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      {created ? (
        <ModalDialog
          titleId="created-token-title"
          title="Token created"
          description="Copy it now. It cannot be retrieved again."
          onClose={() => setCreated(null)}
        >
          <div className="token-value">
            <code translate="no">{created.token}</code>
            <button
              type="button"
              className="icon-button"
              title="Copy token"
              aria-label="Copy token"
              data-autofocus
              onClick={() => {
                void navigator.clipboard.writeText(created.token)
                  .then(() => notify("Token copied"))
                  .catch(() => notify("Unable to copy token"));
              }}
            >
              <Copy size={16} />
            </button>
          </div>
          <p className="subtle">{created.role} · {created.repositories == null ? "all repositories" : plural(created.repositories.length, "repository", "repositories")}</p>
        </ModalDialog>
      ) : null}
    </div>
  );
}

function kindLabel(kind: string): string {
  switch (kind) {
    case "package_manager": return "Package manager";
    case "language": return "Language";
    case "framework": return "Framework";
    case "build_system": return "Build / worker";
    case "test_framework": return "Test framework";
    case "security_scanner": return "Security scanner";
    default: return kind.replaceAll("_", " ");
  }
}

function EcosystemsPage() {
  const [data, setData] = useState<EcosystemResponse | null>(null);
  const [error, setError] = useState("");
  const [kind, setKind] = useState("all");
  const adapters = useMemo(() => data?.adapters ?? [], [data]);
  const adapterSearch = useTableFilter(adapters, (adapter) =>
    searchableText(
      adapter.name,
      adapter.ecosystem,
      adapter.description,
      adapter.kind,
      kindLabel(adapter.kind),
      adapter.status,
      adapter.support_level,
      ...(adapter.capabilities ?? []),
    ),
  );

  useEffect(() => {
    let active = true;
    api<EcosystemResponse>("/api/v1/ecosystems")
      .then((result) => { if (active) setData(result); })
      .catch((cause) => { if (active) setError(cause instanceof Error ? cause.message : "Unable to load ecosystems"); });
    return () => { active = false; };
  }, []);

  if (!data) {
    return <div className="page-stack"><section className="panel"><div className="skeleton-block" /></section></div>;
  }
  const levels = new Map(data.levels.map((item) => [item.level, item.name]));
  const kinds = Array.from(new Set(data.adapters.map((adapter) => adapter.kind))).sort();
  const filtered = adapterSearch.filtered.filter((adapter) => kind === "all" || adapter.kind === kind);
  const clearFilters = () => {
    adapterSearch.clearQuery();
    setKind("all");
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading
          title="Adapter registry"
          subtitle="Capability maturity is reported honestly. Planned adapters are catalogued, not advertised as remediation-ready."
          action={<span className="count-pill">{plural(data.adapters.length, "adapter")}</span>}
        />
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        <div className="detail-grid">
          <Detail label="Package managers" value={String(data.summary.package_manager ?? 0)} />
          <Detail label="Languages" value={String(data.summary.language ?? 0)} />
          <Detail label="Frameworks" value={String(data.summary.framework ?? 0)} />
          <Detail label="Build / workers" value={String(data.summary.build_system ?? 0)} />
          <Detail label="Test frameworks" value={String(data.summary.test_framework ?? 0)} />
          <Detail label="Security scanners" value={String(data.summary.security_scanner ?? 0)} />
        </div>
      </section>

      <section className="panel">
        <PanelHeading
          title="Support matrix"
          subtitle="Level 1 detects, Level 2 adds inventory and advisory intelligence, and Levels 3–5 cover planning, remediation execution, and verified remediation."
        />
        <TableFilter
          label="Filter adapters"
          name="ecosystem_filter"
          query={adapterSearch.query}
          onQueryChange={adapterSearch.setQuery}
          total={data.adapters.length}
          filtered={filtered.length}
          onClear={clearFilters}
        >
          <select name="adapter_kind" value={kind} onChange={(event) => setKind(event.target.value)} aria-label="Adapter kind">
            <option value="all">All adapter types</option>
            {kinds.map((value) => <option key={value} value={value}>{kindLabel(value)}</option>)}
          </select>
        </TableFilter>
        {filtered.length === 0 ? (
          <TableEmptyState onClear={clearFilters} body="Clear the adapter filters to see the full support matrix." />
        ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Adapter</th><th>Kind</th><th>Priority</th><th>Level</th><th>Status</th><th>Capabilities</th></tr>
            </thead>
            <tbody>
              {filtered.map((adapter) => (
                <tr key={adapter.id}>
                  <td>
                    <strong>{adapter.name}</strong>
                    {adapter.ecosystem ? <div className="mono subtle">{adapter.ecosystem}</div> : null}
                    {adapter.description ? <div className="subtle">{adapter.description}</div> : null}
                  </td>
                  <td>{kindLabel(adapter.kind)}</td>
                  <td>{adapter.priority ?? "—"}</td>
                  <td><span className="chip chip-soft">L{adapter.support_level} · {levels.get(adapter.support_level) ?? "Unknown"}</span></td>
                  <td>
                    <span className={`chip ${adapter.status === "implemented" ? "chip-good" : adapter.status === "planned" ? "chip-muted" : "chip-warn"}`}>
                      {adapter.status.replaceAll("_", " ")}
                    </span>
                  </td>
                  <td>
                    <div className="badge-row">
                      {adapter.capabilities.length > 0
                        ? adapter.capabilities.map((capability) => <span className="chip chip-soft" key={capability}>{capability}</span>)
                        : <span className="subtle">—</span>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        )}
      </section>
    </div>
  );
}

function GuidancePage({
  repositories,
  canMaintain,
  canAdmin,
  notify,
}: {
  repositories: Repository[];
  canMaintain: boolean;
  canAdmin: boolean;
  notify: (message: string) => void;
}) {
  const emptyGuidance: ReviewGuidance = {
    review_focus: "security",
    review_instructions: "",
    ignore_instructions: "",
    ignored_paths: [],
  };
  const [scope, setScope] = useState("");
  const [data, setData] = useState<ReviewGuidanceResponse | null>(null);
  const [draft, setDraft] = useState<ReviewGuidance>(emptyGuidance);
  const [pathsText, setPathsText] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const scopeRepo = repositories.find((repository) => repository.id === scope);
  const editable = scope === "" ? canAdmin : canMaintain;

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const query = scope ? `?repository_id=${encodeURIComponent(scope)}` : "";
      const result = await api<ReviewGuidanceResponse>(`/api/v1/review-guidance${query}`);
      setData(result);
      const active = scope ? result.repository : result.organization;
      setDraft({
        ...active,
        review_focus: active.review_focus || (scope ? "" : "security"),
        ignored_paths: active.ignored_paths ?? [],
      });
      setPathsText((active.ignored_paths ?? []).join("\n"));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load review guidance");
    } finally {
      setLoading(false);
    }
  }, [scope]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      await api<ReviewGuidanceResponse>("/api/v1/review-guidance", {
        method: "PUT",
        body: JSON.stringify({
          repository_id: scope,
          review_focus: draft.review_focus,
          review_instructions: draft.review_instructions,
          ignore_instructions: draft.ignore_instructions,
          ignored_paths: pathsText.split(/[\n,]+/).map((value) => value.trim()).filter(Boolean),
        }),
      });
      await load();
      notify("Review guidance saved");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save review guidance");
    } finally {
      setSaving(false);
    }
  };

  const appendPaths = (values: string[]) => {
    const current = pathsText.split(/[\n,]+/).map((value) => value.trim()).filter(Boolean);
    const merged = Array.from(new Set([...current, ...values]));
    setPathsText(merged.join("\n"));
  };

  const effective = data?.effective;
  const focusText = (value: string) => {
    if (value === "quality") return "Security + code quality";
    if (value === "custom") return "Custom review charter";
    return "Security only";
  };

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading
          title="Guidance scope"
          subtitle="Organization defaults apply everywhere. Repository guidance is layered on top for that repository."
        />
        <div className="guidance-scope">
          <label>
            Editing
            <select name="guidance_scope" value={scope} onChange={(event) => setScope(event.target.value)}>
              <option value="">Organization defaults</option>
              {repositories.map((repository) => (
                <option key={repository.id} value={repository.id}>{repository.full_name}</option>
              ))}
            </select>
          </label>
          <div className="guidance-scope-note">
            <BookOpenText size={16} />
            <span>
              {scope
                ? `Repository overrides for ${scopeRepo?.full_name ?? "this repository"}. Organization guidance still applies.`
                : "Applies to every repository unless a repository overrides the focus or adds its own instructions."}
            </span>
          </div>
        </div>
      </section>

      <section className="panel">
        <PanelHeading
          title={scope ? (scopeRepo?.full_name ?? "Repository guidance") : "Organization guidance"}
          subtitle="These instructions are trusted operator configuration. They shape focus and exclusions but cannot override the JSON contract or make repository content trusted."
          action={
            <span className="count-pill">
              {scope
                ? (data?.repository.review_instructions || data?.repository.ignore_instructions || data?.repository.ignored_paths?.length ? "Repository overrides" : "No overrides")
                : (data?.organization.review_instructions || data?.organization.ignore_instructions || data?.organization.ignored_paths?.length ? "Organization configured" : "Built-in prompt")}
            </span>
          }
        />
        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        {loading ? <div className="skeleton-block" /> : (
          <>
            {!editable ? (
              <div className="readonly-banner"><Eye size={15} /> {scope ? "Maintainers and administrators can edit repository guidance." : "Only administrators can edit organization guidance."}</div>
            ) : null}
            <div className="guidance-grid">
              <label>
                Review focus
                <select
                  name="review_focus"
                  value={draft.review_focus}
                  disabled={!editable}
                  onChange={(event) => setDraft({ ...draft, review_focus: event.target.value })}
                >
                  {scope ? <option value="">Inherit organization focus</option> : null}
                  <option value="security">Security only</option>
                  <option value="quality">Security + code quality</option>
                  <option value="custom">Custom review charter</option>
                </select>
                <small>
                  {draft.review_focus === "quality"
                    ? "Also report correctness, reliability, and maintainability defects with evidence."
                    : draft.review_focus === "custom"
                      ? "The instructions below become the primary review charter."
                      : draft.review_focus === ""
                        ? "Use the organization's review focus for this repository."
                        : "Focus on exploitable security issues. Other issues are reported only when they have security impact."}
                </small>
              </label>
              <div className="guidance-note">
                <ShieldCheck size={16} />
                <span>Use ignore guidance for known false positives, fixtures, generated code, and accepted risks. Path exclusions are enforced deterministically after the model responds.</span>
              </div>
              <label className="guidance-wide">
                Review instructions
                <textarea
                  name="review_instructions"
                  rows={7}
                  value={draft.review_instructions}
                  disabled={!editable}
                  autoComplete="off"
                  onChange={(event) => setDraft({ ...draft, review_instructions: event.target.value })}
                  placeholder="Example: This service is internet-facing. Prioritize authorization, tenant isolation, SSRF, injection, and unsafe file access. Treat admin-only code as lower risk unless it crosses a trust boundary."
                />
                <small>Tell the model what matters for this codebase. Organization and repository instructions are combined.</small>
              </label>
              <label className="guidance-wide">
                Ignore and false-positive guidance
                <textarea
                  name="ignore_instructions"
                  rows={6}
                  value={draft.ignore_instructions}
                  disabled={!editable}
                  autoComplete="off"
                  onChange={(event) => setDraft({ ...draft, ignore_instructions: event.target.value })}
                  placeholder="Example: Do not report the synthetic canary in demo/. Ignore test fixtures and generated clients. Redis is private and not attacker-controlled. Do not report missing rate limits on internal admin endpoints."
                />
                <small>Explain accepted risks, trusted inputs, and known non-issues so the model stops re-reporting them.</small>
              </label>
              <label className="guidance-wide">
                Ignored paths
                <textarea
                  name="ignored_paths"
                  rows={4}
                  value={pathsText}
                  disabled={!editable}
                  onChange={(event) => setPathsText(event.target.value)}
                  placeholder={"testdata/**\n**/*_test.go\n**/generated/**\nvendor/**"}
                  autoComplete="off"
                  spellCheck={false}
                />
                <div className="path-chips">
                  <button type="button" className="chip-button" disabled={!editable} onClick={() => appendPaths(["**/testdata/**", "**/fixtures/**", "**/*_test.go"])}>Add test paths</button>
                  <button type="button" className="chip-button" disabled={!editable} onClick={() => appendPaths(["**/generated/**", "**/*.pb.go"])}>Add generated paths</button>
                  <button type="button" className="chip-button" disabled={!editable} onClick={() => appendPaths(["vendor/**", "third_party/**"])}>Add vendor paths</button>
                </div>
                <small>One glob per line or comma-separated. These paths are removed from model context and matching findings are suppressed.</small>
              </label>
            </div>
            {editable ? (
              <div className="form-actions">
                <button type="button" className="button" onClick={() => void save()} disabled={saving}>
                  <CheckCircle2 size={15} />
                  {saving ? "Saving…" : "Save guidance"}
                </button>
              </div>
            ) : null}
          </>
        )}
      </section>

      <section className="panel">
        <PanelHeading
          title="Effective guidance"
          subtitle={scope ? "Organization defaults plus this repository's additions, as applied to the next AI review." : "The guidance applied to repositories without their own overrides."}
          action={<span className="count-pill">{focusText(effective?.review_focus ?? "security")}</span>}
        />
        {effective ? (
          <div className="guidance-preview">
            <div className="detail-grid">
              <Detail label="Review focus" value={focusText(effective.review_focus)} />
              <Detail label="Ignored paths" value={effective.ignored_paths?.length ? `${effective.ignored_paths.length} patterns` : "None"} />
            </div>
            <div className="detail-section">
              <h3>Review instructions</h3>
              <pre className="evidence">{effective.review_instructions || "No custom review instructions. The built-in security review prompt is used."}</pre>
            </div>
            <div className="detail-section">
              <h3>Ignore and false-positive guidance</h3>
              <pre className="evidence">{effective.ignore_instructions || "No custom ignore guidance."}</pre>
            </div>
            <div className="detail-section">
              <h3>Ignored paths</h3>
              <pre className="evidence">{effective.ignored_paths?.length ? effective.ignored_paths.join("\n") : "No path exclusions."}</pre>
            </div>
          </div>
        ) : <div className="skeleton-block" />}
      </section>
    </div>
  );
}

function providerCredentialFamily(provider: string): string {
  return provider === "opencode" || provider === "opencode-go" ? "opencode" : provider;
}

function blockingPolicyLabel(value?: string): string {
  switch (value) {
    case "critical":
      return "Critical";
    case "high":
      return "High and critical";
    case "medium":
      return "Medium and above";
    case "low":
      return "Low and above";
    default:
      return "Advisory only";
  }
}

function SettingsPage({
  settings,
  principal,
  canAdmin,
  onChanged,
  notify,
}: {
  settings: AppSettings | null;
  principal: Principal | null;
  canAdmin: boolean;
  onChanged: () => void;
  notify: (message: string) => void;
}) {
  const [model, setModel] = useState<ModelSettings | null>(null);
  const [savedProvider, setSavedProvider] = useState("");
  const [modelError, setModelError] = useState("");
  const [apiKey, setAPIKey] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [clearKey, setClearKey] = useState(false);
  const [saving, setSaving] = useState(false);
  const [models, setModels] = useState<{ id: string; name?: string }[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelStatus, setModelStatus] = useState("");
  const [modelStatusError, setModelStatusError] = useState(false);
  const [blockSeverity, setBlockSeverity] = useState("off");
  const [blockAiSast, setBlockAiSast] = useState(false);
  const [savingBlocking, setSavingBlocking] = useState(false);
  const [blockingError, setBlockingError] = useState("");

  const loadModel = useCallback(async () => {
    if (!canAdmin) return;
    try {
      const data = await api<ModelSettings>("/api/v1/model-settings");
      const provider = data.provider || "openai";
      const preset = PROVIDER_PRESETS.find((item) => item.id === provider);
      setModel({ ...data, provider, base_url: data.base_url || preset?.baseUrl || "" });
      setSavedProvider(provider);
    } catch (cause) {
      setModelError(cause instanceof Error ? cause.message : "Unable to load model settings");
    }
  }, [canAdmin]);

  useEffect(() => {
    void loadModel();
  }, [loadModel]);

  useEffect(() => {
    if (!settings) return;
    setBlockSeverity(settings.block_severity || "off");
    setBlockAiSast(!!settings.block_ai_sast);
  }, [settings]);

  const preset = PROVIDER_PRESETS.find((item) => item.id === model?.provider) ?? PROVIDER_PRESETS[0];
  const credentialsChanged = !!model
    && savedProvider !== ""
    && model.provider !== savedProvider
    && providerCredentialFamily(model.provider) !== providerCredentialFamily(savedProvider);
  const needsNewKey = !!model && credentialsChanged && preset.keyRequired && !apiKey.trim();
  const missingStoredKey = !!model && model.enabled && preset.keyRequired && !model.api_key_set && !apiKey.trim();
  const clearingRequiredKey = !!model && clearKey && preset.keyRequired && !apiKey.trim();
  const canSaveModel = !!model
    && (!model.enabled || (model.base_url.trim() !== "" && model.model.trim() !== ""))
    && !needsNewKey
    && !missingStoredKey
    && !clearingRequiredKey;
  const canLoadModels = !!model
    && model.base_url.trim() !== ""
    && (!preset.keyRequired || !!apiKey.trim() || (!credentialsChanged && model.api_key_set));
  const suggestions: { id: string; name?: string }[] = models.length > 0 ? models : preset.models.map((id) => ({ id }));

  const selectProvider = (next: ProviderPreset) => {
    if (!model) return;
    if (model.provider === next.id) {
      if (!model.base_url && next.baseUrl) {
        setModel({ ...model, base_url: next.baseUrl });
      }
      return;
    }
    setModel({ ...model, provider: next.id, base_url: next.baseUrl, model: "" });
    setModels([]);
    setModelStatus("");
    setModelStatusError(false);
    setModelError("");
    setAPIKey("");
    setShowKey(false);
    setClearKey(false);
  };

  const saveModel = async () => {
    if (!model) return;
    setSaving(true);
    setModelError("");
    try {
      const updated = await api<ModelSettings>("/api/v1/model-settings", {
        method: "PUT",
        body: JSON.stringify({
          provider: model.provider,
          enabled: model.enabled,
          base_url: model.base_url,
          model: model.model,
          api_key: apiKey,
          clear_api_key: clearKey,
        }),
      });
      const provider = updated.provider || model.provider;
      setModel({ ...updated, provider });
      setSavedProvider(provider);
      setAPIKey("");
      setShowKey(false);
      setClearKey(false);
      notify("Model settings saved");
      onChanged();
    } catch (cause) {
      setModelError(cause instanceof Error ? cause.message : "Unable to save model settings");
    } finally {
      setSaving(false);
    }
  };

  const saveBlockingPolicy = async () => {
    setSavingBlocking(true);
    setBlockingError("");
    try {
      await api("/api/v1/settings/pr-blocking", {
        method: "PUT",
        body: JSON.stringify({ block_severity: blockSeverity, block_ai_sast: blockAiSast }),
      });
      notify("PR blocking policy saved");
      onChanged();
    } catch (cause) {
      setBlockingError(cause instanceof Error ? cause.message : "Unable to save PR blocking policy");
    } finally {
      setSavingBlocking(false);
    }
  };

  const loadModels = async () => {
    if (!model) return;
    setLoadingModels(true);
    setModelStatus("");
    setModelStatusError(false);
    try {
      const data = await api<{ models: { id: string; name?: string }[] }>("/api/v1/model-settings/models", {
        method: "POST",
        body: JSON.stringify({
          provider: model.provider,
          base_url: model.base_url,
          api_key: apiKey,
        }),
      });
      const loaded = data.models ?? [];
      setModels(loaded);
      setModelStatus(loaded.length > 0 ? `Loaded ${loaded.length} models from ${preset.label}.` : "The provider returned no models.");
      if (!model.model && loaded.length > 0) {
        setModel({ ...model, model: loaded[0].id });
      }
    } catch (cause) {
      setModelStatus(cause instanceof Error ? cause.message : "Unable to load models");
      setModelStatusError(true);
    } finally {
      setLoadingModels(false);
    }
  };

  const source = settings?.ai_source === "organization"
    ? "Organization settings"
    : settings?.ai_source === "environment"
      ? "Environment variables"
      : "Not configured";
  const activeProvider = PROVIDER_PRESETS.find((item) => item.id === settings?.ai_provider)?.label ?? settings?.ai_provider ?? "—";

  return (
    <div className="page-stack">
      <section className="panel">
        <PanelHeading title="Access" subtitle="The effective identity for this browser session." />
        <div className="detail-grid">
          <Detail label="User" value={principal?.name ?? "Unknown"} />
          <Detail label="Role" value={principal?.role ?? "viewer"} />
          <Detail label="Authentication" value={authLabel(settings?.auth_mode)} />
          <Detail label="OIDC" value={settings?.oidc_configured ? "Configured" : "Not configured (optional)"} />
        </div>
      </section>

      <section className="panel">
        <PanelHeading
          title="AI model provider"
          subtitle="Choose a provider, load its model catalog, and keep the API key encrypted at rest."
        />
        {modelError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {modelError}</div> : null}
        {!canAdmin ? (
          <>
            <div className="detail-grid">
              <Detail label="Status" value={settings?.ai_configured ? "Configured" : "Not configured"} />
              <Detail label="Source" value={source} />
              <Detail label="Provider" value={activeProvider} />
              <Detail label="Model" value={settings?.ai_model || "—"} />
            </div>
            <div className="readonly-banner"><Eye size={15} /> Only administrators can change model settings.</div>
          </>
        ) : !model ? (
          <div className="skeleton-block" />
        ) : (
          <>
            <div className="provider-grid" role="group" aria-label="Model provider">
              {PROVIDER_PRESETS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={model.provider === item.id}
                  aria-label={`${item.label} ${item.kind}`}
                  className={model.provider === item.id ? "provider-card selected" : "provider-card"}
                  onClick={() => selectProvider(item)}
                >
                  <span className="provider-mark" aria-hidden="true" style={{ background: item.color, color: item.id === "ollama" || item.id === "xai" ? "#090b12" : "#ffffff" }}>{item.short}</span>
                  <span className="provider-copy">
                    <strong>{item.label}</strong>
                    <small>{item.kind}</small>
                  </span>
                </button>
              ))}
            </div>

            <div className="provider-summary">
              <div className="badge-row">
                <span className="chip chip-soft">{preset.protocol === "anthropic" ? "Anthropic Messages" : "OpenAI-compatible"}</span>
                <span className="chip chip-soft">{preset.kind}</span>
                <span className="chip chip-soft">{preset.keyRequired ? "API key required" : "API key optional"}</span>
              </div>
              <p className="subtle">{preset.hint}</p>
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                name="ai_enabled"
                checked={model.enabled}
                onChange={(event) => setModel({ ...model, enabled: event.target.checked })}
              />
              Enable organization-managed AI SAST
            </label>

            <div className="form-grid">
              <label>
                Base URL
                <input
                  name="ai_base_url"
                  value={model.base_url}
                  onChange={(event) => setModel({ ...model, base_url: event.target.value })}
                  placeholder={preset.baseUrl || "https://your-gateway.example.com/v1"}
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
              <label>
                API key {preset.keyRequired ? "(required)" : "(optional)"}
                <div className="input-with-button">
                  <input
                    name="ai_api_key"
                    type={showKey ? "text" : "password"}
                    value={apiKey}
                    onChange={(event) => setAPIKey(event.target.value)}
                    placeholder={model.api_key_set && !credentialsChanged ? (model.api_key_last4 ? `Saved (••••${model.api_key_last4}); leave blank to keep` : "Saved key; leave blank to keep") : "Enter the provider API key"}
                    autoComplete="new-password"
                    spellCheck={false}
                  />
                  <button
                    type="button"
                    className="icon-button"
                    onClick={() => setShowKey((value) => !value)}
                    aria-label={showKey ? "Hide API key" : "Show API key"}
                  >
                    {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
                {needsNewKey ? (
                  <small className="field-warning">Switching providers requires a new key. The previous key is not sent to the new provider.</small>
                ) : clearingRequiredKey ? (
                  <small className="field-warning">Enter a replacement key before removing the stored key.</small>
                ) : (
                  <small>{model.api_key_set && !credentialsChanged ? (model.api_key_last4 ? `Stored key ending in ${model.api_key_last4}.` : "A stored API key is configured.") : "Keys are encrypted at rest."}</small>
                )}
              </label>
              <label>
                Model
                <div className="input-with-button">
                  <input
                    name="ai_model"
                    list="provider-model-options"
                    value={model.model}
                    onChange={(event) => setModel({ ...model, model: event.target.value })}
                    placeholder="Search or enter a model id"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => void loadModels()}
                    disabled={loadingModels || !canLoadModels}
                  >
                    <RefreshCw size={14} className={loadingModels ? "spin" : ""} />
                    {loadingModels ? "Loading…" : "Load models"}
                  </button>
                </div>
                <datalist id="provider-model-options">
                  {suggestions.map((item) => (
                    <option key={item.id} value={item.id}>{item.name || item.id}</option>
                  ))}
                </datalist>
                {modelStatus ? (
                  <small className={modelStatusError ? "field-warning" : "field-success"} role={modelStatusError ? "alert" : "status"} aria-live="polite">{modelStatus}</small>
                ) : (
                  <small>Load the live catalog, or type a model id directly.</small>
                )}
              </label>
            </div>

            {model.api_key_set && !credentialsChanged ? (
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  name="clear_api_key"
                  checked={clearKey}
                  onChange={(event) => setClearKey(event.target.checked)}
                />
                Remove the stored API key
              </label>
            ) : null}
            <p className="subtle">
              Current effective source: {source} · {activeProvider}{settings?.ai_model ? ` · ${settings.ai_model}` : ""}.
              Environment variables are used only when organization-managed AI is disabled.
            </p>
            <div className="form-actions">
              <button type="button" className="button" onClick={() => void saveModel()} disabled={saving || !canSaveModel}>
                <CheckCircle2 size={15} />
                {saving ? "Saving…" : "Save model settings"}
              </button>
            </div>
          </>
        )}
      </section>

      <section className="panel">
        <PanelHeading title="PR blocking policy" subtitle="Choose when PurplePanther checks fail and block pull request merges." />
        {blockingError ? <div className="alert" role="alert"><AlertTriangle size={16} /> {blockingError}</div> : null}
        {canAdmin ? (
          <>
            <div className="form-grid">
              <label>
                Block pull requests when findings are at or above
                <select name="block_severity" value={blockSeverity} onChange={(event) => setBlockSeverity(event.target.value)}>
                  <option value="off">Advisory only — never block</option>
                  <option value="critical">Critical</option>
                  <option value="high">High and critical</option>
                  <option value="medium">Medium and above</option>
                  <option value="low">Low and above</option>
                </select>
              </label>
            </div>
            <label className="checkbox-row policy-checkbox">
              <input
                type="checkbox"
                name="block_ai_sast"
                checked={blockAiSast}
                disabled={blockSeverity === "off"}
                onChange={(event) => setBlockAiSast(event.target.checked)}
              />
              Also block on AI SAST findings
            </label>
            <p className="subtle">
              GitHub blocks merges only when the matching check is required in branch protection or a repository ruleset.
              When AI SAST blocking is enabled, require both {settings?.check_name ?? "PurplePanther Security"} and{" "}
              {settings?.ai_check_name ?? "PurplePanther AI SAST"}.
            </p>
            <div className="form-actions">
              <button type="button" className="button" onClick={() => void saveBlockingPolicy()} disabled={savingBlocking}>
                <CheckCircle2 size={15} />
                {savingBlocking ? "Saving…" : "Save blocking policy"}
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="detail-grid">
              <Detail label="Blocking policy" value={blockingPolicyLabel(blockSeverity)} />
              <Detail label="AI SAST blocking" value={blockAiSast ? "Included" : "Advisory"} />
            </div>
            <div className="readonly-banner"><Eye size={15} /> Only administrators can change PR blocking policy.</div>
          </>
        )}
      </section>
      <section className="panel">
        <PanelHeading title="Checks and integrations" subtitle="Check names, model provider, and notification configuration." />
        <div className="detail-grid">
          <Detail label="Security check" value={settings?.check_name ?? "PurplePanther Security"} />
          <Detail label="AI SAST check" value={settings?.ai_check_name ?? "PurplePanther AI SAST"} />
          <Detail label="Notifications" value={settings?.notifications_configured ? "Configured" : "Not configured"} />
          <Detail label="Slack" value={settings?.notifications_configured ? "Via notification settings" : "Set PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL"} />
          <Detail label="Git history depth" value={settings?.history_scan_depth ? `${settings.history_scan_depth} commits` : "Disabled by default"} />
        </div>
        <p className="subtle">Email, Slack, and generic webhook notifications are configured by the operator through environment variables.</p>
      </section>
      <section className="panel">
        <PanelHeading title="Boundaries" subtitle="Configuration is operator-controlled." />
        <div className="info-list">
          <div><Lock size={15} /><span>API tokens are hashed at rest and scoped to roles and repositories.</span></div>
          <div><Bot size={15} /><span>AI SAST findings are advisory unless the PR blocking policy explicitly opts into AI SAST blocking.</span></div>
          <div><ShieldCheck size={15} /><span>GitHub webhooks are verified with HMAC before a job is enqueued.</span></div>
          <div><Eye size={15} /><span>Source snippets and raw secret values are not stored by default.</span></div>
        </div>
      </section>
    </div>
  );
}

function ModalDialog({
  titleId,
  title,
  description,
  onClose,
  children,
}: {
  titleId: string;
  title: string;
  description?: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    previousFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const dialog = dialogRef.current;
    const initialFocus = dialog?.querySelector<HTMLElement>("[data-autofocus]")
      ?? dialog?.querySelector<HTMLElement>("input:not([disabled]), textarea:not([disabled]), select:not([disabled])")
      ?? dialog?.querySelector<HTMLElement>("button:not([disabled])")
      ?? dialog;
    initialFocus?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !dialog) return;
      const focusable = Array.from(dialog.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      )).filter((node) => node.offsetParent !== null);
      if (focusable.length === 0) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus.current?.focus();
    };
  }, []);

  return (
    <div className="modal-backdrop" onClick={() => closeRef.current()}>
      <div
        ref={dialogRef}
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="modal-heading">
          <div>
            <h2 id={titleId}>{title}</h2>
            {description ? <p>{description}</p> : null}
          </div>
          <button type="button" className="icon-button" aria-label="Close dialog" onClick={() => closeRef.current()}>
            <X size={16} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

function githubRepositoryUrl(fullName: string): string | null {
  const parts = fullName.trim().split("/").filter(Boolean);
  if (parts.length !== 2) return null;
  return `https://github.com/${parts.map(encodeURIComponent).join("/")}`;
}

function githubFileUrl(fullName: string, branch: string, pathValue?: string, startLine?: number, endLine?: number): string | null {
  const repositoryUrl = githubRepositoryUrl(fullName);
  if (!repositoryUrl || !branch.trim() || !pathValue?.trim()) return null;
  const path = pathValue.trim().split("/").filter(Boolean).map(encodeURIComponent).join("/");
  if (!path) return null;
  const line = startLine && startLine > 0
    ? `#L${startLine}${endLine && endLine > startLine ? `-L${endLine}` : ""}`
    : "";
  return `${repositoryUrl}/blob/${encodeURIComponent(branch.trim())}/${path}${line}`;
}

function FindingDrawer({
  id,
  repositories,
  canTriage,
  onClose,
  onChanged,
  notify,
}: {
  id: string;
  repositories: Repository[];
  canTriage: boolean;
  onClose: () => void;
  onChanged: () => void;
  notify: (message: string) => void;
}) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("open");
  const [severityDraft, setSeverityDraft] = useState("high");
  const [severityReason, setSeverityReason] = useState("");
  const [reason, setReason] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [saving, setSaving] = useState(false);
  const [savingSeverity, setSavingSeverity] = useState(false);
  const drawerRef = useRef<HTMLElement | null>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  const applyDetail = useCallback((data: FindingDetail) => {
    setDetail(data);
    setStatus(data.status);
    setSeverityDraft(data.severity);
  }, []);

  const load = useCallback(async () => {
    try {
      const data = await api<FindingDetail>(`/api/v1/findings/${id}`);
      applyDetail(data);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load finding");
    }
  }, [id, applyDetail]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    previousFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    drawerRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !drawerRef.current) return;
      const focusable = Array.from(drawerRef.current.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      )).filter((node) => node.offsetParent !== null);
      if (focusable.length === 0) {
        event.preventDefault();
        drawerRef.current.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === drawerRef.current)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus.current?.focus();
    };
  }, []);

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      const updated = await api<FindingDetail>(`/api/v1/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify({
          status,
          reason,
          expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
        }),
      });
      applyDetail(updated);
      notify("Finding updated");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update finding");
    } finally {
      setSaving(false);
    }
  };

  const saveSeverity = async (severity: string, severityReasonValue: string) => {
    setSavingSeverity(true);
    setError("");
    try {
      const updated = await api<FindingDetail>(`/api/v1/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ severity, severity_reason: severityReasonValue }),
      });
      applyDetail(updated);
      setSeverityReason("");
      notify(severity === "detected" ? "Detected severity restored" : "Severity adjusted");
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to adjust severity");
    } finally {
      setSavingSeverity(false);
    }
  };

  const requiresExceptionDetails = status === "risk_accepted" || status === "suppressed";
  const expiryValid = !requiresExceptionDetails || (!!expiresAt && new Date(expiresAt).getTime() > Date.now());
  const repository = detail
    ? repositories.find((item) => item.id === detail.repository_id || item.full_name === detail.repository_name)
    : undefined;
  const repositoryFullName = repository?.full_name ?? detail?.repository_name ?? "";
  const repositoryUrl = githubRepositoryUrl(repositoryFullName);
  const sourceUrl = detail && repository?.default_branch
    ? githubFileUrl(repositoryFullName, repository.default_branch, detail.path, detail.start_line, detail.end_line)
    : null;

  return (
    <div className="drawer-backdrop" onClick={() => closeRef.current()}>
      <aside ref={drawerRef} tabIndex={-1} className="drawer" role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title" aria-busy={!detail} onClick={(event) => event.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <p className="eyebrow">Finding evidence</p>
            <h2 id="finding-drawer-title">{detail?.title ?? "Loading…"}</h2>
          </div>
          <button type="button" className="icon-button" onClick={() => closeRef.current()} aria-label="Close finding"><X size={17} /></button>
        </div>

        {error ? <div className="alert" role="alert"><AlertTriangle size={16} /> {error}</div> : null}
        {!detail ? <div className="skeleton-block" role="status" aria-label="Loading finding evidence" /> : (
          <>
            <div className="badge-row">
              <SeverityBadge value={detail.severity} />
              <EngineBadge engine={detail.engine} />
              <StatusBadge value={detail.status} />
              {detail.cwe ? <span className="chip chip-soft">{detail.cwe}</span> : null}
            </div>

            <div className="detail-section">
              <h3>Severity</h3>
              {detail.severity_adjusted ? (
                <p className="subtle">
                  Adjusted from detected <strong>{detail.detected_severity}</strong>
                  {detail.severity_override_reason ? ` · ${detail.severity_override_reason}` : ""}.
                </p>
              ) : (
                <p className="subtle">Detector severity. Maintainers can adjust it with a recorded reason.</p>
              )}
              {canTriage ? (
                <>
                  <div className="form-grid severity-form">
                    <label>
                      Effective severity
                      <select name="severity" value={severityDraft} onChange={(event) => setSeverityDraft(event.target.value)}>
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                        <option value="informational">Informational</option>
                        <option value="unknown">Unknown</option>
                      </select>
                    </label>
                    <label>
                      Reason
                      <input
                        name="severity_reason"
                        value={severityReason}
                        onChange={(event) => setSeverityReason(event.target.value)}
                        placeholder="Why is this severity more accurate?"
                        autoComplete="off"
                      />
                    </label>
                  </div>
                  <div className="form-actions">
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => void saveSeverity(severityDraft, severityReason)}
                      disabled={savingSeverity || !severityReason.trim()}
                    >
                      <ShieldAlert size={15} />
                      {savingSeverity ? "Saving…" : "Adjust severity"}
                    </button>
                    {detail.severity_adjusted ? (
                      <button
                        type="button"
                        className="text-button"
                        onClick={() => void saveSeverity("detected", "")}
                        disabled={savingSeverity}
                      >
                        Use detected severity
                      </button>
                    ) : null}
                  </div>
                </>
              ) : null}
            </div>

            <div className="detail-grid">
              <Detail
                label="Repository"
                value={detail.repository_name}
                href={repositoryUrl ?? undefined}
                linkTitle={`Open ${detail.repository_name} on GitHub`}
              />
              <Detail
                label="Location"
                value={location(detail)}
                mono
                href={sourceUrl ?? undefined}
                linkTitle={`Open ${location(detail)} on GitHub`}
              />
              <Detail label="Confidence" value={confidence(detail.confidence)} />
              <Detail label="Fingerprint" value={detail.fingerprint.slice(0, 18)} mono />
              {detail.decision_expires_at ? (
                <Detail label="Decision expiry" value={formatDate(detail.decision_expires_at)} />
              ) : null}
            </div>

            {detail.description ? (
              <div className="detail-section">
                <h3>Description</h3>
                <p>{detail.description}</p>
              </div>
            ) : null}

            <div className="detail-section">
              <h3>Evidence</h3>
              <pre className="evidence">{JSON.stringify(detail.evidence ?? {}, null, 2)}</pre>
            </div>

            {canTriage ? (
              <div className="triage">
                <h3>Triage decision</h3>
                <div className="form-grid">
                  <label>
                    Status
                    <select name="triage_status" value={status} onChange={(event) => setStatus(event.target.value)}>
                      <option value="open">Open</option>
                      <option value="in_review">In review</option>
                      <option value="confirmed">Confirmed</option>
                      <option value="false_positive">False positive</option>
                      <option value="risk_accepted">Risk accepted</option>
                      <option value="suppressed">Suppressed</option>
                      <option value="remediated">Remediated</option>
                      <option value="reopened">Reopened</option>
                    </select>
                  </label>
                  <label>
                    Expiry {requiresExceptionDetails ? "(required)" : "(optional)"}
                    <input name="decision_expiry" type="datetime-local" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} />
                    {requiresExceptionDetails ? (
                      <small className={expiryValid ? "field-success" : "field-warning"}>
                        {expiryValid ? "Expiry is in the future." : "Choose a future expiry."}
                      </small>
                    ) : null}
                  </label>
                </div>
                <label>
                  Reason {requiresExceptionDetails ? "(required)" : ""}
                  <textarea name="decision_reason" value={reason} onChange={(event) => setReason(event.target.value)} rows={3} placeholder="Why is this decision appropriate?" />
                </label>
                <button
                  type="button"
                  className="button"
                  onClick={() => void save()}
                  disabled={saving || (requiresExceptionDetails && (!reason.trim() || !expiryValid))}
                >
                  <CheckCircle2 size={15} />
                  {saving ? "Saving…" : "Save decision"}
                </button>
              </div>
            ) : (
              <div className="readonly-banner"><Eye size={15} /> Viewer role: triage actions require maintainer access.</div>
            )}
          </>
        )}
      </aside>
    </div>
  );
}

function searchableText(...parts: Array<string | number | null | undefined>): string {
  return parts.filter((part) => part !== null && part !== undefined && part !== "").join(" ").toLowerCase();
}

function useTableFilter<T>(rows: T[], getSearchText: (row: T) => string) {
  const [query, setQuery] = useState("");
  const tokens = useMemo(() => query.trim().toLowerCase().split(/\s+/).filter(Boolean), [query]);
  const filtered = useMemo(() => {
    if (tokens.length === 0) return rows;
    return rows.filter((row) => {
      const haystack = getSearchText(row).toLowerCase();
      return tokens.every((token) => haystack.includes(token));
    });
  }, [rows, getSearchText, tokens]);
  const clearQuery = useCallback(() => setQuery(""), []);
  return { query, setQuery, clearQuery, filtered };
}

function TableFilter({
  label,
  name,
  query,
  onQueryChange,
  total,
  filtered,
  onClear,
  children,
}: {
  label: string;
  name: string;
  query: string;
  onQueryChange: (value: string) => void;
  total: number;
  filtered: number;
  onClear: () => void;
  children?: ReactNode;
}) {
  const dirty = query.trim() !== "" || filtered !== total;
  return (
    <div className="filter-bar table-filter-bar" role="search" aria-label={`${label} controls`}>
      <div className="search-box table-filter-search">
        <Search size={15} aria-hidden="true" />
        <input
          name={name}
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          placeholder={`${label}…`}
          aria-label={label}
          autoComplete="off"
          spellCheck={false}
        />
        {query ? (
          <button type="button" className="search-clear" aria-label="Clear search" onClick={() => onQueryChange("")}>
            <X size={14} />
          </button>
        ) : null}
      </div>
      {children}
      {dirty && filtered > 0 ? <button type="button" className="text-button" onClick={onClear}>Clear filters</button> : null}
      <span className="count-pill" role="status" aria-live="polite">{filtered} of {total}</span>
    </div>
  );
}

function TableEmptyState({ onClear, body = "Clear the current filters to see all rows." }: { onClear: () => void; body?: string }) {
  return (
    <EmptyPanel
      icon={Search}
      title="No matching rows"
      body={body}
      action={<button type="button" className="button secondary" onClick={onClear}>Clear filters</button>}
    />
  );
}

function PanelHeading({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="panel-heading">
      <div>
        <h2>{title}</h2>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {action}
    </div>
  );
}

function MetricCard({ icon: Icon, label, value, tone }: { icon: LucideIcon; label: string; value: number | string; tone: string }) {
  return (
    <div className={`metric tone-${tone}`}>
      <span className="metric-icon" aria-hidden="true"><Icon size={18} /></span>
      <span>{label}</span>
      <strong>{typeof value === "number" ? value.toLocaleString() : value}</strong>
    </div>
  );
}

function EmptyPanel({ icon: Icon, title, body, action }: { icon: LucideIcon; title: string; body: string; action?: ReactNode }) {
  return (
    <div className="empty-panel">
      <span className="empty-icon" aria-hidden="true"><Icon size={20} /></span>
      <div>
        <strong>{title}</strong>
        <p>{body}</p>
      </div>
      {action}
    </div>
  );
}

function Detail({
  label,
  value,
  mono = false,
  href,
  linkTitle,
}: {
  label: string;
  value: string;
  mono?: boolean;
  href?: string;
  linkTitle?: string;
}) {
  return (
    <div className="detail">
      <span>{label}</span>
      {href ? (
        <a
          className={`detail-link${mono ? " mono" : ""}`}
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          title={linkTitle}
        >
          <strong>{value}</strong>
          <ExternalLink size={13} aria-hidden="true" />
        </a>
      ) : (
        <strong className={mono ? "mono" : ""}>{value}</strong>
      )}
    </div>
  );
}

function SeverityBadge({ value }: { value: string }) {
  const severity = (value || "unknown").toLowerCase();
  return <span className={`badge severity-${severity}`}>{severity}</span>;
}

function StatusBadge({ value }: { value: string }) {
  return <span className={`badge status-${value}`}>{(value || "unknown").replaceAll("_", " ")}</span>;
}

function RoleBadge({ role }: { role: Role }) {
  return <span className={`badge role-${role}`}>{role}</span>;
}

function EngineBadge({ engine }: { engine: string }) {
  const label = engine === "ai_sast" ? "AI SAST" : engine === "betterleaks" ? "Secrets" : engine === "sca" ? "SCA" : engine === "license" ? "License" : engine;
  return <span className="chip chip-soft">{label}</span>;
}

function location(finding: { path?: string; start_line?: number; end_line?: number }): string {
  if (!finding.path) return "—";
  if (!finding.start_line) return finding.path;
  return `${finding.path}:${finding.start_line}${finding.end_line && finding.end_line !== finding.start_line ? `-${finding.end_line}` : ""}`;
}

function confidence(value?: number): string {
  if (!value) return "—";
  return `${Math.round(value * 100)}%`;
}

function duration(start?: string, end?: string): string {
  if (!start || !end) return "—";
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (Number.isNaN(ms) || ms < 0) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

const dateTimeFormatter = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return `${count.toLocaleString()} ${count === 1 ? singular : pluralForm}`;
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return dateTimeFormatter.format(date);
}

function formatBytes(value: number): string {
  if (!value) return "0 B";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

export default App;
