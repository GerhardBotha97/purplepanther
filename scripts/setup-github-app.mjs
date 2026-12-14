#!/usr/bin/env node
// Registers a PurplePanther GitHub App through GitHub's manifest flow.
// GitHub requires the account owner to approve creation and installation in a
// browser once; this script handles every other step and writes the resulting
// credentials to .env and secrets/github-app.pem.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..");

function arg(name, fallback = "") {
	const index = process.argv.indexOf(`--${name}`);
	if (index === -1) return fallback;
	const value = process.argv[index + 1];
	return value && !value.startsWith("--") ? value : fallback;
}

function boolArg(name) {
	return process.argv.includes(`--${name}`);
}

function readEnv(file) {
	if (!fs.existsSync(file)) return "";
	return fs.readFileSync(file, "utf8");
}

function setEnvValue(content, key, value) {
	const lines = content.split(/\r?\n/);
	while (lines.length && lines[lines.length - 1] === "") lines.pop();
	let found = false;
	const out = lines.map((line) => {
		if (line.startsWith(`${key}=`)) {
			found = true;
			return `${key}=${value}`;
		}
		return line;
	});
	if (!found) {
		out.push(`${key}=${value}`);
	}
	return `${out.join("\n")}\n`;
}

function escapeHtml(value) {
	return value
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;");
}

const publicUrl = arg("public-url", process.env.PURPLEPANTHER_PUBLIC_URL || "http://localhost:8080").replace(/\/$/, "");
const port = Number(arg("port", "8765"));
const owner = arg("owner", "").trim();
const appName = arg("app-name", "PurplePanther");
const webhookUrl = arg("webhook-url", `${publicUrl}/api/v1/webhooks/github`);
const apiUrl = arg("api-url", "https://api.github.com").replace(/\/$/, "");
const envFile = arg("env-file", path.join(repoRoot, ".env"));
const secretsDir = arg("secrets-dir", path.join(repoRoot, "secrets"));
const state = crypto.randomBytes(24).toString("base64url");
const callbackUrl = `http://localhost:${port}/callback`;

const manifest = {
	name: appName,
	url: publicUrl,
	hook_attributes: { url: webhookUrl, active: true },
	redirect_url: callbackUrl,
	setup_url: `${publicUrl}/repositories`,
	description: "PurplePanther self-hosted code review and application security platform",
	public: false,
	default_events: ["pull_request", "push", "installation", "installation_repositories"],
	default_permissions: {
		contents: "read",
		metadata: "read",
		pull_requests: "read",
		checks: "write",
	},
};

const createUrl = owner
	? `https://github.com/organizations/${encodeURIComponent(owner)}/settings/apps/new?state=${encodeURIComponent(state)}`
	: `https://github.com/settings/apps/new?state=${encodeURIComponent(state)}`;

function page(title, body) {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0b0d14; color: #e5e7eb; margin: 0; padding: 48px 20px; }
  main { max-width: 720px; margin: 0 auto; background: #161a26; border: 1px solid #2a3042; border-radius: 14px; padding: 28px; }
  h1 { margin-top: 0; font-size: 22px; }
  p { line-height: 1.55; color: #a7b0c0; }
  button, a.button { display: inline-block; border: 0; border-radius: 10px; background: #a78bfa; color: #090b12; padding: 12px 18px; font-weight: 700; text-decoration: none; cursor: pointer; }
  code { background: #0f121b; padding: 2px 6px; border-radius: 6px; color: #ddd6fe; }
  pre { background: #0f121b; padding: 14px; border-radius: 10px; overflow: auto; }
  .warn { border-left: 3px solid #f59e0b; padding-left: 12px; }
</style>
</head>
<body><main>${body}</main></body>
</html>`;
}

const server = http.createServer(async (req, res) => {
	const url = new URL(req.url || "/", `http://localhost:${port}`);
	if (url.pathname === "/") {
		const form = page(
			"Set up the PurplePanther GitHub App",
			`<h1>Set up the PurplePanther GitHub App</h1>
			<p>This opens GitHub with a preconfigured manifest. Review the permissions and click <strong>Create GitHub App</strong>.</p>
			<p>Manifest: <code>${escapeHtml(appName)}</code> · Webhook: <code>${escapeHtml(webhookUrl)}</code></p>
			<form method="post" action="${escapeHtml(createUrl)}">
			  <input type="hidden" name="manifest" value="${escapeHtml(JSON.stringify(manifest))}">
			  <button type="submit">Continue to GitHub</button>
			</form>
			<p class="warn">After creating the App, GitHub redirects back to this local setup server. The private key and webhook secret will be written to <code>.env</code> and <code>secrets/github-app.pem</code>.</p>`,
		);
		res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
		res.end(form);
		return;
	}
	if (url.pathname !== "/callback") {
		res.writeHead(404);
		res.end("not found");
		return;
	}
	const code = url.searchParams.get("code") || "";
	const returnedState = url.searchParams.get("state") || "";
	if (!code || returnedState !== state) {
		res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
		res.end(page("GitHub App setup failed", "<h1>GitHub App setup failed</h1><p>Invalid or missing manifest code/state.</p>"));
		console.error("manifest callback rejected: invalid code or state");
		return;
	}
	try {
		const response = await fetch(`${apiUrl}/app-manifests/${encodeURIComponent(code)}/conversions`, {
			method: "POST",
			headers: {
				Accept: "application/vnd.github+json",
				"X-GitHub-Api-Version": "2022-11-28",
				"User-Agent": "purplepanther-setup",
			},
		});
		const body = await response.text();
		if (!response.ok) {
			throw new Error(`GitHub manifest conversion failed (${response.status}): ${body}`);
		}
		const app = JSON.parse(body);
		if (!app.id || !app.pem || !app.webhook_secret || !app.slug) {
			throw new Error("GitHub manifest response did not include all required credentials");
		}
		fs.mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
		const pemPath = path.join(secretsDir, "github-app.pem");
		fs.writeFileSync(pemPath, app.pem, { mode: 0o600 });
		fs.chmodSync(pemPath, 0o600);

		const envPath = envFile;
		let env = readEnv(envPath);
		env = setEnvValue(env, "PURPLEPANTHER_GITHUB_APP_ID", String(app.id));
		env = setEnvValue(env, "PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE", "/run/secrets/github-app.pem");
		env = setEnvValue(env, "PURPLEPANTHER_GITHUB_WEBHOOK_SECRET", app.webhook_secret);
		env = setEnvValue(env, "PURPLEPANTHER_GITHUB_PRIVATE_KEY", "");
		env = setEnvValue(env, "PURPLEPANTHER_PUBLIC_URL", publicUrl);
		fs.writeFileSync(envPath, env, { mode: 0o600 });

		const installUrl = `https://github.com/apps/${encodeURIComponent(app.slug)}/installations/new`;
		console.log(JSON.stringify({ app_id: app.id, slug: app.slug, install_url: installUrl, webhook_url: webhookUrl }, null, 2));
		res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
		res.end(page(
			"PurplePanther GitHub App created",
			`<h1>GitHub App created</h1>
			<p>Credentials were saved to <code>.env</code> and <code>secrets/github-app.pem</code>.</p>
			<p><strong>Next:</strong> install the App on the account or repositories you want PurplePanther to scan.</p>
			<p><a class="button" href="${escapeHtml(installUrl)}">Install ${escapeHtml(appName)}</a></p>
			<p>After installing, restart the stack with <code>docker compose up -d</code>, sign in, and click <strong>Sync GitHub</strong> on the Repositories page.</p>
			<p class="warn">Webhooks are configured for <code>${escapeHtml(webhookUrl)}</code>. GitHub cannot reach <code>localhost</code>; use a public tunnel or production URL to receive automatic PR/push events. Manual sync and scans work without webhooks.</p>`,
		));
		setTimeout(() => server.close(() => process.exit(0)), 250);
	} catch (error) {
		console.error(error instanceof Error ? error.message : String(error));
		res.writeHead(500, { "Content-Type": "text/html; charset=utf-8" });
		res.end(page("GitHub App setup failed", `<h1>GitHub App setup failed</h1><pre>${escapeHtml(error instanceof Error ? error.message : String(error))}</pre>`));
		setTimeout(() => server.close(() => process.exit(1)), 250);
	}
});

server.listen(port, "127.0.0.1", () => {
	console.log(`Open http://localhost:${port} in your browser to create the PurplePanther GitHub App.`);
	console.log(`Account owner: ${owner || "personal account (set --owner for an organization)"}`);
});
