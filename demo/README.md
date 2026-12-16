# PurplePanther demo fixture

`repo/` is a synthetic repository used by the local walkthrough. It contains:

- a SQL injection for the AI SAST display path
- a synthetic GitHub PAT canary for Betterleaks
- npm, Python, Go, and Cargo inventory
- two known vulnerable dependencies and one denied license
- a small multi-package Go + TypeScript app used by the console **Functionality graph** view

Run the walkthrough with:

```sh
make scanner-images
docker compose up -d --build
# On a fresh stack, click Run demo scan in the console, or use a bootstrap token:
curl -fsS -X POST http://localhost:8080/api/v1/dev/demo-scan \
  -H "Authorization: Bearer $PURPLEPANTHER_BOOTSTRAP_TOKEN"
```

Then open <http://localhost:8080> and inspect Findings, AI SAST, Secrets, and
Supply Chain. The demo AI finding is clearly marked as a mock; configure a model
for a real AI evaluation. See [docs/setup.md](../docs/setup.md) for complete
environment configuration.
