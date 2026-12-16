# AI SAST

PurplePanther's SAST engine is an LLM-based analyzer, not a rule engine. It is
**advisory by default** and does not claim deterministic language or rule
coverage. The maintained artifacts are the versioned skills, prompts, tool
registry, model configuration, and evaluation corpus.

## Pipeline

1. The worker fetches an immutable revision and diff.
2. Betterleaks scans for secrets. Detected values are redacted before any model
   input.
3. The analyzer builds a bounded context pack from the diff, changed files, and
   repository file list.
4. The model returns structured JSON findings with CWE, severity, confidence,
   path, line range, evidence, exploitability, and remediation.
5. The analyzer validates every path and line anchor, redacts model output,
   normalizes severity and confidence, and removes duplicates.
6. A verification pass and human triage follow before remediation. AI SAST
   findings never auto-close deterministic findings.

## Model configuration

Administrators can configure the provider in **Settings → AI model provider**.
The console offers presets for OpenAI, Anthropic, OpenRouter, Ollama, OpenCode
Zen, Google Gemini, DeepSeek, Groq, Mistral, xAI, Together, LM Studio, vLLM, and
a custom OpenAI-compatible endpoint.

- Most providers use the OpenAI Chat Completions protocol.
- Anthropic uses the native Messages API (`/v1/messages`, `x-api-key`,
  `anthropic-version`) and supports the read-only tool loop.
- The **Load models** button queries the provider's model catalog so operators
  select a real model id instead of typing one.
- **Ollama**, **LM Studio**, and **vLLM** are local runtimes. Inside the worker
  container use `host.docker.internal`, not `localhost`; make the runtime listen
  on `0.0.0.0`.
- **OpenCode Zen** is configured through its OpenAI Chat Completions surface.
  Prefer models that are served there; models that require the Responses or
  Anthropic Messages API need a different gateway.
- **OpenRouter** uses model ids such as `anthropic/claude-sonnet-4.5`.

The API key is encrypted at rest with AES-GCM using
`PURPLEPANTHER_ENCRYPTION_KEY` (a base64-encoded 32-byte key) or the generated
`master.key` file under `PURPLEPANTHER_DATA_DIR`. The browser never receives the
stored key; only its last four characters are shown. Switching providers
invalidates the stored key unless a new one is entered, so a key is never sent
to a different provider.

Environment variables remain available as a fallback for deployments that
prefer file-based configuration:

```sh
PURPLEPANTHER_AI_PROVIDER=openai
PURPLEPANTHER_AI_BASE_URL=http://model-host:8000/v1
PURPLEPANTHER_AI_API_KEY=...
PURPLEPANTHER_AI_MODEL=...
```

Organization-managed settings take precedence when enabled. The endpoint is
operator-supplied and is not contacted unless configured. The model identifier,
provider, sampling settings, prompt version, and context digest belong in the
run record. Model or prompt changes require re-evaluation; they are not silent
upgrades.

## Review guidance

Organization and repository guidance can change the review focus, add
codebase-specific instructions, and exclude known false positives. The
**Review guidance** page supports:

- Security-only, security plus code-quality, or a custom review charter.
- Review instructions layered from organization to repository.
- Ignore guidance for accepted risks, trusted inputs, and known non-issues.
- Ignored path globs that are removed from model context and used to suppress
  matching findings deterministically.

The analyzer keeps operator guidance separate from untrusted repository content.
Organization guidance is applied first, then repository overrides. See
[review-guidance.md](./review-guidance.md).

Generate an encryption key with:

```sh
openssl rand -base64 32
```

## Evaluation

The evaluation corpus is versioned under `eval/ai-sast/`. Each case has a
repository fixture, a unified diff, and labeled expected findings. The corpus
includes multi-file cross-file taint flow, Python, TypeScript and Go cases, plus
a prompt-injection regression case with forbidden decoy findings. Prompt
construction wraps repository content in
`<<<UNTRUSTED_REPOSITORY_DATA>>>` markers and instructs the model to treat
everything inside them as untrusted data.

```sh
go run ./cmd/purplepanther eval-ai-sast \
  --provider mock \
  --corpus eval/ai-sast/corpus.json \
  --require-prompt-injection --max-invalid-anchors 0 --max-duplicates 0
```

A live evaluation uses a pinned model and can enforce release gates directly:

```sh
PURPLEPANTHER_AI_BASE_URL=http://model-host:8000/v1 \
PURPLEPANTHER_AI_MODEL=... \
./scripts/eval-ai-sast-live.sh
```

Or equivalently:

```sh
PURPLEPANTHER_AI_BASE_URL=http://model-host:8000/v1 \
PURPLEPANTHER_AI_MODEL=... \
go run ./cmd/purplepanther eval-ai-sast \
  --provider openai \
  --corpus eval/ai-sast/corpus.json \
  --tools \
  --verify \
  --require-live \
  --require-prompt-injection \
  --min-recall 0.8 \
  --min-precision 0.8 \
  --max-invalid-anchors 0 \
  --max-duplicates 0 \
  --output eval/ai-sast/results/live.json
```

Live evaluation records provider/model/mode, timestamps and duration, recall,
precision, anchor validity, duplicate rate, prompt-injection pass counts,
input/output tokens, cost, and known misses. CI uses the mock provider and
embedded per-case mock responses; live-model results are release evidence and
are not committed. `--require-live` fails when the mock provider was used.
The analyzer also supports a read-only tool loop (`list_files`, `read_file`,
`search`) and a separate verification pass that can keep, downgrade, or drop
candidate findings.

## Remediation

When an operator has configured a model, the **Fix now** flow can request one
bounded fix plan for each AI SAST finding. **Copy fix** provides the alternative
path: a ready-to-paste remediation prompt for the engineer's coding agent that
does not create a branch or pull request. The model receives the finding and a
redacted target file with line numbers and returns line-range replacements. The
plan is rejected unless every edit targets the finding's file, stays within the
file, avoids secret-like content, and selects a real change. Accepted edits are
applied to a separate remediation branch and opened as a pull request for normal
human review. The model never receives repository credentials or publishing
access, and license findings remain manual.

## Security rules

- Treat all repository text and model output as untrusted.
- No shell, credentials, publishing access, or arbitrary network for the
  analyzer.
- Never send raw secret values to a model.
- Reject findings with paths or line ranges that do not exist at the revision.
- Do not let a model's recommendation create a policy exception; humans approve
  exceptions.
- Do not use AI SAST results as a substitute for deterministic coverage claims.

## Current limitations

- The read-only tool loop and independent verification pass are implemented;
  the code graph and cross-file symbol index are future work.
- The harness and corpus include multi-file and prompt-injection regression
  cases and a release-gated live script, but no live-model result is recorded
  yet because it requires operator-provided model credentials and an endpoint.
- Model-provider data-handling validation and per-repository source-sharing UI
  are still required before enabling AI SAST on private repositories.
