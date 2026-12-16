#!/usr/bin/env bash
set -euo pipefail

# Run the versioned AI SAST evaluation corpus against a real configured model.
# Required: PURPLEPANTHER_AI_BASE_URL, PURPLEPANTHER_AI_MODEL, and a provider
# API key when the selected provider requires one (or pass --provider/--api-key
# through PURPLEPANTHER_AI_EVAL_ARGS).
# Optional: PURPLEPANTHER_AI_EVAL_OUTPUT (default eval/ai-sast/results/live-<timestamp>.json)
#           PURPLEPANTHER_AI_EVAL_MIN_RECALL (default 0.8)
#           PURPLEPANTHER_AI_EVAL_MIN_PRECISION (default 0.8)

cd "$(dirname "$0")/.."

if [[ -z "${PURPLEPANTHER_AI_BASE_URL:-}" || -z "${PURPLEPANTHER_AI_MODEL:-}" ]]; then
  echo "PURPLEPANTHER_AI_BASE_URL and PURPLEPANTHER_AI_MODEL are required for a live evaluation" >&2
  exit 2
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p eval/ai-sast/results
output="${PURPLEPANTHER_AI_EVAL_OUTPUT:-eval/ai-sast/results/live-${stamp}.json}"
min_recall="${PURPLEPANTHER_AI_EVAL_MIN_RECALL:-0.8}"
min_precision="${PURPLEPANTHER_AI_EVAL_MIN_PRECISION:-0.8}"

set +e
go run ./cmd/purplepanther eval-ai-sast \
  --corpus eval/ai-sast/corpus.json \
  --provider "${PURPLEPANTHER_AI_PROVIDER:-openai}" \
  --base-url "${PURPLEPANTHER_AI_BASE_URL}" \
  --model "${PURPLEPANTHER_AI_MODEL}" \
  --tools \
  --verify \
  --require-live \
  --require-prompt-injection \
  --min-recall "${min_recall}" \
  --min-precision "${min_precision}" \
  --max-invalid-anchors 0 \
  --max-duplicates 0 \
  --output "${output}" \
  ${PURPLEPANTHER_AI_EVAL_ARGS:-}
status=$?
set -e
echo "Live evaluation report: ${output}" >&2
exit "$status"
