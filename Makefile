.PHONY: test build web up down migrate eval-mock eval-live scanner-images scanner-integration stack-integration notices load-test openapi-check

test:
	go test ./...

build:
	go build ./cmd/purplepanther

web:
	cd web && npm run build

scanner-images:
	docker build --target scanner-betterleaks -t purplepanther-scanner-betterleaks:local .
	docker build --target scanner-syft -t purplepanther-scanner-syft:local .
	docker build --target scanner-osv -t purplepanther-scanner-osv:v2.7.1-local .

up: scanner-images
	docker compose up --build

down:
	docker compose down

migrate:
	go run ./cmd/purplepanther migrate

eval-mock:
	go run ./cmd/purplepanther eval-ai-sast --provider mock --corpus eval/ai-sast/corpus.json --require-prompt-injection --max-invalid-anchors 0 --max-duplicates 0

eval-live:
	./scripts/eval-ai-sast-live.sh

scanner-integration:
	./scripts/scanner-runner-integration.sh

stack-integration:
	./scripts/compose-stack-integration.sh

notices:
	./scripts/check-third-party-notices.sh

openapi-check:
	python3 scripts/check-openapi-routes.py

load-test:
	python3 scripts/load-test.py --url $${PURPLEPANTHER_LOAD_URL:-http://localhost:8080}
