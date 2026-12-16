.PHONY: test build web up down migrate eval-mock scanner-images scanner-integration stack-integration notices load-test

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
	go run ./cmd/purplepanther eval-ai-sast --provider mock --mock-response-file eval/ai-sast/mock-response.json --corpus eval/ai-sast/corpus.json

scanner-integration:
	./scripts/scanner-runner-integration.sh

stack-integration:
	./scripts/compose-stack-integration.sh

notices:
	./scripts/check-third-party-notices.sh

load-test:
	python3 scripts/load-test.py --url $${PURPLEPANTHER_LOAD_URL:-http://localhost:8080}
