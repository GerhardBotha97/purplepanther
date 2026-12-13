.PHONY: test build web up down migrate eval-mock

test:
	go test ./...

build:
	go build ./cmd/purplepanther

web:
	cd web && npm run build

up:
	docker compose up --build

down:
	docker compose down

migrate:
	go run ./cmd/purplepanther migrate

eval-mock:
	go run ./cmd/purplepanther eval-ai-sast --provider mock --mock-response-file eval/ai-sast/mock-response.json --corpus eval/ai-sast/corpus.json
