BINARY := bin/inari-server
VERSION ?= dev
VERSION_PACKAGE := github.com/7K-Inari/inari-server/internal/buildinfo

.PHONY: build test test-integration lint actionlint run migrate docker export-openapi export-authz-model check-authz-model

export-openapi:
	mkdir -p dist
	go run ./cmd/export-openapi dist/openapi.yaml

export-authz-model:
	mkdir -p dist
	go run ./cmd/export-authz-model -release v2 dist/authz-model.json

check-authz-model:
	@tmp=$$(mktemp); tmpv2=$$(mktemp); trap 'rm -f "$$tmp" "$$tmpv2"' EXIT; \
	go run ./cmd/export-authz-model "$$tmp"; \
	cmp -s "$$tmp" internal/authz/testdata/model-v1.json || { \
		echo "authorization model drift; regenerate internal/authz/testdata/model-v1.json after review"; \
		diff -u internal/authz/testdata/model-v1.json "$$tmp"; \
		exit 1; \
	}; \
	go run ./cmd/export-authz-model -release v2 "$$tmpv2"; \
	cmp -s "$$tmpv2" internal/authz/testdata/model-v2.json || { \
		echo "authorization model V2 drift; regenerate internal/authz/testdata/model-v2.json after review"; \
		diff -u internal/authz/testdata/model-v2.json "$$tmpv2"; \
		exit 1; \
	}

build:
	go build -ldflags="-X $(VERSION_PACKAGE).Version=$(VERSION)" -o $(BINARY) ./cmd/inari-server

test:
	go test ./...

test-integration:
	go test -tags=integration -count=1 ./...

lint:
	golangci-lint run ./...

actionlint:
	@if command -v actionlint >/dev/null 2>&1; then \
		actionlint .github/workflows/*.y*ml; \
	else \
		docker run --rm -v "$(CURDIR):/repo" --workdir /repo rhysd/actionlint:1.7.12; \
	fi

run:
	go run ./cmd/inari-server

docker:
	docker build -f deploy/docker/Dockerfile -t inari/server:dev .
