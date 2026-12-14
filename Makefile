BINARY  := causewalk
PKG     := github.com/causewalk/causewalk
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: all build test lint rules e2e golden tidy clean check site site-serve

all: check build

build: ## Build bin/causewalk
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/causewalk

test: ## Unit and scenario tests
	go test -race ./...

lint: ## golangci-lint
	golangci-lint run

rules: ## Validate built-in rules (validator arrives with M1.5)
	@if [ -n "$$(find rules -name '*.yaml' 2>/dev/null)" ]; then \
		go run ./cmd/causewalk rules validate rules; \
	else \
		echo "rules: no rule files yet, skipping"; \
	fi

e2e: ## End-to-end tests (needs Docker)
	go test -tags e2e -count=1 ./test/e2e/...

golden: ## Regenerate golden files; review the diff!
	UPDATE_GOLDEN=1 go test ./...

tidy:
	go mod tidy

HUGO ?= hugo

site: ## Documentation site into site/public (needs Hugo >= 0.146), then check its links
	go run ./tools/docsite
	cd site && $(HUGO) --minify --gc --cleanDestinationDir --panicOnWarning
	go run ./tools/docsite -check site/public

site-serve: ## Documentation site with live reload at http://localhost:1313/causewalk/
	go run ./tools/docsite
	cd site && $(HUGO) server

check: lint test rules ## Everything required before calling a change done

clean:
	rm -rf bin dist site/public site/resources site/content/docs site/content/rules
