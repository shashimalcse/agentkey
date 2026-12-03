# agentkey and, on macOS, its Secure Enclave helper (agentkey-se, Swift/CryptoKit).
BIN ?= $(shell go env GOPATH)/bin

.PHONY: all build install test test-se dist npm clean
all: build

build:
	go build -o bin/agentkey ./cmd/agentkey
ifeq ($(shell uname),Darwin)
	swiftc -O helpers/se/main.swift -o bin/agentkey-se
endif

install: build
	install -m 0755 bin/agentkey $(BIN)/agentkey
ifeq ($(shell uname),Darwin)
	install -m 0755 bin/agentkey-se $(BIN)/agentkey-se
endif

test:
	go test ./...
	node --test npm/test/*.test.js

# Uses this Mac's Secure Enclave: creates, uses and deletes test keys.
test-se: build
	AGENTKEY_TEST_SE=1 AGENTKEY_SE=$(CURDIR)/bin/agentkey-se go test ./...

# Release archives and SHA256SUMS in dist/ (see scripts/dist.sh).
dist:
	scripts/dist.sh

# The npm package from those archives: dist/npm and dist/shashimalcse-agentkey-<version>.tgz.
npm: dist
	scripts/npm.sh

clean:
	rm -rf bin dist
