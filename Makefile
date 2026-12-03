# agentkey and, on macOS, its Secure Enclave helper (agentkey-se, Swift/CryptoKit).
BIN ?= $(shell go env GOPATH)/bin

.PHONY: all build install test test-se clean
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

# Uses this Mac's Secure Enclave: creates, uses and deletes test keys.
test-se: build
	AGENTKEY_TEST_SE=1 AGENTKEY_SE=$(CURDIR)/bin/agentkey-se go test ./...

clean:
	rm -rf bin
