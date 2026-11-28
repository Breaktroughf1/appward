VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/BreaktroughF1/appward/internal/cli.Version=$(VERSION)

.PHONY: build test race lint demo cover clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o appward ./cmd/appward

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...


demo:
	go run ./internal/fixture/cmd/mkdemo.go demo

cover:
	go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

clean:
	rm -rf appward dist coverage.out
