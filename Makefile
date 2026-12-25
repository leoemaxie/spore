.PHONY: fmt lint filesize vet test vuln check build install

fmt:
	golangci-lint fmt ./...

lint:
	golangci-lint run ./...

filesize:
	go run ./scripts/filecheck

vet:
	go vet ./...
	GOOS=windows go vet ./...
	GOOS=darwin go vet ./...

test:
	go test -race -count=1 ./...

vuln:
	govulncheck ./...

check: filesize vet lint test vuln

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/spore ./cmd/spore

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" ./cmd/spore
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/molt-plugin-spore ./cmd/molt-plugin-spore
