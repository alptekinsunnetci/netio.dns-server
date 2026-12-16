APP      := netio.dns-server
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "v0.2.0")
PKG      := ./...
LDFLAGS  := -s -w -X netio.dns-server/internal/buildinfo.Version=$(VERSION)

.PHONY: build build-all test test-race run tidy lint fmt clean docker

# The build is pure Go (CGO_ENABLED=0): the SQLite driver is modernc.org/sqlite.
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP) ./cmd/netio.dns-server

build-all:
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP)-linux-amd64 ./cmd/netio.dns-server
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP)-linux-arm64 ./cmd/netio.dns-server
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP)-windows-amd64.exe ./cmd/netio.dns-server
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP)-darwin-arm64 ./cmd/netio.dns-server

test:
	go test -count=1 $(PKG)

# The race detector needs cgo (a C compiler on PATH).
test-race:
	CGO_ENABLED=1 go test -race -count=1 $(PKG)

run:
	go run ./cmd/netio.dns-server -listen-udp :5353 -listen-tcp :5353 -http :8080

tidy:
	go mod tidy

lint:
	go vet $(PKG)
	@test -z "$$(gofmt -l cmd internal web)" || (gofmt -l cmd internal web; exit 1)

fmt:
	gofmt -w cmd internal web

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(APP):$(VERSION) .

clean:
	rm -rf bin/
