BINARY := p2pchat
PKG    := ./cmd/p2pchat

.PHONY: all build test race vet fmt clean

all: vet test build

build:
	go build -o $(BINARY) $(PKG)

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -f $(BINARY)