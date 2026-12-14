BINARY := bin/oactl
CMD := ./cmd/oactl

.PHONY: all build test test-race bench lint install clean

all: build

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) $(CMD)

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

bench:
	go test -run=^$$ -bench=. -benchmem ./...

lint:
	go vet ./...

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="-s -w" $(CMD)

clean:
	rm -rf bin
