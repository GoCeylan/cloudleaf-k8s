BINARY := bin/cloudleaf
AGENT_BINARY := bin/demo-agent

.PHONY: build test vet demo plan-sample apply-sample clean

build:
	go build -o $(BINARY) ./cmd/cloudleaf
	go build -o $(AGENT_BINARY) ./cmd/demo-agent

vet:
	go vet ./...

test:
	go test -race -v ./...

demo:
	go run ./cmd/cloudleaf demo

plan-sample:
	go run ./cmd/cloudleaf plan --sample

apply-sample:
	go run ./cmd/cloudleaf apply --sample --dry-run

clean:
	rm -rf bin/
