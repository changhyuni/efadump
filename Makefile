GO ?= go
CC ?= cc
CLANG ?= clang
MULTIARCH ?= $(shell $(CC) -print-multiarch)
BPF_INCLUDES ?= -I/usr/include/$(MULTIARCH) -I/usr/include
BPF_FLAGS ?= -target bpfel -g -O2 -Wall -Werror
FI_CFLAGS ?= $(shell pkg-config --cflags libfabric)
FI_LIBS ?= $(shell pkg-config --libs libfabric)
.PHONY: all test smoke test-examples clean check-format
all: bin/efadump

internal/trace/trace.o: bpf/trace.bpf.c bpf/metadata.h
	$(CLANG) $(BPF_FLAGS) $(BPF_INCLUDES) -fdebug-prefix-map=$(CURDIR)=. -c $< -o $@

# go:embed only reads files under its package directory.
internal/placement/placement.py: examples/kubernetes/placement.py
	cp $< $@

EMBEDDED := internal/trace/trace.o internal/placement/placement.py
GO_SOURCES := $(shell find cmd internal -name '*.go' ! -name '*_test.go')

bin/efadump: $(EMBEDDED) $(GO_SOURCES) go.mod go.sum Makefile | bin
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o $@ ./cmd/efadump

bin:
	mkdir -p $@

test: $(EMBEDDED) | bin
	$(GO) test ./...
	$(GO) vet ./...
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror tests/metadata.c -o bin/metadata-test
	bin/metadata-test
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-attributes tests/handlers.c -o bin/handlers-test
	bin/handlers-test

bin/loopback: tests/loopback.c | bin
	$(CC) -O2 -Wall -Wextra $(FI_CFLAGS) $< $(FI_LIBS) -o $@

bin/mr-workload: tests/mr-workload.c | bin
	$(CC) -O2 -Wall -Wextra $(FI_CFLAGS) $< $(FI_LIBS) -o $@

test-examples:
	bash -n examples/kubernetes/capture-node.sh
	python3 -B -m unittest discover -s examples/kubernetes

smoke: bin/efadump bin/loopback bin/mr-workload test-examples
	bash tests/smoke.sh

clean:
	rm -f $(EMBEDDED) bin/efadump bin/handlers-test bin/metadata-test bin/loopback bin/mr-workload

.PHONY: example test-wireshark
example: bin/efadump
	./bin/efadump demo -w - > examples/efadump-demo.pcapng

test-wireshark: bin/efadump
	bash tests/wireshark.sh

.PHONY: test-extcap
test-extcap: bin/efadump
	bash tests/extcap.sh

.PHONY: check dist
check-format:
	@test -z "$(wildcard *.go)" || { echo "Place Go files under cmd/ or internal/"; exit 1; }
	@files=$$(gofmt -l cmd internal) || exit 1; \
	if [ -n "$$files" ]; then echo "$$files"; exit 1; fi

check: check-format test smoke test-wireshark test-extcap
	$(GO) test -race ./...

dist: bin/efadump
	bash scripts/package.sh

PREFIX ?= /usr/local
.PHONY: install
install: bin/efadump
	install -Dm0755 bin/efadump "$(DESTDIR)$(PREFIX)/bin/efadump"
	install -Dm0644 docs/efadump.1 "$(DESTDIR)$(PREFIX)/share/man/man1/efadump.1"
