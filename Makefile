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

# The verifier matrix rebuilds trace.o with each compiler. Rebuild peers
# alongside it, while keeping the two probe collections independent.
internal/trace/trace.o: bpf/trace.bpf.c bpf/metadata.h | internal/trace/peers.o
	$(CLANG) $(BPF_FLAGS) $(BPF_INCLUDES) -fdebug-prefix-map=$(CURDIR)=. -c $< -o $@

internal/trace/peers.o: bpf/peers.bpf.c
	$(CLANG) $(BPF_FLAGS) -mcpu=v3 $(BPF_INCLUDES) -fdebug-prefix-map=$(CURDIR)=. -c $< -o $@

# A module install embeds the checked-in probe. Source builds test fresh C.
ifeq ($(shell $(GO) env GOOS GOARCH | paste -sd/ -),linux/amd64)
EMBEDDED := internal/trace/trace.o internal/trace/peers.o
PROBE_TAG := -tags=efadump_local
endif

.PHONY: update-bpf
LLVM_STRIP ?= llvm-strip
update-bpf: internal/trace/trace.o
	$(LLVM_STRIP) -g -o internal/trace/trace_bpfel.o $<
	$(LLVM_STRIP) -g -o internal/trace/peers_bpfel.o internal/trace/peers.o
GO_SOURCES := $(shell find cmd internal examples/kubernetes -name '*.go' ! -name '*_test.go')

bin/efadump: $(EMBEDDED) $(GO_SOURCES) examples/kubernetes/placement.py go.mod go.sum Makefile | bin
	CGO_ENABLED=0 $(GO) build $(PROBE_TAG) -trimpath -buildvcs=false -o $@ ./cmd/efadump

bin:
	mkdir -p $@

test: $(EMBEDDED) | bin
	$(GO) test $(PROBE_TAG) ./...
	$(GO) vet $(PROBE_TAG) ./...
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror tests/metadata.c -o bin/metadata-test
	bin/metadata-test
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-attributes tests/handlers.c -o bin/handlers-test
	bin/handlers-test
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-attributes tests/peers.c -o bin/peers-test
	bin/peers-test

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
	rm -f $(EMBEDDED) bin/efadump bin/handlers-test bin/peers-test bin/metadata-test bin/loopback bin/mr-workload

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
	@files=$$(gofmt -l cmd internal examples/kubernetes) || exit 1; \
	if [ -n "$$files" ]; then echo "$$files"; exit 1; fi

check: check-format test smoke test-wireshark test-extcap
	$(GO) test $(PROBE_TAG) -race ./...

dist: bin/efadump
	bash scripts/package.sh

PREFIX ?= /usr/local
.PHONY: install
install: bin/efadump
	install -Dm0755 bin/efadump "$(DESTDIR)$(PREFIX)/bin/efadump"
	install -Dm0644 docs/efadump.1 "$(DESTDIR)$(PREFIX)/share/man/man1/efadump.1"
