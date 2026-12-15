# Build the BPF objects. Needs clang with the BPF target (Debian/Ubuntu:
# apt install clang llvm libbpf-dev), and kernel headers for your distro.
CLANG   ?= clang
ARCH    ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CFLAGS  := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(ARCH)
INCLUDES := -I/usr/include/$(shell uname -m)-linux-gnu

BPF_OBJS := bpf/portdrop.bpf.o bpf/processfilter.bpf.o

.PHONY: all bpf build test clean run-snippet

all: bpf build

bpf: $(BPF_OBJS)

bpf/%.bpf.o: bpf/%.bpf.c
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $< -o $@

build:
	go build -o bin/portdrop ./cmd/portdrop
	go build -o bin/processfilter ./cmd/processfilter

test: run-snippet
	go vet ./...

# Problem 3 needs no privileges, so it runs anywhere.
run-snippet:
	@echo "--- original snippet"
	@go run ./snippet/original
	@echo "--- same code with a short sleep before main returns"
	@go run ./snippet/withwait

clean:
	rm -rf bin $(BPF_OBJS)
