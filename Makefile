# Makefile for Sentinel

CLANG ?= clang
CFLAGS := -O2 -g -Wall -Werror -target bpf
GO ?= go

# Architecture detection for bpf2go
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/ppc64le/powerpc/' | sed 's/mips.*/mips/')

.PHONY: all clean generate build run

all: generate build

# Generate Go bindings and compile BPF C code
generate:
	$(GO) generate ./...

# Build the Go binary
build:
	$(GO) build -o sentinel .

# Run the application (requires sudo)
run: build
	sudo ./sentinel

# Clean up build artifacts
clean:
	rm -f sentinel
	rm -f *_bpf*.go
	rm -f *.o
