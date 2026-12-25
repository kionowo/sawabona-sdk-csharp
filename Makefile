# Sawabona C# SDK — build + test.
#
# Binds the shared proof kernel through P/Invoke (libsawabona_proof_ffi); HTTP,
# JSON and crypto are all from the .NET base class library. The native library
# must be discoverable at run time (here via LD_LIBRARY_PATH).

SAWABONA_FFI_DIR ?= ../sawabona
# The engine's own target directory: its dependencies are already compiled
# there, and /tmp is often a small tmpfs that a Rust build fills.
FFI_TARGET       ?= $(abspath $(SAWABONA_FFI_DIR))/target
FFI_LIBDIR       ?= $(FFI_TARGET)/release
# Whatever `dotnet` is on PATH, falling back to a per-user install.
#
# This was pinned to $(HOME)/.dotnet/dotnet, which builds on exactly one
# machine: a CI runner with the SDK on PATH failed with "not found", and so
# does any devcontainer that installed it elsewhere. The fallback keeps the
# per-user layout working for whoever set it up that way.
DOTNET           ?= $(shell command -v dotnet 2>/dev/null || echo $(HOME)/.dotnet/dotnet)

# Derived from whichever dotnet was found, not assumed.
export DOTNET_ROOT := $(patsubst %/,%,$(dir $(DOTNET)))
export DOTNET_CLI_TELEMETRY_OPTOUT := 1
# The shared conformance vectors are published with the engine, in the
# `sawabona` repository beside this one. `dotnet run` keeps the caller's directory, so the test's own relative
# fallback does not reach them; CI sets this, and so does a local run now.
export SAWABONA_VECTORS ?= $(abspath ../sawabona/tests/conformance/sawabona-sdk/vectors.json)

.PHONY: ffi build test test-conformance test-offline test-billing test-released natives pack smoke clean
ffi:
	cd $(SAWABONA_FFI_DIR) && CARGO_TARGET_DIR=$(FFI_TARGET) cargo build --release -p sawabona-proof-ffi

build:
	$(DOTNET) build src/Sawabona/Sawabona.csproj -c Release

test-conformance: ffi
	LD_LIBRARY_PATH=$(FFI_LIBDIR):$$LD_LIBRARY_PATH \
	    $(DOTNET) run --project test/Sawabona.Tests -c Release -- conformance

# Needs no kernel: the offline verifier is pure managed code. It reads the
# engine's KAT from ../sawabona, so the engine must be checked out beside this.
test-offline:
	$(DOTNET) run --project test/Sawabona.Tests -c Release -- offline

# The server-side billing client against a local stand-in. Needs no kernel and
# no engine checkout: billing never computes a proof. `make test` runs it too.
test-billing:
	$(DOTNET) run --project test/Sawabona.Tests -c Release -- billing

test: ffi
	LD_LIBRARY_PATH=$(FFI_LIBDIR):$$LD_LIBRARY_PATH \
	    $(DOTNET) run --project test/Sawabona.Tests -c Release

# The same suite against the released kernel (sawabona-proof-ffi on GitHub,
# checked against the pinned SHA256SUMS) instead of a cargo build: no Rust
# toolchain, and the bytes the NuGet package ships. Linux x86_64. CI runs this.
test-released:
	bash scripts/fetch-natives.sh linux-x64
	LD_LIBRARY_PATH=$(CURDIR)/native/runtimes/linux-x64/native:$$LD_LIBRARY_PATH \
	    $(DOTNET) run --project test/Sawabona.Tests -c Release

# The kernel for every runtime the package carries, into native/runtimes/.
natives:
	bash scripts/fetch-natives.sh

# Sawabona.Sdk.<version>.nupkg and .snupkg, into dist/.
pack: natives
	$(DOTNET) pack src/Sawabona/Sawabona.csproj -c Release -o dist

# A fresh project that references dist/'s package and runs the kernel from it.
smoke: pack
	bash scripts/consumer-smoke.sh dist

clean:
	rm -rf src/Sawabona/bin src/Sawabona/obj test/Sawabona.Tests/bin test/Sawabona.Tests/obj dist
