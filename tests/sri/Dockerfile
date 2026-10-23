# The gateway's build dependencies and the SRI tools of the interop suite,
# built at their pinned revisions, in one image.  The gateway needs Linux,
# so this is how the suite runs on macOS; tests/sri/docker.sh drives it.
#
#   docker build -t sv2cc-sri-interop -f tests/sri/Dockerfile .
#
# cpuminer is built with -march=native on x86-64: run the image on the
# machine that built it.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
		build-essential cmake pkg-config git ca-certificates curl python3 python3-nacl \
		libsodium-dev libcurl4-openssl-dev libjansson-dev libmicrohttpd-dev \
		automake autoconf libtool libssl-dev libgmp-dev zlib1g-dev capnproto libcapnp-dev \
	&& rm -rf /var/lib/apt/lists/*
RUN git clone -q --depth 1 -b v0.7.1 https://github.com/bitcoin-core/secp256k1 /tmp/secp256k1 \
	&& cmake -S /tmp/secp256k1 -B /tmp/secp256k1/build -DCMAKE_BUILD_TYPE=Release \
		-DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON \
		-DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON -DSECP256K1_BUILD_TESTS=OFF \
		-DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_BENCHMARK=OFF \
		-DSECP256K1_BUILD_CTIME_TESTS=OFF > /dev/null \
	&& cmake --build /tmp/secp256k1/build -j > /dev/null && cmake --install /tmp/secp256k1/build > /dev/null \
	&& ldconfig && rm -rf /tmp/secp256k1
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain stable
COPY interop /opt/sv2cc/interop
COPY tests/sri/build.sh /opt/sv2cc/tests/sri/build.sh
RUN /opt/sv2cc/tests/sri/build.sh /opt/sri && rm -rf /opt/sri/target /opt/sri/src /opt/cargo/registry /opt/cargo/git
ENV SRI_BIN=/opt/sri
