# libaribb61

Streaming MMT/TLV ACAS descrambler extracted from recdvb's acas implementation.
C++20 implementation with a small C API resembling libaribb25's stream API.
See [API contract](docs/API.md) for ownership, errors and current limitations.

Build (CMake, standalone Asio, OpenSSL libcrypto, PC/SC development files):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j1
ctest --test-dir build --output-on-failure
cmake --install build --prefix "$PWD/build/install"
```

On macOS uses the system PCSC framework; Linux uses libpcsclite.
The installed `b61dec` filter reads MMT/TLV from stdin and writes the
processed stream to stdout using the same library and card configuration.
Use `b61dec --cas-proxy HOST:PORT < input.tlv > output.tlv` for a CAS
proxy; omit the option for local PC/SC. The filter also accepts `--emm`,
`--strip` and `--verbose`, all off by default.
`pkg-config libaribb61` supplies flags to consumers. No tuner or remuxer included.

Source provenance: extracted from ../recdvb/acas, whose passthrough source records
upstream dantto4k revision 141fd49cf674c9c9e3f3c770a20b3291ff292969.
Preserved recdvb GPLv3 COPYING and upstream Apache-2.0 LICENSE.dantto4k;
this extraction does not relicense upstream material. Original source notices
remain in the implementation, including bundled crypto code.

### Static builds

Linux builds may select `-DARIBB61_AFALG_AES=ON` to use the kernel
AES implementation instead of the bundled AES routine. The filter encrypts
packet-specific CTR counter blocks in batches with kernel `ecb(aes)`, then
applies the resulting keystream to each packet in its original position.

Use `-DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF` for embedding the library.
The default remains shared. Static consumers also link the platform PC/SC,
thread and C++ runtime libraries (plus Winsock on Windows). Camellia uses
OpenSSL libcrypto; `pkg-config --static libaribb61` includes that dependency.
