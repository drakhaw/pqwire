# Benchmark results

Produced by `python bench/benchmark.py` (liboqs 0.16.0 for the HQC and SLH-DSA rows) on 2026-12-07.
Numbers depend on the CPU and the OpenSSL build; run the script on your own hardware.

pqwire 1.0.0, Python 3.14.4, cryptography 51.0.1 (OpenSSL 4.1.1 1 Dec 2026), Intel(R) Core(TM) i7-8750H CPU @ 2.20GHz, 1 thread

### Handshake

| KEM | mode | msg1 B | msg2 B | client ms | server ms | server handshakes/s |
|---|---:|---:|---:|---:|---:|---:|
| X-Wing (X25519+ML-KEM-768) | FS | 2364 | 1137 | 0.71 | 0.31 | 3,274 |
| X-Wing (X25519+ML-KEM-768) | FS + client auth | 2372 | 2257 | 0.81 | 0.45 | 2,220 |
| X-Wing (X25519+ML-KEM-768) | no FS | 1148 | 33 | 0.21 | 0.15 | 6,783 |
| QSF P-384+ML-KEM-1024 | FS | 3262 | 1634 | 2.35 | 1.22 | 823 |
| QSF P-384+ML-KEM-1024 | FS + client auth | 3270 | 3251 | 2.85 | 1.89 | 528 |
| QSF P-384+ML-KEM-1024 | no FS | 1645 | 33 | 0.75 | 0.51 | 1,945 |
| QSF P-256+ML-KEM-768 | FS | 2366 | 1138 | 0.83 | 0.41 | 2,435 |
| QSF P-256+ML-KEM-768 | FS + client auth | 2374 | 2259 | 0.99 | 0.61 | 1,628 |
| QSF P-256+ML-KEM-768 | no FS | 1149 | 33 | 0.27 | 0.21 | 4,790 |
| X-Wing+HQC-1 (experimental) | FS | 9038 | 5570 | 30.69 | 9.72 | 103 |
| X-Wing+HQC-1 (experimental) | FS + client auth | 9046 | 11123 | 35.94 | 14.14 | 71 |
| X-Wing+HQC-1 (experimental) | no FS | 5581 | 33 | 3.95 | 5.80 | 173 |

### Records (after the handshake)

| AEAD | stream seal MB/s (16 KiB) | stream open MB/s | UDP seal pkts/s (1400 B) | UDP open pkts/s |
|---|---:|---:|---:|---:|
| AES256_GCM | 1,838 | 1,851 | 215,109 | 183,161 |
| CHACHA20_POLY1305 | 1,211 | 1,212 | 182,458 | 173,003 |

Overhead: stream record 17 B; UDP packet 23-26 B.

### One-shot and file encryption (X-Wing)

| operation | time | size overhead |
|---|---:|---:|
| seal 1 KiB | 0.19 ms | 1146 B |
| open 1 KiB | 0.33 ms |  |
| seal_stream 32 MiB | 1,912 MB/s | 9328 B |
| open_stream 32 MiB | 1,837 MB/s |  |

### HTTP (per request, after the session handshake)

| request + response (both sides) | requests/s | added headers | body overhead |
|---|---:|---:|---:|
| 86 µs | 11,627 | 175 B | 33 B |

### Signatures (pqwire.sign)

| algorithm | public key B | signature B | keygen ms | sign ms | verify ms |
|---|---:|---:|---:|---:|---:|
| ed25519-mldsa65 | 1984 | 3373 | 0.36 | 0.38 | 0.23 |
| ed25519-slhdsa-sha2-128s | 64 | 7920 | 77.24 | 594.29 | 0.77 |

