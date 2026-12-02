# CEL fixture provenance

No redistributable public CEL sample is vendored. Specification text is not an event blob, and nothing was fetched from the network.

`cel_record_min.bin` is the smallest in-tree CEL 1.0 record stream this crate parses. The `TCG_CEL\0` prefix is the container magic used for auto-detect. After it, little-endian TLVs use a type byte and a `u32` length:

| Type | Name | Value |
| --- | --- | --- |
| 0 | recnum | `u64` |
| 1 | pcr | `u32` |
| 2 | digests | repeated `u16` algorithm id + registry digest |
| 3 | content type | `u32` |
| 4 | content | bytes for that content type |

Content-type ids: 0 `cel_version` (`u16` major, `u16` minor), 1 `pc_client_std` (`u32` event type + event bytes), 2 `ima_template` (`u16` name length + name + rest), 3 `coswid`, 4 `corim`. Any other content-type id is preserved as unknown content. This file contains version 1.0, a PCR 7 `pc_client_std` event with SHA-256 and SHA-384 digests, `ima_template` `ima-ng`, `coswid`, `corim`, and content type `0xDEAD`.

SHA-256: `ec52c2a4f74a16bea81a05253f583821d96b6572547618302b60e4035e4a49b1`

License: BSD-2-Clause, same as the repository. Authored in-tree on 2026-12-01.
