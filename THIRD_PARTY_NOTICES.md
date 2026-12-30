# Third-party components

RuShido is a port to Rust of [Hashido](https://github.com/ErsinZorba/Hashido), Copyright (C) 2026 Ersin Zorba, GPL-3.0-only.

| Component | Use | License |
|---|---|---|
| [WinFsp](https://github.com/winfsp/winfsp) | User mode file system driver; its DLL is loaded at run time, no code is copied and it is not distributed here | GPLv3 with FLOSS exception |
| [Slint](https://slint.dev) | User interface library, by SixtyFPS GmbH | GPLv3 |
| Unicode Character Database, `CaseFolding.txt` (Unicode 18.0) | `rust/crates/apfs-core/src/util/case_folding_table.rs` is generated from it | [Unicode License v3](https://www.unicode.org/license.txt) |

The other Rust libraries and their versions are listed in `rust/Cargo.lock`; each carries its own license.

## WinFsp
WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, <https://github.com/winfsp/winfsp>.
The FLOSS exception of WinFsp lets open source software link to its DLLs on condition that this copyright notice and the link to the
repository appear in the user interface (the About tab) and in the user documentation (the README).

## Unicode
Copyright © 1991-2026 Unicode, Inc. Distributed under the terms of the Unicode License v3.

## Apple lzfse (BSD-3-Clause)
`lzfse.rs` and `lzvn.rs` in `rust/crates/apfs-core/src/compression/` follow the format definition and the decoder of Apple's
[lzfse](https://github.com/lzfse/lzfse) (lzfse_internal.h, lzfse_fse.h/.c, lzfse_decode_base.c, lzvn_decode_base.c). The constant tables
that the format requires are taken from there.

```
Copyright (c) 2015-2016, Apple Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following
conditions are met:

1.  Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2.  Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer
    in the documentation and/or other materials provided with the distribution.

3.  Neither the name of the copyright holder(s) nor the names of any contributors may be used to endorse or promote products derived
    from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Documents used as reference (no code copied)
- Apple Inc., *Apple File System Reference* (2020-06-22).
- Joachim Metz, libfsapfs format documentation.
- apfs-fuse (GPL-2.0), for its behaviour only.
