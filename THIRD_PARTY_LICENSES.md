# Third-Party Licenses

The Rust source code in this repository is licensed under the MIT License (see [LICENSE](LICENSE)), except where third-party assets or ported components below retain their respective upstream licenses.

## Vendored NSIS Resources (`stub/resources/`)

- `stub/resources/resource.rc`, `resource.h`, `config.h`, `afxres.h`, `nsis.ico`, `uninst.ico`, `bitmap1.bmp`
- **License**: zlib/libpng License (`Zlib`) — see [stub/resources/LICENSE](stub/resources/LICENSE)

## NSIS Custom BZip2 Codec (`src/compress/bzip2/`)

The pure-Rust custom BZip2 codec in `src/compress/bzip2/` mirrors NSIS's `Source/cbzip2.h` and `Source/bzip2/` implementation, which carries Julian Seward's bzip2 license:

```text
This program, "bzip2" and associated library "libbzip2", are copyright (C) 1996-2000 Julian R Seward. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

      1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

      2. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.

      3. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.

      4. The name of the author may not be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

Julian Seward, Cambridge, UK.

jseward@acm.org
```

## Rust Crate Dependencies (`Cargo.lock`)

All Cargo dependencies are permissively licensed, including:

- `lzma-rust2`: `Apache-2.0`
- `encoding_rs`: `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- `zlib-rs`: `Zlib`
- `miniz_oxide`: `MIT OR Zlib OR Apache-2.0`
- `adler2`: `0BSD OR MIT OR Apache-2.0`
- `memchr`: `Unlicense OR MIT`
- `chrono`, `clap`, `crc32fast`, `flate2`, `indexmap`, `serde`, `serde_json`, `sha2`, `thiserror`, `windows-sys`, `tempfile`, and remaining crates: `MIT`, `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` (or `Unicode-3.0` / `LLVM-exception` / `LGPL-2.1-or-later` permissive/disjunctive options)
