# Third-party notices and data provenance

The project code is provided under [Apache-2.0](LICENSE). No external library is linked by the project beyond the standard MoonBit toolchain/runtime and core packages. The native CLI uses core filesystem and environment APIs. Python helpers use the standard library only. Public standards, schemas and data retain their respective terms.

## OASIS

[Common Security Advisory Framework 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html), OASIS Open. The field table and typed records are derived from `csaf_2.0/json_schema/csaf_json_schema.json` in [oasis-tcs/csaf](https://github.com/oasis-tcs/csaf/tree/e8fdccc765bca69456a91daa6a847288803164c1). The test index, validator fixtures and Cisco example are external inputs, not redistributed here. See [OASIS repository license terms](https://github.com/oasis-tcs/csaf/blob/e8fdccc765bca69456a91daa6a847288803164c1/csaf_2.0/LICENSE.md). This project is not endorsed by OASIS.

## Identifiers and statements

- NISTIR [7695](https://doi.org/10.6028/NIST.IR.7695) and [7696](https://doi.org/10.6028/NIST.IR.7696) are the CPE 2.3 naming and matching references. The implementation is written in MoonBit; no Java implementation is bundled.
- [OpenVEX specification](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md), v0.2.0; [Package URL](https://github.com/package-url/purl-spec); RFC 6901, RFC 3339 and BCP 47. See the [conformance ledger](docs/conformance.md) for implemented subsets.
- The language bitmap is derived from the [IANA language subtag registry](https://www.iana.org/assignments/language-subtag-registry/language-subtag-registry), file date 2026-11-30. It is not updated at runtime.
- CWE™ is a trademark of The MITRE Corporation. Copyright © 2006–2026, The MITRE Corporation. Registry validation uses non-reversible numeric fingerprints generated from [CWE view 1000](https://cwe.mitre.org/data/csv/1000.csv.zip); the source catalogue and descriptions are not bundled. [MITRE CWE Terms of Use and license](https://cwe.mitre.org/about/termsofuse.html) govern the source. This work is not affiliated with or endorsed by MITRE.

## FIRST

CVSS is a FIRST standard. See the [2.0 guide](https://www.first.org/cvss/v2/guide), [3.0](https://www.first.org/cvss/v3.0/specification-document) and [3.1](https://www.first.org/cvss/v3.1/specification-document) specifications. The attribute and enumeration metadata reflect the FIRST schemas referenced by CSAF. The following notice applies to those schema-derived elements:

```text
Copyright (c) 2017, FIRST.ORG, INC.
Copyright (c) 2021, FIRST.ORG, INC.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:
1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
   disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
   following disclaimer in the documentation and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
   products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS 'AS IS' AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
