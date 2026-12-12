# Third-party notices and data provenance

The project code is provided under [Apache-2.0](LICENSE). No external library is linked by the project beyond the standard MoonBit toolchain/runtime and core packages. The native CLI uses core filesystem and environment APIs. Python helpers use the standard library only. Public standards, schemas and data retain their respective terms.

## OASIS

[Common Security Advisory Framework 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html), OASIS Open. The field table and typed records are derived from `csaf_2.0/json_schema/csaf_json_schema.json` in [oasis-tcs/csaf](https://github.com/oasis-tcs/csaf/tree/e8fdccc765bca69456a91daa6a847288803164c1). The test index, validator fixtures and Cisco example are external inputs, not redistributed here. See [OASIS repository license terms](https://github.com/oasis-tcs/csaf/blob/e8fdccc765bca69456a91daa6a847288803164c1/csaf_2.0/LICENSE.md). This project is not endorsed by OASIS.

## Identifiers and statements

- NISTIR [7695](https://doi.org/10.6028/NIST.IR.7695) and [7696](https://doi.org/10.6028/NIST.IR.7696) are the CPE 2.3 naming and matching references. The implementation is written in MoonBit; no Java implementation is bundled.
- [OpenVEX specification](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md), v0.2.0; [Package URL](https://github.com/package-url/purl-spec); RFC 6901, RFC 3339 and BCP 47. See the [conformance ledger](docs/conformance.md) for implemented subsets.

## MITRE Common Weakness Enumeration (CWE™)

Copyright © 2006–2026, The MITRE Corporation. Preserve this copyright designation and the following [CWE Terms of Use license](https://cwe.mitre.org/about/termsofuse.html) with copies. The terms also contain disclaimers; the information is provided as is. No affiliation, endorsement or certification is implied.

> CWE™ is free to use by any organization or individual for any research, development, and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. CWE is a trademark of The MITRE Corporation.

Source: [CWE 5.0, view 1000](https://cwe.mitre.org/data/definitions/1000.html), dated 2026-10-28 in the [view XML](https://cwe.mitre.org/data/xml/views/1000.xml.zip). [CSV archive](https://cwe.mitre.org/data/csv/1000.csv.zip) retrieved and rechecked 2026-12-12:

- `1000.csv.zip` SHA-256: `b3b8fc1bb6e2398ce4f1a7b0f5f74949f6cd568a26190d203e1103c3aafa6ff5`.
- Uncompressed `1000.csv` SHA-256: `209e189bcfcea184a39a67a6ce90a491359661f46d8f24b744cf594b7b68ded2`.

`csaf/cwe.mbt` retains 956 numeric `CWE-ID` keys and fingerprints of the exact `Name` strings (start at zero, multiply by 131 and add each Unicode scalar, modulo 2⁶³). A separate literal historical title for CWE-79 is accepted for compatibility; it is not a 957th registry row. No descriptions, CSV, XML or full catalog are shipped. This comparison can collide and is not a security digest or proof of authenticity.

## IANA Language Subtag Registry

[Registry data](https://www.iana.org/assignments/language-subtag-registry/language-subtag-registry), File-Date 2026-11-30, rechecked 2026-12-12. SHA-256: `8e63b8727190f7cf5749eab38213958292d08d81da84efadf252ad2186aad113`.

`csaf/languages.mbt` packs two- and three-letter primary `language` subtag codes into a 4,563-hex-digit bitmap (base 26, offset 676 for triples, four codes per digit). The range entry contributes its first code; private ranges including `qaa..qtz` are handled separately. No registry descriptions or registration forms are included. This is not a full BCP 47 validator.

Under the [IANA/IETF joint statement of 2021-11-10](https://www.iana.org/help/licensing-terms), applicable rights in the **protocol registry data** are subject to [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/legalcode). This does not extend to other site material, linked RFC text, trademarks, patents or unrelated third-party content. No IANA or IETF endorsement is implied. Apache-2.0 covers this project's own contributions, not a relicensing of these sources.

### Rechecking the two snapshots

Keep raw downloads outside the source tree. Run `python3 scripts/registries.py --check LANGUAGE_FILE 1000.csv.zip` to verify both input hashes and regenerated constants. These URLs can change. For an intentional refresh, omit `--check` to preview constants, review the data and terms, update the hashes, dates and tables together, preserve the separate alias and hand-written checks, format and rerun all tests. Validation never downloads data.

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
