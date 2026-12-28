# Aggregated Trust List (ATL) for C2PA


A compendium of certificates used for validation of C2PA manifests and their CAWG counterparts in the C2PA ecosystem and related programs. Intended for validators that want an independently maintained trust source *not limited* to the [official C2PA trust list](https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#c2pa-trust-list) maintained by Google.

## tl;dr usage with [c2patool](https://github.com/contentauth/c2patool)

```bash
c2patool sample/seedream-higgsfield.png --trust_anchors https://github.com/bgon/atl-trust-list/blob/main/atl_bundle_anchors.pem
```

## What's in it?
It inludes the **offcial C2PA conformance Program**, the **SONY cameras**, the **IPTC Origin Verified News Publishers**, The **Ring Security Cameras**, **Common CA Database** and **Mozilla S/MIME** lists.

In addition, the **CLOUT** lists allow to validate assets signed by:
[GlobalSign](https://globalsign.com), [SSL.com](https://ssl.com), [DigiCert](https://digicert.com), [Canon](https://canon.com), [Nikon](https://nikon.com), [Higgsfield](https://higgsfield.ai), [VWFNDR](https://vwfndr.com), [Canva](https://canva.com), [Recraft](https://recraft.ai), [Creatify](https://creatify.ai), [Topaz Labs](https://topazlabs.com), [ProofMode](https://proofmode.org), [Anthropic](https://anthropic.com), [Ideogram](https://ideogram.ai), [Zoom](https://zoom.us), [fal.ai](https://fal.ai), [Pixelcut](https://pixelcut.ai), [Suno](https://suno.com), [Digimarc](https://digimarc.com), [Trusteddit](https://trusteddit.com), [OpenAI](https://openai.com), [Trufo](https://trufo.ai), [Leica](https://leica-camera.com), [RealReel](https://www.realreel.xyz/), [Truepic](https://truepic.com), [Capture One](https://captureone.com), [AFP](https://afp.com), [Wacom](https://wacom.com), [DVIDS](https://dvidshub.net), [Black Forest Labs](https://blackforestlabs.ai), [Cloudflare](https://cloudflare.com), [CBC](https://cbc.ca), [ByteDance](https://bytedance.com), [Runway](https://runwayml.com)...etc.

ATL is a discovery and trust-list convenience, not a substitute for a validator's own security policy. Validators should still check certificate validity, revocation status, chain construction, and the signing context before trusting a signature.

## Black list
The `black_list.txt` file allows to add an extra layer of validation on top of all the lists.  

- Intermediate certificates from the [official C2PA trust list](https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#c2pa-trust-list) for the **Pixel phone** are blacklisted as default, as they can be used to [sign arbitrary data](https://www.da.vidbuchanan.co.uk/blog/android-c2pa.html).

- All **Sony Cameras** intermediates certificates are also blacklisted as default, as they can be used to [sign arbitrary data](https://hackerfactor.com/blog/index.php?/archives/1107-C2PA-and-Consistently-Inconsistent-Validators.html).


## Included lists
<!-- trusted-lists:start -->
| Filename | Description | Entries |
| --- | --- | ---: |
| `SONY-ANCHORS` | Subordinate Certificate Authorities (CAs) used to validate C2PA manifest certificates chain for SONY Cameras. | 4 |
| `IPTC-ALLOWED` | End-entity certificates registry built specifically for the journalism and media industry, maintained by the International Press Telecommunications Council (IPTC) | 15 |
| `RING` | Root and End-entity certificates for The Ring Security Cameras. | 43 |
| `CLOUT-ALLOWED` | End-entity certificates used to sign C2PA manifests. Independently maintained alongside the official C2PA Trust List | 20 |
| `CLOUT-ANCHORS` | X.509 root or subordinate Certificate Authorities(CAs) used to validate C2PA manifest certificates chain. Independently maintained alongside the official C2PA Trust List | 78 |
| `C2PA-ANCHORS` | The verified conforming generator X.509 root or subordinate Certificate Authorities(CAs) maintained by Google on the official C2PA Trust Lists. | 38 |
| `C2PA-TSA-ANCHORS` | The verified conforming generator X.509 root or subordinate Time Stamping Authorities(TSAs) maintained by Google on the official C2PA Trust Lists. | 26 |
| `C2PA-ITL-ALLOWED` | Temporary digital certificates assigned to individual devices or software tools (the "end-entities") during the early, transitional phase of the C2PA ecosystem. | 115 |
| `C2PA-ITL-ANCHORS` | Temporary set of root cryptographic certificates used to validate digital signatures on Content Credentials during the early years of the C2PA ecosystem. | 26 |
| `CCADB-ANCHORS-SHA256` | Central repository managed jointly by major browser and operating system vendors—including Mozilla, Microsoft, Google, Apple, and Cisco to track and audit the digital Certificate Authorities (CAs) that secure the internet. | 923 |
| `MOZILLA-SMIME-ANCHORS` | Collection of trusted root certificates (trust anchors) managed by Mozilla that are specifically designated to validate S/MIME certificates. | 83 |
<!-- trusted-lists:end -->

Each trust list entry in `src/config.ts` includes:

- `filename` - unique identifier for the list (ASCII, 64 characters max)
- `name` - name of the list (64 characters max)
- `extension` - format of the list (`pem` or `csv`)
- `remoteHost` - host of the list, for example `https://ccadb.my.salesforce-sites.com`
- `path` - path to the list, for example `/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Email`
- `description` - short description of the list (256 characters max)
- `infoUrl` - link to information about the list (2048 characters max)
- `license` - license when applicable

A list with empty `remoteHost` and `path` is treated as a local list and is read
from `trust-lists/`.

## Usage

### c2patool/c2pa-rs compatible lists

- `atl_bundle_anchors.pem`  
Combined *atl_manifest_anchors* and *atl_tsa_anchors*, deduplicated
- `atl_manifest_anchors.pem`  
CA certificates without the *id-kp-timeStamping* (1.3.6.1.5.5.7.3.8) EKU
- `atl_tsa_anchors.pem`  
id-kp-timeStamping (1.3.6.1.5.5.7.3.8) EKU CA TSA certificates
- `atl_allowed_list.pem`  
End-entity certificates
- `atl_allowed.sha256.txt`
Base64-encoded SHA-256 digest bytes of the End-entity certificates

All anchor bundles require the `id-ce-basicConstraints` extension with `CA:TRUE` and may contain root and intermediate CA certificates. A certificate carrying the *id-kp-timeStamping* EKU is written to `atl_tsa_anchors.pem`; every other CA certificate is written to `atl_manifest_anchors.pem`.

### JSON grouped list
- `C2PA-ATL-SHA-256-TRUST-LIST.json`  
SHA-256 hashes of the certificates in the ATL trust list, plus CA certificates referenced by Subject Key Identifier, grouped by lists.

### Black List
- `black_list.txt` - SHA-256 hashes of certificates excluded from all generated outputs

The generator reads `black_list.txt` and removes matching hashes from every trust list before writing the generated outputs. The file can contain comments and blank lines alongside one SHA-256 hash per line.

### Outside Validity List
- `outside_validity_list.txt` - SHA-256 hashes of expired or not-yet-valid certificates, maintained by `pnpm validity`

The `outside validity list` is maintained by `pnpm validity`, but the generator does not filter outputs with it.

## Generate/Update the lists
### Requirements

- Node.js **22.18.0 or newer** (native TypeScript type stripping)
- pnpm

### Setup

```bash
pnpm install
```

### Usage

The generator:

1. Imports the configured trust lists from `src/config.ts`.
2. Downloads remote lists into `trust-lists/` (unless `--no-download` is used).
3. Extracts a SHA-256 digest for each certificate in each list.
4. Removes hashes listed in `black_list.txt`.
5. Writes the ATL JSON output and allowed hash list to the project root by default.
6. Writes the anchor bundles and `atl_allowed_list.pem` from the configured PEM lists.

The PEM bundles are built only from lists configured with `extension: "pem"`.
Certificates with `Basic Constraints: CA:TRUE` are split by Extended Key Usage:

- `atl_manifest_anchors.pem` contains CA certificates without the `id-kp-timeStamping` EKU.
- `atl_tsa_anchors.pem` contains certificates with the `id-kp-timeStamping` EKU.
- `atl_bundle_anchors.pem` contains all certificates from the two anchor bundles.

All other certificates, including those without the `Basic Constraints` extension, are written to `atl_allowed_list.pem`.

Every generated PEM file starts with the UTC ISO 8601 datetime when the files were generated, followed by a separator line:

```text
# ATL Trust List Sequence: 2026-12-28T16:30:00.000Z
# ---------------
```

Duplicate certificates across lists are written once. Certificates are grouped by source list, with a header containing the source list name and description. Each certificate block is preceded by a comment naming its source trust list and another comment containing its common name, organization, EKU identifiers when present, and expiration date:

```text
# IPTC - Verified News Publishers
# CN="AGENCE FRANCE PRESSE", O="AGENCE FRANCE PRESSE", EKU=id-kp-clientAuth;id-kp-emailProtection;, expires:2025-10-19
```

The `EKU=` field is omitted when the certificate has no Extended Key Usage extension. Unknown EKU OIDs are written verbatim. The CCADB CSV list is excluded because it contains no PEM certificates.

`atl_allowed.sha256.txt` contains only the certificates from `atl_allowed_list.pem`, using the same source headers and CN/O/EKU/expiry comments. It does not include the PEM sequence header or the per-certificate source-name comment. Its hash lines are the Base64 encoding of the raw SHA-256 digest bytes.

`C2PA-ATL-SHA-256-TRUST-LIST.json` contains:

- `id` - identifier of the list (from the config `filename`)
- `name` - name of the list
- `description` - short description of the list
- `infoUrl` - link to information about the list
- `sha256` - array of certificate SHA-256 hashes as uppercase hex
- `caCertificates` - object mapping each CA certificate's lowercase-hex `id-ce-subjectKeyIdentifier` to its raw DER certificate encoded as continuous Base64
- `lastModified` - modification time of the source list file

Example `caCertificates` entry:

```json
{
  "da7be1bdb42c8a85e010d66b9ac74af1fadff637": "MIID...BASE64_DER_DATA...=="
}
```

CA certificates are included only when they have `Basic Constraints: CA:TRUE` and an `id-ce-subjectKeyIdentifier` extension. Blacklisted certificates are excluded.

#### Generate the JSON output, allowed hash list, and PEM certificate bundles:

```bash
pnpm generate
```

#### Refresh the generated Trusted lists table in `README.md` from the local files:

```bash
pnpm readme
```

This command does not download lists. Run `pnpm generate` first if the files are missing.

#### Generate only the JSON or allowed hash output, or write to a different directory:

```bash
pnpm generate --format json
pnpm generate --format txt --output /tmp/atl
```

`--format txt` writes `atl_allowed.sha256.txt`. The four PEM bundles are always generated alongside the selected output format.


#### Use existing trust list files without downloading them:

```bash
pnpm generate --no-download
```

###  Options

```text
--format <json|txt|both>  Output format (default: both)
--output <dir>            Output directory (default: project root)
--lists-dir <dir>         Directory containing trust list files
                          (default: trust-lists)
--no-download             Use existing trust list files without downloading
-h, --help                Show help
```

### Certificate validity and outside validity list

#### Check the validity period of every certificate in the PEM trust lists and update `outside_validity_list.txt`:

```bash
pnpm validity
```

The command adds the SHA-256 hash of every expired or not-yet-valid certificate to `outside_validity_list.txt`, with a comment containing the certificate common name and the relevant validity date:

```text
# "Expired Test CA", expired 2021-01-01
A1B2...
```

Dates are written in UTC using `YYYY-MM-DD`. Existing entries and comments are preserved; only new hashes are appended. The CCADB CSV list is not scanned because it does not contain PEM certificates. The outside validity list does not filter the generated ATL output.

The command reads existing local files and does not download lists. Run `pnpm generate` first if the trust list files are missing.

#### Validity options

```text
--lists-dir <dir>              Directory containing trust list files
                               (default: trust-lists)
--outside-validity-list <file> Outside validity list file to update
                               (default: outside_validity_list.txt in project root)
--now <iso-date>               Evaluate validity at this date instead of now
-h, --help                     Show help
```

## Type checking and tests

```bash
pnpm check
pnpm test
```

Type checking uses `tsc --noEmit`; tests in `tests/` use Node's built-in test runner.
