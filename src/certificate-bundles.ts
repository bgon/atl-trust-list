import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { parsePemCertificates } from "./certificates.ts";
import { trustListFilePath } from "./download.ts";
import { pemBlockToDer } from "./hash.ts";
import type {
  CertificateBundleGroup,
  CertificateBundlePaths,
  CertificateBundles,
  PemCertificate,
  TrustListSource,
} from "./types.ts";

export const MANIFEST_ANCHORS_FILENAME = "atl_manifest_anchors.pem";
export const TSA_ANCHORS_FILENAME = "atl_tsa_anchors.pem";
export const BUNDLE_ANCHORS_FILENAME = "atl_bundle_anchors.pem";
export const ALLOWED_LIST_FILENAME = "atl_allowed_list.pem";
export const ALLOWED_HASHES_FILENAME = "atl_allowed.sha256.txt";

const TIMESTAMPING_EKU_OID = "1.3.6.1.5.5.7.3.8";
const TRUST_LIST_SEPARATOR = "# ---------------";

const EXTENDED_KEY_USAGE_NAMES: Record<string, string> = {
  "2.5.29.37.0": "anyExtendedKeyUsage",
  "1.3.6.1.5.5.7.3.1": "id-kp-serverAuth",
  "1.3.6.1.5.5.7.3.2": "id-kp-clientAuth",
  "1.3.6.1.5.5.7.3.3": "id-kp-codeSigning",
  "1.3.6.1.5.5.7.3.4": "id-kp-emailProtection",
  "1.3.6.1.5.5.7.3.5": "id-kp-ipsecEndSystem",
  "1.3.6.1.5.5.7.3.6": "id-kp-ipsecTunnel",
  "1.3.6.1.5.5.7.3.7": "id-kp-ipsecUser",
  "1.3.6.1.5.5.7.3.8": "id-kp-timeStamping",
  "1.3.6.1.5.5.7.3.9": "id-kp-OCSPSigning",
  "1.3.6.1.5.5.7.3.10": "id-kp-dvcs",
  "1.3.6.1.5.5.7.3.17": "id-kp-ipsecIKE",
  "1.3.6.1.5.5.7.3.21": "id-kp-secureShellClient",
  "1.3.6.1.5.5.7.3.22": "id-kp-secureShellServer",
  "1.3.6.1.5.5.7.3.35": "id-kp-bundleSecurity",
  "1.3.6.1.5.5.7.3.36": "id-kp-documentSigning",
  "1.3.6.1.4.1.62558.2.1": "c2pa-kp-claimSigning",
  "1.2.840.113583.1.1.5": "pdfAuthenticDocumentsTrust",
  "1.2.840.113583.1.1.7": "pdfUbiquityTrust",
  "1.3.6.1.4.1.311.3.10.3.12": "ms-old-documentSigning",
  "1.3.6.1.4.1.311.10.3.12": "ms-documentSigning",
  "1.3.6.1.4.1.311.10.3.4": "ms-encryptedFileSystem",
  "1.3.6.1.4.1.311.20.2.2": "ms-smartcardLogon",
  "1.3.6.1.4.1.311.21.6": "ms-keyRecovery",
};

function oneLine(value: string): string {
  return value.replace(/\r?\n/g, " ");
}

function formatSequenceHeader(generatedAt: Date): string {
  return `# ATL Trust List Sequence: ${generatedAt.toISOString()}\n${TRUST_LIST_SEPARATOR}\n`;
}

function formatGroupHeader(group: CertificateBundleGroup): string {
  return `# ${oneLine(group.name)}\n# ${oneLine(group.description)}`;
}

function formatCertificateComment(certificate: PemCertificate): string {
  const fields = [
    `CN=${JSON.stringify(certificate.commonName)}`,
    `O=${JSON.stringify(certificate.organization)}`,
  ];

  if (certificate.extendedKeyUsage.length > 0) {
    const ekus = certificate.extendedKeyUsage.map(
      (oid) => EXTENDED_KEY_USAGE_NAMES[oid] ?? oid,
    );

    fields.push(`EKU=${ekus.join(";")};`);
  }

  fields.push(`expires:${certificate.validTo.toISOString().slice(0, 10)}`);

  return `# ${fields.join(", ")}`;
}

function formatCertificateBlock(
  certificate: PemCertificate,
  group: CertificateBundleGroup,
): string {
  return [
    `# ${oneLine(group.name)}`,
    formatCertificateComment(certificate),
    certificate.pem,
  ].join("\n");
}

function formatAllowedHash(certificate: PemCertificate): string {
  const hash = Buffer.from(certificate.sha256, "hex").toString("base64");

  return `${formatCertificateComment(certificate)}\n${hash}`;
}

function certificateBase64(certificate: PemCertificate): string {
  return pemBlockToDer(certificate.pem).toString("base64");
}

function serializeGroups(
  groups: CertificateBundleGroup[],
  formatEntry: (
    certificate: PemCertificate,
    group: CertificateBundleGroup,
  ) => string,
): string {
  const populated = groups.filter((group) => group.certificates.length > 0);

  if (populated.length === 0) {
    return "";
  }

  const serialized = populated.map((group) => {
    const header = formatGroupHeader(group);
    const entries = group.certificates
      .map((certificate) => formatEntry(certificate, group))
      .join("\n\n");

    return `${header}\n\n${entries}`;
  });

  return `${serialized.join("\n\n")}\n`;
}

function serializePemBundle(
  groups: CertificateBundleGroup[],
  sequenceHeader: string,
): string {
  return `${sequenceHeader}${serializeGroups(groups, formatCertificateBlock)}`;
}

export function serializeCertificateBundle(
  groups: CertificateBundleGroup[],
  generatedAt: Date = new Date(),
): string {
  return serializePemBundle(groups, formatSequenceHeader(generatedAt));
}

export function serializeAllowedHashes(
  groups: CertificateBundleGroup[],
): string {
  return serializeGroups(groups, formatAllowedHash);
}

export async function collectCertificateBundles(
  sources: TrustListSource[],
  trustedListsDir: string,
  blackList: ReadonlySet<string> = new Set(),
): Promise<CertificateBundles> {
  const manifestAnchors: CertificateBundleGroup[] = [];
  const tsaAnchors: CertificateBundleGroup[] = [];
  const bundleAnchors: CertificateBundleGroup[] = [];
  const allowedList: CertificateBundleGroup[] = [];
  const caCertificatesByList: Record<string, Record<string, string>> = {};
  const allCertificates: PemCertificate[] = [];
  const seen = new Set<string>();

  for (const source of sources) {
    if (source.extension !== "pem") {
      continue;
    }

    const filePath = trustListFilePath(source, trustedListsDir);
    let content: string;

    try {
      content = await readFile(filePath, "utf8");
    } catch (error) {
      throw new Error(`Missing trust list file: ${filePath}`, {
        cause: error,
      });
    }

    const certificates = parsePemCertificates(content, filePath);
    const sourceManifestAnchors: PemCertificate[] = [];
    const sourceTsaAnchors: PemCertificate[] = [];
    const sourceBundleAnchors: PemCertificate[] = [];
    const sourceAllowedList: PemCertificate[] = [];
    const caCertificates: Record<string, string> = {};

    for (const certificate of certificates) {
      if (blackList.has(certificate.sha256)) {
        continue;
      }

      if (
        certificate.ca &&
        certificate.hasBasicConstraints &&
        certificate.subjectKeyIdentifier
      ) {
        caCertificates[certificate.subjectKeyIdentifier] =
          certificateBase64(certificate);
      }

      if (seen.has(certificate.sha256)) {
        continue;
      }

      seen.add(certificate.sha256);
      allCertificates.push(certificate);

      if (!certificate.ca || !certificate.hasBasicConstraints) {
        sourceAllowedList.push(certificate);
        continue;
      }

      const isTsaAnchor = certificate.extendedKeyUsage.includes(
        TIMESTAMPING_EKU_OID,
      );

      sourceBundleAnchors.push(certificate);

      if (!isTsaAnchor) {
        sourceManifestAnchors.push(certificate);
      }

      if (isTsaAnchor) {
        sourceTsaAnchors.push(certificate);
      }
    }

    const groups = [
      [manifestAnchors, sourceManifestAnchors],
      [tsaAnchors, sourceTsaAnchors],
      [bundleAnchors, sourceBundleAnchors],
      [allowedList, sourceAllowedList],
    ] as const;

    for (const [target, certificates] of groups) {
      if (certificates.length > 0) {
        target.push({
          name: source.name,
          description: source.description,
          certificates,
        });
      }
    }

    caCertificatesByList[source.filename] = caCertificates;
  }

  return {
    manifestAnchors,
    tsaAnchors,
    bundleAnchors,
    allowedList,
    caCertificatesByList,
    certificates: allCertificates,
  };
}

export async function writeCertificateBundles(
  bundles: CertificateBundles,
  outputDir: string,
  generatedAt: Date = new Date(),
): Promise<CertificateBundlePaths> {
  const manifestAnchorsPath = path.join(outputDir, MANIFEST_ANCHORS_FILENAME);
  const tsaAnchorsPath = path.join(outputDir, TSA_ANCHORS_FILENAME);
  const bundleAnchorsPath = path.join(outputDir, BUNDLE_ANCHORS_FILENAME);
  const allowedListPath = path.join(outputDir, ALLOWED_LIST_FILENAME);
  const sequenceHeader = formatSequenceHeader(generatedAt);

  await writeFile(
    manifestAnchorsPath,
    serializePemBundle(bundles.manifestAnchors, sequenceHeader),
    "utf8",
  );
  await writeFile(
    tsaAnchorsPath,
    serializePemBundle(bundles.tsaAnchors, sequenceHeader),
    "utf8",
  );
  await writeFile(
    bundleAnchorsPath,
    serializePemBundle(bundles.bundleAnchors, sequenceHeader),
    "utf8",
  );
  await writeFile(
    allowedListPath,
    serializePemBundle(bundles.allowedList, sequenceHeader),
    "utf8",
  );

  return {
    manifestAnchorsPath,
    tsaAnchorsPath,
    bundleAnchorsPath,
    allowedListPath,
  };
}
