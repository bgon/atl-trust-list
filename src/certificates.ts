import { X509Certificate } from "node:crypto";
import { extractPemBlocks, pemBlockToDer } from "./hash.ts";
import type { PemCertificate } from "./types.ts";

const SUBJECT_KEY_IDENTIFIER_OID = "2.5.29.14";
const BASIC_CONSTRAINTS_OID = "2.5.29.19";
const EXTENDED_KEY_USAGE_OID = "2.5.29.37";

interface Asn1Element {
  tag: number;
  contentStart: number;
  contentEnd: number;
  end: number;
}

function readAsn1Element(buffer: Buffer, offset: number): Asn1Element {
  const tag = buffer[offset];
  const firstLengthByte = buffer[offset + 1];

  if (tag === undefined || firstLengthByte === undefined) {
    throw new Error("Truncated DER element");
  }

  let cursor = offset + 2;
  let length: number;

  if ((firstLengthByte & 0x80) === 0) {
    length = firstLengthByte;
  } else {
    const lengthBytes = firstLengthByte & 0x7f;

    if (lengthBytes === 0 || lengthBytes > 6) {
      throw new Error("Unsupported DER length");
    }

    length = 0;

    for (let index = 0; index < lengthBytes; index += 1) {
      const byte = buffer[cursor];

      if (byte === undefined) {
        throw new Error("Truncated DER length");
      }

      length = length * 256 + byte;
      cursor += 1;
    }
  }

  const contentEnd = cursor + length;

  if (contentEnd > buffer.length) {
    throw new Error("DER element exceeds certificate data");
  }

  return { tag, contentStart: cursor, contentEnd, end: contentEnd };
}

function asn1Children(buffer: Buffer, element: Asn1Element): Asn1Element[] {
  const children: Asn1Element[] = [];
  let offset = element.contentStart;

  while (offset < element.contentEnd) {
    const child = readAsn1Element(buffer, offset);
    children.push(child);
    offset = child.end;
  }

  return children;
}

function decodeOid(buffer: Buffer, element: Asn1Element): string {
  const values: number[] = [];
  let value = 0;
  let pending = false;

  for (let index = element.contentStart; index < element.contentEnd; index += 1) {
    const byte = buffer[index];

    if (byte === undefined) {
      throw new Error("Truncated DER OID");
    }

    value = value * 128 + (byte & 0x7f);
    pending = true;

    if ((byte & 0x80) === 0) {
      values.push(value);
      value = 0;
      pending = false;
    }
  }

  if (pending || values.length === 0) {
    throw new Error("Invalid DER OID");
  }

  const first = values.shift() ?? 0;
  const firstPart = first < 40 ? 0 : first < 80 ? 1 : 2;
  const secondPart = first - firstPart * 40;

  return [firstPart, secondPart, ...values].join(".");
}

interface CertificateExtension {
  oid: string;
  value: Asn1Element;
}

function certificateExtensions(der: Buffer): CertificateExtension[] {
  const certificate = readAsn1Element(der, 0);
  const [tbsCertificate] = asn1Children(der, certificate);

  if (!tbsCertificate) {
    return [];
  }

  for (const child of asn1Children(der, tbsCertificate)) {
    if (child.tag !== 0xa3) {
      continue;
    }

    const [extensions] = asn1Children(der, child);

    if (!extensions) {
      return [];
    }

    return asn1Children(der, extensions).flatMap((extension) => {
      const parts = asn1Children(der, extension);
      const oid = parts[0];
      const value = parts[parts.length - 1];

      if (oid?.tag !== 0x06 || value?.tag !== 0x04) {
        return [];
      }

      return [{ oid: decodeOid(der, oid), value }];
    });
  }

  return [];
}

function certificateExtendedKeyUsage(
  der: Buffer,
  extensions: CertificateExtension[],
): string[] {
  const extension = extensions.find(
    (candidate) => candidate.oid === EXTENDED_KEY_USAGE_OID,
  );

  if (!extension) {
    return [];
  }

  const [usages] = asn1Children(der, extension.value);

  if (!usages) {
    return [];
  }

  return asn1Children(der, usages)
    .filter((usage) => usage.tag === 0x06)
    .map((usage) => decodeOid(der, usage));
}

function certificateSubjectKeyIdentifier(
  der: Buffer,
  extensions: CertificateExtension[],
): string | null {
  const extension = extensions.find(
    (candidate) => candidate.oid === SUBJECT_KEY_IDENTIFIER_OID,
  );

  if (!extension) {
    return null;
  }

  const [identifier] = asn1Children(der, extension.value);

  if (!identifier || identifier.tag !== 0x04) {
    return null;
  }

  return der.subarray(identifier.contentStart, identifier.contentEnd).toString("hex");
}

function unescapeSubjectValue(value: string): string {
  return value.replace(/\\(.)/g, "$1");
}

function subjectField(subject: string, key: string): string | undefined {
  const match = new RegExp(`^${key}=(.*)$`, "m").exec(subject);
  const value = match?.[1]?.trim();

  return value ? unescapeSubjectValue(value) : undefined;
}

export function certificateName(subject: string): string {
  const commonName =
    subjectField(subject, "CN") ??
    subjectField(subject, "O") ??
    subjectField(subject, "OU");

  if (commonName) {
    return commonName;
  }

  const fallback = subject
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join(", ");

  return fallback || "Unknown certificate";
}

export function certificateOrganization(subject: string): string {
  return (
    subjectField(subject, "O") ??
    subjectField(subject, "OU") ??
    "Unknown organization"
  );
}

export function parsePemCertificates(
  content: string,
  filePath = "PEM data",
): PemCertificate[] {
  const blocks = extractPemBlocks(content);

  if (blocks.length === 0) {
    console.warn(`No PEM certificate found in ${filePath}`);
    return [];
  }

  const certificates: PemCertificate[] = [];
  const seen = new Set<string>();

  for (const block of blocks) {
    const pem = block.replace(/\r\n/g, "\n").trim();
    let certificate: X509Certificate;

    try {
      certificate = new X509Certificate(pemBlockToDer(pem));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.warn(`Skipping invalid certificate in ${filePath}: ${message}`);
      continue;
    }

    const sha256 = certificate.fingerprint256.replaceAll(":", "").toUpperCase();

    if (seen.has(sha256)) {
      console.warn(`Duplicate certificate in ${filePath}: ${sha256}`);
      continue;
    }

    const extensions = certificateExtensions(certificate.raw);

    seen.add(sha256);
    certificates.push({
      sha256,
      commonName: certificateName(certificate.subject),
      organization: certificateOrganization(certificate.subject),
      ca: certificate.ca,
      hasBasicConstraints: extensions.some(
        (extension) => extension.oid === BASIC_CONSTRAINTS_OID,
      ),
      extendedKeyUsage: certificateExtendedKeyUsage(certificate.raw, extensions),
      subjectKeyIdentifier: certificateSubjectKeyIdentifier(
        certificate.raw,
        extensions,
      ),
      pem,
      validFrom: certificate.validFromDate,
      validTo: certificate.validToDate,
    });
  }

  return certificates;
}
