export type TrustListExtension = "pem" | "csv";

export type OutputFormat = "json" | "txt" | "both";

export type CertificateStatus = "expired" | "not-yet-valid";

export interface PemCertificate {
  sha256: string;
  commonName: string;
  organization: string;
  ca: boolean;
  hasBasicConstraints: boolean;
  extendedKeyUsage: string[];
  subjectKeyIdentifier: string | null;
  pem: string;
  validFrom: Date;
  validTo: Date;
}

export interface CertificateBundleGroup {
  name: string;
  description: string;
  certificates: PemCertificate[];
}

export interface CertificateBundles {
  manifestAnchors: CertificateBundleGroup[];
  tsaAnchors: CertificateBundleGroup[];
  bundleAnchors: CertificateBundleGroup[];
  allowedList: CertificateBundleGroup[];
  caCertificatesByList: Record<string, Record<string, string>>;
  certificates: PemCertificate[];
}

export interface CertificateBundlePaths {
  manifestAnchorsPath: string;
  tsaAnchorsPath: string;
  bundleAnchorsPath: string;
  allowedListPath: string;
}

export interface OutsideValidityEntry {
  sha256: string;
  commonName: string;
  status: CertificateStatus;
  date: Date;
}

export interface TrustListSource {
  name: string;
  filename: string;
  extension: TrustListExtension;
  remoteHost: string;
  path: string;
  description: string;
  infoUrl: string;
  license: string;
}

export interface TrustListOutput {
  id: string;
  name: string;
  description: string;
  infoUrl: string;
  sha256: string[];
  caCertificates: Record<string, string>;
  lastModified: Date;
}

export interface GenerateOptions {
  format?: OutputFormat;
  outputDir?: string;
  trustedListsDir?: string;
  blackListPath?: string;
  projectRoot?: string;
  download?: boolean;
}

export interface GeneratedPaths {
  jsonPath?: string;
  allowedHashesPath?: string;
}

export interface TrustListSummary {
  filename: string;
  description: string;
  entries: number;
}

export interface ReadmeUpdateOptions {
  projectRoot?: string;
  readmePath?: string;
  trustedListsDir?: string;
  sources?: TrustListSource[];
}

export interface ReadmeUpdateResult {
  readmePath: string;
  changed: boolean;
}

export interface GenerateResult
  extends GeneratedPaths, CertificateBundlePaths {
  records: TrustListOutput[];
  excluded: string[];
}

export interface ValidityOptions {
  trustedListsDir?: string;
  outsideValidityListPath?: string;
  projectRoot?: string;
  now?: Date;
  sources?: TrustListSource[];
}

export interface ValidityResult {
  checked: number;
  invalid: OutsideValidityEntry[];
  added: OutsideValidityEntry[];
  outsideValidityListPath: string;
}
