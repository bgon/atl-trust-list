import type { TrustListSource } from "./types.ts";

/**
 * Collection of trust list definitions used for certificate validation
 * and provenance checking in the C2PA ecosystem and related programs.
 */
export const trustLists = [
  {
    name: "SONY - Default",
    filename: "SONY-ANCHORS",
    extension: "pem",
    remoteHost: "https://imagevalidation.authenticity.sony.net",
    path: "/trust/sony.pem",
    description:
      "Subordinate Certificate Authorities (CAs) used to validate C2PA manifest certificates chain for SONY Cameras.",
    infoUrl: "https://imagevalidation.authenticity.sony.net",
    license: "",
  },
  {
    name: "IPTC - Verified News Publishers",
    filename: "IPTC-ALLOWED",
    extension: "pem",
    remoteHost: "https://iptc.org",
    path: "/verified-news-publishers-list/verified-news-publishers-list.pem",
    description:
      "End-entity certificates registry built specifically for the journalism and media industry, maintained by the International Press Telecommunications Council (IPTC)",
    infoUrl: "https://iptc.org/verified-news-publishers-list/",
    license:
      "IPTC Specifications and Materials License Agreement (30 January 2006)",
  },
  {
    name: "Ring - Security Cameras - End-entities",
    filename: "RING",
    extension: "pem",
    remoteHost: "",
    path: "",
    description:
      "Root and End-entity certificates for The Ring Security Cameras.",
    infoUrl: "https://ring.com/pages/verify",
    license: "",
  },
  {
    name: "CLOUT - End-entities",
    filename: "CLOUT-ALLOWED",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/bgon/clout-trust-list-public/refs/heads/main/clout_allowed_list.pem",
    description:
      "End-entity certificates used to sign C2PA manifests. Independently maintained alongside the official C2PA Trust List",
    infoUrl: "https://github.com/bgon/clout-trust-list-public",
    license: "CC-BY-4.0 license",
  },
  {
    name: "CLOUT - Anchors",
    filename: "CLOUT-ANCHORS",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/bgon/clout-trust-list-public/refs/heads/main/clout_manifest_anchors.pem",
    description:
      "X.509 root or subordinate Certificate Authorities(CAs) used to validate C2PA manifest certificates chain. Independently maintained alongside the official C2PA Trust List",
    infoUrl: "https://github.com/bgon/clout-trust-list-public",
    license: "CC-BY-4.0 license",
  },
  {
    name: "C2PA - Official Anchors",
    filename: "C2PA-ANCHORS",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TRUST-LIST.pem",
    description:
      "The verified conforming generator X.509 root or subordinate Certificate Authorities(CAs) maintained by Google on the official C2PA Trust Lists.",
    infoUrl: "https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#c2pa-trust-list",
    license: "CC-BY-4.0 license",
  },
  {
    name: "C2PA - Official Time Stamping Authorities",
    filename: "C2PA-TSA-ANCHORS",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TSA-TRUST-LIST.pem",
    description:
      "The verified conforming generator X.509 root or subordinate Time Stamping Authorities(TSAs) maintained by Google on the official C2PA Trust Lists.",
    infoUrl: "https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#c2pa-time-stamping-authority-trust-list",
    license: "CC-BY-4.0 license",
  },
  {
    name: "C2PA - Interim end-entities",
    filename: "C2PA-ITL-ALLOWED",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/contentauth/verify-site/refs/heads/main/static/trust/allowed.pem",
    description:
      "Temporary digital certificates assigned to individual devices or software tools (the \"end-entities\") during the early, transitional phase of the C2PA ecosystem.",
    infoUrl:
      "https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#interim-trust-list",
    license: "Apache License 2.0",
  },
  {
    name: "C2PA - Interim Anchors",
    filename: "C2PA-ITL-ANCHORS",
    extension: "pem",
    remoteHost: "https://raw.githubusercontent.com",
    path: "/contentauth/verify-site/refs/heads/main/static/trust/anchors.pem",
    description:
      "Temporary set of root cryptographic certificates used to validate digital signatures on Content Credentials during the early years of the C2PA ecosystem.",
    infoUrl:
      "https://opensource.contentauthenticity.org/docs/conformance/trust-lists/#interim-trust-list",
    license: "Apache License 2.0",
  },
  {
    name: "CCADB",
    filename: "CCADB-ANCHORS-SHA256",
    extension: "csv",
    remoteHost: "https://ccadb.my.salesforce-sites.com",
    path: "/ccadb/AllCertificateRecordsCSVFormatv4",
    description:
      "Central repository managed jointly by major browser and operating system vendors—including Mozilla, Microsoft, Google, Apple, and Cisco to track and audit the digital Certificate Authorities (CAs) that secure the internet.",
    infoUrl: "https://www.ccadb.org/",
    license:
      "Community Data License Agreement - Permissive, Version 2.0 (CDLA-Permissive-2.0)",
  },
  {
    name: "Mozilla S/MIME",
    filename: "MOZILLA-SMIME-ANCHORS",
    extension: "pem",
    remoteHost: "https://ccadb.my.salesforce-sites.com",
    path: "/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Email",
    description:
      "Collection of trusted root certificates (trust anchors) managed by Mozilla that are specifically designated to validate S/MIME certificates.",
    infoUrl: "https://wiki.mozilla.org/CA",
    license:
      "Community Data License Agreement - Permissive, Version 2.0 (CDLA-Permissive-2.0)",
  },
] satisfies TrustListSource[];
