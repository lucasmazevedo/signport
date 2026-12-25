/** What the server sends about a document (see DocumentsController). Times are ISO 8601 in UTC. */
export type DocumentSummary = {
  id: string;
  name: string;
  typeLabel: string;
  createdAt: string;
  archivedAt: string | null;
  version: number;
  sizeBytes: number;
  updatedAt: string;
};

export type VersionInfo = { number: number; sizeBytes: number; sha256: string; createdAt: string };

export type RequestInfo = { id: string; version: number; status: string; signed: boolean };

export type DocumentDetail = DocumentSummary & { versions: VersionInfo[]; requests: RequestInfo[] };

export type SignatureRow = {
  id: string;
  name: string;
  version: number;
  sizeBytes: number;
  purpose: string;
  status: string;
  own: boolean;
  versionAt: string;
  expiresAt: string | null;
  attempt: string | null;
  attemptId: string | null;
  resultReceived: boolean;
  returnUrl: string | null;
  resultState: string;
};

export type SentRow = {
  id: string;
  name: string;
  version: number;
  purpose: string;
  status: string;
  signerEmail: string;
  createdAt: string;
  expiresAt: string;
  resultState: string;
};

export type Limits = { maxBytes: number };

export type ResultValidation = {
  decision: string | null;
  executionStatus: string;
  validatedAt: string;
  signatureValid: boolean;
  certificateBound: boolean;
  policyPassed: boolean;
  dimensions: Record<string, string>;
  reasonCodes: string[];
};

export type ResultView = {
  id: string;
  documentId: string;
  name: string;
  version: number;
  purpose: string;
  state: string;
  expiresAt: string | null;
  signedAvailable: boolean;
  signedSize: number | null;
  publishedAt: string | null;
  validation: ResultValidation | null;
  timeline: { kind: string; at: string }[];
  environment: string;
  moving: boolean;
  party: "signer" | "library";
};
