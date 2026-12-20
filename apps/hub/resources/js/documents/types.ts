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

export type RequestInfo = { version: number; status: string };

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
};

export type Limits = { maxBytes: number };
