export type ApplicationSummary = {
  id: string;
  name: string;
  description: string | null;
  status: "active" | "disabled";
  environment: "sandbox";
  created_at: string;
  usable_credentials: number;
};

export type ApplicationDetail = Omit<ApplicationSummary, "usable_credentials"> & {
  updated_at: string;
  return_urls: string[];
};

export type Credential = {
  id: string;
  public_id: string;
  label: string;
  scopes: string[];
  state: "active" | "expired" | "revoked";
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  rotated_from: string | null;
};

export type QuickStartExample = { id: string; title: string; command: string };
