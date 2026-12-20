// The props every page receives from the server (see the shared Inertia data of the Hub).
export type SharedProps = {
  surface: "app" | "console";
  basePath: string;
  development: boolean;
  urls: { app: string; console: string };
  auth: { user: { name: string; email: string } | null };
  workspace: { name: string; kind: "personal" } | null;
  flash: { status?: string | null };
  /** The Console only: developer access is on for the signed-in person's workspace. */
  developerAccess?: boolean;
  [key: string]: unknown;
};
