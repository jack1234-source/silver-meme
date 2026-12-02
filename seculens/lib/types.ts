export type CheckStatus = "pass" | "warning" | "fail" | "info" | "not_applicable";

export type SecurityCheck = {
  id: string;
  name: string;
  category: string;
  status: CheckStatus;
  summary: string;
  evidence: string;
  recommendation: string;
};

export type ScanResult = {
  requestedUrl: string;
  finalUrl: string;
  statusCode: number;
  statusText: string;
  protocol: "http:" | "https:";
  durationMs: number;
  checkedAt: string;
  score: number;
  grade: string;
  checks: SecurityCheck[];
  headers: Record<string, string>;
  redirects: number;
};
