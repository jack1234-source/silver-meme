import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import ipaddr from "ipaddr.js";
import type { CheckStatus, SecurityCheck, ScanResult } from "./types";

type ResolvedAddress = { address: string; family: number };
type HeaderResponse = {
  statusCode: number;
  statusText: string;
  headers: IncomingHttpHeaders;
};

const MAX_REDIRECTS = 4;
const REQUEST_TIMEOUT_MS = 4_000;
const TOTAL_TIMEOUT_MS = 12_000;
const MAX_URL_LENGTH = 2_048;

function isPublicAddress(address: string): boolean {
  try {
    const parsed = ipaddr.parse(address);
    // Only globally routable unicast addresses are accepted. This blocks
    // loopback, private, link-local, multicast, reserved, and mapped ranges.
    return parsed.range() === "unicast";
  } catch {
    return false;
  }
}

async function validateAndResolve(input: URL): Promise<ResolvedAddress> {
  if (input.protocol !== "http:" && input.protocol !== "https:") {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }
  if (input.username || input.password) {
    throw new Error("URLs containing usernames or passwords are not allowed.");
  }
  if (input.port) {
    const expectedPort = input.protocol === "https:" ? "443" : "80";
    if (input.port !== expectedPort) {
      throw new Error("Only standard HTTP (80) and HTTPS (443) ports are allowed.");
    }
  }

  const hostname = input.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || hostname === "localhost" || !hostname.includes(".")) {
    throw new Error("Enter a public website hostname, such as example.com.");
  }
  if (
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname.endsWith(".test") ||
    hostname.endsWith(".invalid")
  ) {
    throw new Error("Local and reserved hostnames cannot be scanned.");
  }
  if (isIP(hostname)) {
    throw new Error("IP-address targets are not supported. Enter a public domain name.");
  }

  let addresses: ResolvedAddress[];
  try {
    addresses = await lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error("The hostname could not be resolved. Check the domain and try again.");
  }
  if (addresses.length === 0 || addresses.some(({ address }) => !isPublicAddress(address))) {
    throw new Error("The hostname does not resolve exclusively to public IP addresses.");
  }

  // Prefer IPv4 for broader outbound compatibility. The selected address is
  // pinned in the request lookup callback to reduce DNS-rebinding risk.
  return addresses.find((item) => item.family === 4) ?? addresses[0];
}

async function requestHeaders(url: URL, address: ResolvedAddress): Promise<HeaderResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const requestFn = url.protocol === "https:" ? httpsRequest : httpRequest;
    const request = requestFn(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === "https:" ? 443 : 80),
        method: "GET",
        path: `${url.pathname}${url.search}`,
        headers: {
          "User-Agent": "SecuLens/1.0 (+https://seculens.app; passive security header check)",
          Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
          "Accept-Encoding": "identity",
          Connection: "close",
        },
        // Pin DNS to the already-validated public address. TLS still uses the
        // original hostname for certificate verification and SNI.
        lookup: ((_hostname: string, options: unknown, callback: (...args: any[]) => void) => {
          // Node may request either a single result or an `all: true` array.
          const wantsAll = typeof options === "object" && options !== null && "all" in options && Boolean((options as { all?: boolean }).all);
          if (wantsAll) callback(null, [{ address: address.address, family: address.family }]);
          else callback(null, address.address, address.family);
        }) as never,
        timeout: REQUEST_TIMEOUT_MS,
        maxHeaderSize: 32 * 1024,
      },
      (response) => {
        if (settled) return;
        settled = true;
        const result: HeaderResponse = {
          statusCode: response.statusCode ?? 0,
          statusText: response.statusMessage ?? "Unknown",
          headers: response.headers,
        };
        // We only need response headers. Destroy the stream immediately so a
        // large page body is never downloaded or processed.
        response.destroy();
        resolve(result);
      },
    );

    request.on("timeout", () => request.destroy(new Error("The website took too long to respond.")));
    request.on("error", (error) => {
      if (settled) return;
      settled = true;
      reject(new Error(error.message || "The website could not be reached."));
    });
    request.end();
  });
}

function getHeader(headers: IncomingHttpHeaders, key: string): string {
  const value = headers[key.toLowerCase()];
  if (Array.isArray(value)) return value.join(", ").trim();
  return typeof value === "string" ? value.trim() : "";
}

function buildChecks(headers: IncomingHttpHeaders, protocol: "http:" | "https:"): SecurityCheck[] {
  const hsts = getHeader(headers, "strict-transport-security");
  const csp = getHeader(headers, "content-security-policy");
  const xcto = getHeader(headers, "x-content-type-options").toLowerCase();
  const xfo = getHeader(headers, "x-frame-options").toLowerCase();
  const referrer = getHeader(headers, "referrer-policy").toLowerCase();
  const permissions = getHeader(headers, "permissions-policy");
  const coop = getHeader(headers, "cross-origin-opener-policy").toLowerCase();
  const corp = getHeader(headers, "cross-origin-resource-policy").toLowerCase();

  const check = (
    id: string,
    name: string,
    category: string,
    status: CheckStatus,
    summary: string,
    evidence: string,
    recommendation: string,
  ): SecurityCheck => ({ id, name, category, status, summary, evidence, recommendation });

  const frameDirective = /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp);
  const strongFramePolicy = xfo === "deny" || xfo === "sameorigin" || frameDirective;

  return [
    check(
      "https",
      "HTTPS encryption",
      "Transport security",
      protocol === "https:" ? "pass" : "fail",
      protocol === "https:" ? "The final page is served over HTTPS." : "The final page is served over unencrypted HTTP.",
      protocol === "https:" ? "HTTPS connection established" : "Final URL uses HTTP",
      "Serve the site over HTTPS and redirect all HTTP requests to HTTPS. Use a valid certificate.",
    ),
    check(
      "hsts",
      "Strict-Transport-Security",
      "Transport security",
      protocol !== "https:" ? "not_applicable" : hsts ? "pass" : "fail",
      protocol !== "https:" ? "HSTS is only effective when delivered over HTTPS." : hsts ? "The browser is instructed to prefer secure connections." : "The Strict-Transport-Security header is missing.",
      hsts || (protocol !== "https:" ? "Not evaluated on HTTP" : "Header not found"),
      "On HTTPS responses, send Strict-Transport-Security with a suitable max-age. Add includeSubDomains only when every subdomain supports HTTPS.",
    ),
    check(
      "csp",
      "Content-Security-Policy",
      "Browser protections",
      !csp ? "fail" : /'unsafe-eval'|\*/i.test(csp) ? "warning" : "pass",
      !csp ? "No Content-Security-Policy was detected." : /'unsafe-eval'|\*/i.test(csp) ? "A policy exists but contains broad or risky sources." : "A Content-Security-Policy is present.",
      csp || "Header not found",
      "Define a restrictive policy starting with default-src 'self'. Avoid broad wildcards and unsafe-eval; test changes before enforcing them.",
    ),
    check(
      "xcto",
      "X-Content-Type-Options",
      "Browser protections",
      xcto === "nosniff" ? "pass" : "fail",
      xcto === "nosniff" ? "MIME-type sniffing is disabled." : "The nosniff directive is missing or not configured correctly.",
      xcto || "Header not found",
      "Send X-Content-Type-Options: nosniff so browsers respect the declared content type.",
    ),
    check(
      "frame",
      "Clickjacking protection",
      "Browser protections",
      strongFramePolicy ? "pass" : "fail",
      strongFramePolicy ? "Framing is restricted by X-Frame-Options or CSP frame-ancestors." : "No effective frame restriction was detected.",
      [xfo ? `X-Frame-Options: ${xfo}` : "X-Frame-Options: missing", frameDirective ? "CSP frame-ancestors: present" : "CSP frame-ancestors: missing"].join(" · "),
      "Set Content-Security-Policy frame-ancestors 'self' (or a deliberate allowlist). X-Frame-Options: DENY or SAMEORIGIN is a legacy fallback.",
    ),
    check(
      "referrer",
      "Referrer-Policy",
      "Privacy",
      !referrer ? "warning" : /^(unsafe-url|no-referrer-when-downgrade)$/.test(referrer) ? "warning" : "pass",
      !referrer ? "The browser's referrer-sharing behavior is not explicitly configured." : /^(unsafe-url|no-referrer-when-downgrade)$/.test(referrer) ? "The policy may reveal more referrer information than necessary." : "A Referrer-Policy is configured.",
      referrer || "Header not found",
      "Consider strict-origin-when-cross-origin or no-referrer, depending on the site's analytics and privacy requirements.",
    ),
    check(
      "permissions",
      "Permissions-Policy",
      "Privacy",
      permissions ? "pass" : "warning",
      permissions ? "Browser features are restricted by policy." : "No Permissions-Policy was detected.",
      permissions || "Header not found",
      "Explicitly disable browser capabilities the site does not use, such as camera, microphone, and geolocation.",
    ),
    check(
      "coop",
      "Cross-Origin-Opener-Policy",
      "Cross-origin isolation",
      coop === "same-origin" ? "pass" : coop ? "warning" : "warning",
      coop === "same-origin" ? "Top-level browsing contexts are isolated from cross-origin documents." : coop ? `Configured as ${coop}. Review whether stronger isolation is appropriate.` : "No Cross-Origin-Opener-Policy was detected.",
      coop || "Header not found",
      "Use Cross-Origin-Opener-Policy: same-origin when compatible with the site's authentication and cross-origin integrations.",
    ),
    check(
      "corp",
      "Cross-Origin-Resource-Policy",
      "Cross-origin isolation",
      corp === "same-origin" || corp === "same-site" ? "pass" : corp ? "warning" : "warning",
      corp === "same-origin" || corp === "same-site" ? "Resource embedding is restricted by origin or site." : corp ? `Configured as ${corp}. Review the intended sharing scope.` : "No Cross-Origin-Resource-Policy was detected.",
      corp || "Header not found",
      "Set same-origin or same-site where possible. Use cross-origin only when other sites are intended to embed the resource.",
    ),
  ];
}

function calculateScore(checks: SecurityCheck[]): { score: number; grade: string } {
  const scored = checks.filter((item) => item.status !== "not_applicable" && item.status !== "info");
  const values: Record<Exclude<CheckStatus, "info" | "not_applicable">, number> = {
    pass: 100,
    warning: 60,
    fail: 0,
  };
  const score = scored.length
    ? Math.round(scored.reduce((total, item) => total + values[item.status as keyof typeof values], 0) / scored.length)
    : 0;
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  return { score, grade };
}

function normalizeInput(raw: unknown): URL {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Enter a website URL to scan.");
  }
  const value = raw.trim();
  if (value.length > MAX_URL_LENGTH) throw new Error("The URL is too long.");
  const candidate = /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(value) ? value : `https://${value}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Enter a valid URL, such as https://example.com.");
  }
  parsed.hash = "";
  return parsed;
}

export async function scanWebsite(rawUrl: unknown): Promise<ScanResult> {
  const startedAt = Date.now();
  const deadline = startedAt + TOTAL_TIMEOUT_MS;
  const requestedUrl = normalizeInput(rawUrl);
  let currentUrl = requestedUrl;
  let response: HeaderResponse | null = null;
  let redirects = 0;

  for (;;) {
    if (Date.now() >= deadline) throw new Error("The scan timed out. Try again in a moment.");
    const address = await validateAndResolve(currentUrl);
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error("The scan timed out. Try again in a moment.");

    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    try {
      response = await Promise.race([
        requestHeaders(currentUrl, address),
        new Promise<never>((_, reject) => {
          timeoutHandle = setTimeout(() => reject(new Error("The scan timed out. Try again in a moment.")), remaining);
        }),
      ]);
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
    }

    const location = getHeader(response.headers, "location");
    if ([301, 302, 303, 307, 308].includes(response.statusCode) && location) {
      if (redirects >= MAX_REDIRECTS) throw new Error("The website redirected too many times.");
      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error("The website returned an invalid redirect URL.");
      }
      currentUrl = nextUrl;
      redirects += 1;
      continue;
    }
    break;
  }

  if (!response) throw new Error("The website did not return a response.");
  const protocol = currentUrl.protocol as "http:" | "https:";
  const checks = buildChecks(response.headers, protocol);
  const { score, grade } = calculateScore(checks);
  const safeHeaders: Record<string, string> = {};
  for (const key of [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
  ]) {
    const value = getHeader(response.headers, key);
    if (value) safeHeaders[key] = value;
  }

  return {
    requestedUrl: requestedUrl.toString(),
    finalUrl: currentUrl.toString(),
    statusCode: response.statusCode,
    statusText: response.statusText,
    protocol,
    durationMs: Date.now() - startedAt,
    checkedAt: new Date().toISOString(),
    score,
    grade,
    checks,
    headers: safeHeaders,
    redirects,
  };
}
