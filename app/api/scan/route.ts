import { NextResponse } from "next/server";
import { scanWebsite } from "@/lib/scanner";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

export async function POST(request: Request) {
  try {
    const contentLength = Number(request.headers.get("content-length") ?? 0);
    if (contentLength > 4_096) {
      return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
    }
    const body: unknown = await request.json();
    if (!body || typeof body !== "object" || !("url" in body)) {
      return NextResponse.json({ error: "Request body must include a URL." }, { status: 400 });
    }

    const result = await scanWebsite((body as { url: unknown }).url);
    return NextResponse.json(result, {
      headers: {
        "Cache-Control": "no-store, max-age=0",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "The scan could not be completed.";
    const status = /Only HTTP|credentials|standard HTTP|public website|Local and reserved|IP-address|exclusively to public|valid URL|URL is too long|Enter a website/i.test(message)
      ? 400
      : 502;
    return NextResponse.json({ error: message }, { status });
  }
}
