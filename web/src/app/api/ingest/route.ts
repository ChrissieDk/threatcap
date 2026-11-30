import { connection } from "next/server"
import type { NextRequest } from "next/server"

const API_URL = process.env.API_URL ?? "http://localhost:5080"
const MAX_BODY_BYTES = 12_000_000

/**
 * Keeps a project's dependencies current from CI, with a project token instead of a login.
 * The token is the bearer credential here; this server adds the service API key and forwards the
 * token to the API, which maps it to exactly one project. See the project page for ready-made snippets.
 */
async function ingest(request: NextRequest) {
  await connection()

  const apiKey = process.env.API_KEY
  if (!apiKey) {
    return Response.json(
      { error: { code: "server_error", message: "The server is not configured to accept pushes." } },
      { status: 500 }
    )
  }

  const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1]
  const token = bearer ?? request.headers.get("x-project-token")
  if (!token) {
    return Response.json(
      { error: { code: "unauthorized", message: "Send your project token as 'Authorization: Bearer pgn_…'." } },
      { status: 401 }
    )
  }

  const declared = Number(request.headers.get("content-length") ?? 0)
  if (declared > MAX_BODY_BYTES) {
    return Response.json(
      { error: { code: "invalid_argument", message: "The upload is larger than 12 MB." } },
      { status: 413 }
    )
  }

  const headers = new Headers({
    Accept: "application/json",
    Authorization: `Bearer ${apiKey}`,
    "X-Project-Token": token,
  })
  const contentType = request.headers.get("content-type")
  if (contentType) headers.set("Content-Type", contentType)
  const forwarded = request.headers.get("x-forwarded-for")
  if (forwarded) headers.set("X-Forwarded-For", forwarded)

  const body = await request.arrayBuffer()
  if (body.byteLength > MAX_BODY_BYTES) {
    return Response.json(
      { error: { code: "invalid_argument", message: "The upload is larger than 12 MB." } },
      { status: 413 }
    )
  }

  const target = new URL(`/api/v1/ingest${request.nextUrl.search}`, API_URL)
  const upstream = await fetch(target, {
    method: "PUT",
    headers,
    body,
    cache: "no-store",
    signal: AbortSignal.timeout(60_000),
  })

  return new Response(upstream.body, {
    status: upstream.status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": upstream.headers.get("content-type") ?? "application/json",
    },
  })
}

export const PUT = ingest
export const POST = ingest
