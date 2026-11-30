import { REQUEST_HEADER } from "@/lib/auth"

export type ApiResult<T> = { ok: true; data: T } | { ok: false; status: number; message: string }

/** Browser-side call to the same-origin API proxy. Never throws; callers branch on `ok` and handle 401. */
export async function callApi<T = undefined>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  body?: unknown
): Promise<ApiResult<T>> {
  try {
    const res = await fetch(path, {
      method,
      headers: { [REQUEST_HEADER]: "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    if (res.ok) {
      const text = res.status === 204 ? "" : await res.text()
      return { ok: true, data: (text ? JSON.parse(text) : undefined) as T }
    }
    if (res.status === 429) return { ok: false, status: 429, message: "Too many attempts. Wait a minute and try again." }
    const parsed = (await res.json().catch(() => null)) as { error?: { message?: string } } | null
    return { ok: false, status: res.status, message: parsed?.error?.message ?? "Something went wrong. Try again." }
  } catch {
    return { ok: false, status: 0, message: "Could not reach the server." }
  }
}
