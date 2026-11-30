"use client"

import { useState, useSyncExternalStore } from "react"
import { useRouter } from "next/navigation"
import { Check, Copy, KeyRound, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { RelativeTime } from "@/components/relative-time"
import { callApi, type ApiResult } from "@/lib/api/mutate"
import { endSession } from "@/lib/auth"
import { SNIPPET_LABELS, ciSnippet, type SnippetId } from "@/lib/ci-snippets"
import type { CreatedProjectToken, ProjectToken } from "@/lib/api/types"

const subscribeNever = () => () => {}

const SNIPPETS = Object.keys(SNIPPET_LABELS) as SnippetId[]

/**
 * Keeps a project current without repository access: a token that can only push this project's dependency
 * files, and snippets to run the push from CI whenever a lockfile changes.
 */
export function CiSync({
  projectId,
  tokens,
  canManage,
  lastPushedAt,
  lastPushSource,
}: {
  projectId: string
  tokens: ProjectToken[]
  canManage: boolean
  lastPushedAt: string | null
  lastPushSource: string | null
}) {
  const router = useRouter()
  const [name, setName] = useState("CI")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<CreatedProjectToken | null>(null)
  const [snippet, setSnippet] = useState<SnippetId>("github")
  const origin = useSyncExternalStore(subscribeNever, () => window.location.origin, () => "https://peregrinet.com")

  async function guard<T>(result: ApiResult<T>) {
    if (!result.ok && result.status === 401) {
      await endSession()
      router.push("/login")
      router.refresh()
    }
    return result
  }

  async function create() {
    setBusy(true)
    setError(null)
    const result = await guard(await callApi<CreatedProjectToken>("POST", `/api/v1/projects/${projectId}/tokens`, { name }))
    setBusy(false)
    if (!result.ok) {
      setError(result.message)
      return
    }
    setCreated(result.data)
    router.refresh()
  }

  async function revoke(id: string) {
    setBusy(true)
    setError(null)
    const result = await guard(await callApi("DELETE", `/api/v1/projects/${projectId}/tokens/${id}`))
    setBusy(false)
    if (!result.ok) {
      setError(result.message)
      return
    }
    if (created?.token.id === id) setCreated(null)
    router.refresh()
  }

  return (
    <section aria-labelledby="ci-heading" className="flex flex-col gap-3">
      <div>
        <h2 id="ci-heading" className="text-sm font-semibold">Keep this project up to date</h2>
        <p className="text-muted-foreground mt-0.5 text-xs">
          Peregrinet never asks for access to your repository. Instead, your CI sends the lockfile to a token that only
          works for this project. We read the package names and versions and discard the file, and check every new
          advisory against the list automatically.
        </p>
      </div>

      <p className="flex items-center gap-2 text-xs" role="status">
        <RefreshCw className="text-muted-foreground size-3.5" aria-hidden />
        {lastPushedAt ? (
          <>
            Last synced <RelativeTime iso={lastPushedAt} />
            {lastPushSource && <span className="text-muted-foreground">via {lastPushSource}</span>}
          </>
        ) : (
          <span className="text-muted-foreground">Never synced from CI. Uploads made here are one-off snapshots.</span>
        )}
      </p>

      {created && (
        <div className="border-primary/40 bg-primary/10 flex flex-col gap-2 rounded-md border p-3" role="status">
          <p className="text-xs font-medium">Copy your token now. It is only shown once.</p>
          <div className="flex items-center gap-2">
            <code className="bg-surface min-w-0 flex-1 overflow-x-auto rounded px-2 py-1.5 text-[11px]">{created.secret}</code>
            <CopyButton text={created.secret} label="Copy token" />
          </div>
          <p className="text-muted-foreground text-[11px]">
            Store it as a secret named <code>PEREGRINET_TOKEN</code> in your CI. Anyone with it can replace this
            project&apos;s dependency list, so keep it out of the repository.
          </p>
        </div>
      )}

      {tokens.length > 0 && (
        <ul className="border-line divide-line divide-y rounded-md border text-xs">
          {tokens.map((t) => (
            <li key={t.id} className="flex items-center gap-3 px-3 py-2">
              <KeyRound className="text-muted-foreground size-3.5 shrink-0" aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium">{t.name}</p>
                <p className="text-muted-foreground text-[11px]">
                  <code>{t.prefix}…</code> · {t.lastUsedAt ? <>last used <RelativeTime iso={t.lastUsedAt} /></> : "never used"}
                </p>
              </div>
              {canManage && (
                <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void revoke(t.id)}
                  aria-label={`Revoke token ${t.name}`}>
                  Revoke
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}

      {canManage ? (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            void create()
          }}
        >
          <label className="flex flex-col gap-1 text-xs">
            Token name
            <Input value={name} maxLength={80} onChange={(e) => setName(e.target.value)} className="h-8 w-48 text-xs" />
          </label>
          <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
            {tokens.length === 0 ? "Create a token" : "Create another token"}
          </Button>
        </form>
      ) : (
        <p className="text-muted-foreground text-xs">Only the project creator or an organisation admin can manage tokens.</p>
      )}

      {error && (
        <p role="alert" className="text-severity-critical text-xs">
          {error}
        </p>
      )}

      <div className="border-line rounded-md border">
        <div role="tablist" aria-label="CI examples" className="border-line flex flex-wrap gap-1 border-b p-1.5">
          {SNIPPETS.map((id) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={snippet === id}
              onClick={() => setSnippet(id)}
              className={`focus-visible:ring-primary/50 rounded px-2 py-1 text-xs focus-visible:ring-2 focus-visible:outline-none ${
                snippet === id ? "bg-surface-2 font-medium" : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {SNIPPET_LABELS[id]}
            </button>
          ))}
        </div>
        <div className="relative">
          <pre className="max-h-72 overflow-auto p-3 text-[11px] leading-relaxed" tabIndex={0}>
            <code>{ciSnippet(snippet, origin)}</code>
          </pre>
          <div className="absolute top-1.5 right-1.5">
            <CopyButton text={ciSnippet(snippet, origin)} label="Copy example" />
          </div>
        </div>
      </div>
    </section>
  )
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      aria-label={label}
      onClick={() => {
        void navigator.clipboard
          .writeText(text)
          .then(() => {
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          })
          .catch(() => {})
      }}
    >
      {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
      {copied ? "Copied" : "Copy"}
    </Button>
  )
}
