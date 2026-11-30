"use client"

import { useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { FileDropzone, type DroppedFile } from "@/components/projects/file-dropzone"
import { REQUEST_HEADER, endSession } from "@/lib/auth"
import type { OrganizationSummary, ProjectUploadResult } from "@/lib/api/types"

type Source = "upload" | "ci"

export function NewProject({
  onDone,
  organizations = [],
}: {
  onDone?: () => void
  organizations?: OrganizationSummary[]
}) {
  const router = useRouter()
  const [name, setName] = useState("")
  const [files, setFiles] = useState<DroppedFile[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<ProjectUploadResult | null>(null)
  const [source, setSource] = useState<Source>("upload")
  const [organizationId, setOrganizationId] = useState("")

  async function submit() {
    setBusy(true)
    setError(null)
    try {
      const res = await fetch("/api/v1/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json", [REQUEST_HEADER]: "1" },
        // Leaving "files" out creates an empty project that a CI job fills through a token.
        body: JSON.stringify({
          name,
          files: source === "upload" ? files : undefined,
          organizationId: organizationId || undefined,
        }),
      })
      if (res.status === 401) {
        await endSession()
        router.push("/login")
        router.refresh()
        return
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { error?: { message?: string } } | null
        setError(body?.error?.message ?? "Could not create the project.")
        return
      }
      const result = (await res.json()) as ProjectUploadResult
      if (result.warnings.length === 0 || source === "ci") {
        router.push(`/projects/${result.id}`)
        router.refresh()
        return
      }
      setCreated(result)
    } catch {
      setError("Could not reach the server.")
    } finally {
      setBusy(false)
    }
  }

  if (created) {
    return (
      <div className="border-line flex flex-col gap-2 rounded-md border p-4 text-xs">
        <p className="font-medium">Project created with {created.dependencyCount} dependencies.</p>
        <ul className="text-muted-foreground list-disc pl-4">
          {created.warnings.map((w) => <li key={w}>{w}</li>)}
        </ul>
        <div>
          <Button asChild size="sm">
            <Link href={`/projects/${created.id}`}>Open project</Link>
          </Button>
        </div>
      </div>
    )
  }

  return (
    <div className="border-line flex flex-col gap-3 rounded-md border p-4">
      <label className="flex flex-col gap-1 text-xs">
        Project name
        <Input value={name} maxLength={80} placeholder="e.g. Billing API" onChange={(e) => setName(e.target.value)} />
      </label>
      {organizations.length > 0 && (
        <label className="flex flex-col gap-1 text-xs">
          Who can see it
          <select
            value={organizationId}
            onChange={(e) => setOrganizationId(e.target.value)}
            className="border-line bg-surface focus-visible:ring-primary/50 h-9 rounded-md border px-2 text-sm focus-visible:ring-2 focus-visible:outline-none"
          >
            <option value="">Only me</option>
            {organizations.map((o) => (
              <option key={o.id} value={o.id}>Everyone in {o.name}</option>
            ))}
          </select>
        </label>
      )}
      <div role="radiogroup" aria-label="How to add dependencies" className="flex flex-wrap gap-2 text-xs">
        {([
          ["upload", "Upload files now"],
          ["ci", "Connect CI (stays up to date)"],
        ] as const).map(([value, label]) => (
          <button
            key={value}
            type="button"
            role="radio"
            aria-checked={source === value}
            onClick={() => setSource(value)}
            className={`focus-visible:ring-primary/50 rounded-md border px-2.5 py-1 focus-visible:ring-2 focus-visible:outline-none ${
              source === value ? "border-primary bg-primary/10 font-medium" : "border-line text-muted-foreground"
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      {source === "upload" ? (
        <FileDropzone files={files} onChange={setFiles} />
      ) : (
        <p className="text-muted-foreground text-xs">
          We create an empty project and give you a token plus a ready-made GitHub Actions, GitLab CI or curl snippet.
          Your CI sends the lockfile whenever it changes; we never see your repository.
        </p>
      )}
      {error && (
        <p role="alert" className="text-severity-critical text-xs">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <Button type="button" size="sm" disabled={busy || name.trim() === "" || (source === "upload" && files.length === 0)} onClick={() => void submit()}>
          {busy ? "Checking…" : source === "ci" ? "Create and get token" : "Create project"}
        </Button>
        {onDone && (
          <Button type="button" size="sm" variant="outline" onClick={onDone}>
            Cancel
          </Button>
        )}
      </div>
    </div>
  )
}
