"use client"

import { useState } from "react"
import { FileText } from "lucide-react"
import { Button } from "@/components/ui/button"
import { callApi } from "@/lib/api/mutate"
import { downloadText } from "@/lib/download"
import { markdownFileName, overviewMarkdown, projectMarkdown } from "@/lib/markdown"
import type { ProjectDetail, ProjectOverview } from "@/lib/api/types"

const LABEL = "Export Markdown"

/** Project page: the data is already loaded, so the file is built straight away. */
export function ExportProjectMarkdown({ detail }: { detail: ProjectDetail }) {
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      title="A report an AI coding agent can act on"
      onClick={() => downloadText(markdownFileName(detail.summary.name, "security-report"), projectMarkdown(detail))}
    >
      <FileText aria-hidden /> {LABEL}
    </Button>
  )
}

/** Projects list: the report is fetched when asked for. */
export function ExportProjectMarkdownById({ id, name }: { id: string; name: string }) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)

  async function download() {
    setBusy(true)
    setFailed(false)
    const res = await callApi<ProjectDetail>("GET", `/api/v1/projects/${encodeURIComponent(id)}`)
    setBusy(false)
    if (!res.ok) return setFailed(true)
    downloadText(markdownFileName(name, "security-report"), projectMarkdown(res.data))
  }

  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      onClick={download}
      disabled={busy}
      aria-label={`Export ${name} as Markdown`}
      title={failed ? "Could not load the project. Try again." : "Export Markdown for AI agents"}
    >
      <FileText aria-hidden /> {failed ? "Retry" : busy ? "Preparing…" : "Markdown"}
    </Button>
  )
}

/** "Affecting your projects" panel (overview and Act now). */
export function ExportOverviewMarkdown({ overview }: { overview: ProjectOverview }) {
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      title="A report an AI coding agent can act on"
      onClick={() => downloadText("projects-security-report.md", overviewMarkdown(overview))}
    >
      <FileText aria-hidden /> {LABEL}
    </Button>
  )
}
