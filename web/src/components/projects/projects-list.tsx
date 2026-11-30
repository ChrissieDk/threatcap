"use client"

import Link from "next/link"
import { Flame, RefreshCw, Users } from "lucide-react"
import { ExportProjectMarkdownById } from "@/components/projects/export-markdown"
import { RelativeTime } from "@/components/relative-time"
import type { ProjectSummary } from "@/lib/api/types"

export function ProjectsList({ projects }: { projects: ProjectSummary[] }) {
  if (projects.length === 0) {
    return <p className="text-muted-foreground text-xs">No projects yet. Add your first one above.</p>
  }

  return (
    <div className="flex flex-col gap-4">
      {projects.length > 0 && (
        <ul className="border-line divide-line divide-y rounded-md border">
          {projects.map((p) => (
            <li key={p.id} className="flex items-center">
              <Link
                href={`/projects/${p.id}`}
                className="hover:bg-surface focus-visible:ring-primary/50 flex min-w-0 flex-1 items-center gap-3 py-2.5 pl-3 focus-visible:ring-2 focus-visible:outline-none"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[13px] font-medium">{p.name}</p>
                  <p className="text-muted-foreground mt-0.5 text-[11px]">
                    {p.dependencyCount} dependencies{p.sourceFiles.length > 0 && <> · {p.sourceFiles.join(", ")}</>}
                    {p.organizationName && (
                      <span className="ml-1.5 inline-flex items-center gap-1">
                        · <Users className="size-3" aria-hidden /> {p.organizationName}
                      </span>
                    )}
                    {p.lastPushedAt && (
                      <span className="ml-1.5 inline-flex items-center gap-1">
                        · <RefreshCw className="size-3" aria-hidden /> synced from {p.lastPushSource ?? "CI"}
                      </span>
                    )}
                    {!p.lastPushedAt && p.dependencyCount === 0 && " · waiting for the first push"}
                  </p>
                </div>
                {p.knownExploitedCount > 0 && (
                  <Flame className="text-severity-high size-3.5 shrink-0" aria-label="Contains actively exploited vulnerabilities" />
                )}
                <span
                  className={`rounded-md border px-1.5 py-0.5 text-[11px] font-medium ${
                    p.findingCount === 0 ? "border-line text-muted-foreground" : "border-severity-high/40 text-severity-high"
                  }`}
                >
                  {p.findingCount === 0 ? "No known issues" : `${p.findingCount} affected`}
                </span>
                <RelativeTime iso={p.updatedAt} />
              </Link>
              <span className="shrink-0 px-3">
                <ExportProjectMarkdownById id={p.id} name={p.name} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
