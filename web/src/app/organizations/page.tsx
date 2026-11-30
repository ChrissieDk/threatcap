import { Suspense } from "react"
import Link from "next/link"
import { redirect } from "next/navigation"
import { connection } from "next/server"
import { Users } from "lucide-react"
import { ApiError, apiGet } from "@/lib/api/client"
import type { OrganizationSummary } from "@/lib/api/types"
import { EmptyState } from "@/components/empty-state"
import { NewOrganization } from "@/components/organizations/new-organization"
import { Skeleton } from "@/components/ui/skeleton"

export const metadata = { title: "Organisations" }

async function Organizations() {
  await connection()
  let organizations: OrganizationSummary[]
  try {
    organizations = await apiGet<OrganizationSummary[]>("/api/v1/organizations")
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) redirect("/login")
    return (
      <EmptyState
        title="Could not load your organisations"
        description="The API may be unavailable, or it may be missing the latest database update."
      />
    )
  }
  if (organizations.length === 0) {
    return <p className="text-muted-foreground text-xs">You are not in an organisation yet.</p>
  }
  return (
    <ul className="border-line divide-line divide-y rounded-md border">
      {organizations.map((o) => (
        <li key={o.id}>
          <Link
            href={`/organizations/${o.id}`}
            className="hover:bg-surface focus-visible:ring-primary/50 flex items-center gap-3 px-3 py-2.5 focus-visible:ring-2 focus-visible:outline-none"
          >
            <Users className="text-muted-foreground size-3.5 shrink-0" aria-hidden />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[13px] font-medium">{o.name}</p>
              <p className="text-muted-foreground mt-0.5 text-[11px]">
                {o.memberCount} {o.memberCount === 1 ? "member" : "members"} · {o.projectCount}{" "}
                {o.projectCount === 1 ? "project" : "projects"}
              </p>
            </div>
            <span className="text-muted-foreground text-[11px]">{o.role}</span>
          </Link>
        </li>
      ))}
    </ul>
  )
}

export default function OrganizationsPage() {
  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <div>
        <h1 className="text-base font-semibold">Organisations</h1>
        <p className="text-muted-foreground mt-0.5 text-xs">
          Share projects with your team. Everyone in an organisation sees the same projects, findings and triage
          decisions, and is alerted according to their own preferences.
        </p>
      </div>
      <section aria-labelledby="new-org-heading" className="flex flex-col gap-2">
        <h2 id="new-org-heading" className="text-sm font-semibold">Create an organisation</h2>
        <NewOrganization />
      </section>
      <h2 className="text-sm font-semibold">Your organisations</h2>
      <Suspense fallback={<Skeleton className="h-24 w-full" />}>
        <Organizations />
      </Suspense>
    </div>
  )
}
