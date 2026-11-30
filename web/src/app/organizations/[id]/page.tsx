import { Suspense } from "react"
import Link from "next/link"
import { notFound, redirect } from "next/navigation"
import { connection } from "next/server"
import { ChevronLeft } from "lucide-react"
import { ApiError, apiGet } from "@/lib/api/client"
import type { OrganizationDetail } from "@/lib/api/types"
import { EmptyState } from "@/components/empty-state"
import { OrganizationAdmin } from "@/components/organizations/organization-admin"
import { Skeleton } from "@/components/ui/skeleton"

export const metadata = { title: "Organisation" }

async function Detail({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  await connection()
  let org: OrganizationDetail
  let me: { id: string }
  try {
    ;[org, me] = await Promise.all([
      apiGet<OrganizationDetail>(`/api/v1/organizations/${encodeURIComponent(id)}`),
      apiGet<{ id: string }>("/api/v1/auth/me"),
    ])
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 401) redirect("/login")
      if (error.status === 404) notFound()
    }
    return <EmptyState title="Could not load this organisation" description="The API may be unavailable. Try again in a moment." />
  }

  return (
    <div className="flex flex-col gap-5">
      <div>
        <Link href="/organizations" className="text-muted-foreground hover:text-foreground mb-2 inline-flex items-center gap-1 text-xs">
          <ChevronLeft className="size-3.5" aria-hidden /> Organisations
        </Link>
        <h1 className="text-base font-semibold">{org.name}</h1>
        <p className="text-muted-foreground mt-0.5 text-xs">
          You are {org.role === "Admin" ? "an admin" : `the ${org.role.toLowerCase()}`} · {org.projectCount}{" "}
          {org.projectCount === 1 ? "project" : "projects"} ·{" "}
          <Link href="/projects" className="text-primary hover:underline">share a project from its page</Link>
        </p>
      </div>
      <OrganizationAdmin org={org} currentUserId={me.id} />
    </div>
  )
}

export default function OrganizationPage({ params }: { params: Promise<{ id: string }> }) {
  return (
    <div className="max-w-3xl">
      <Suspense fallback={<Skeleton className="h-64 w-full" />}>
        <Detail params={params} />
      </Suspense>
    </div>
  )
}
