import { Suspense } from "react"
import Link from "next/link"
import { redirect } from "next/navigation"
import { connection } from "next/server"
import { ApiError, apiGet } from "@/lib/api/client"
import type { InvitePreview } from "@/lib/api/types"
import { AcceptInvite } from "@/components/organizations/accept-invite"
import { Skeleton } from "@/components/ui/skeleton"

export const metadata = { title: "Invitation" }

async function Invite({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params
  await connection()
  let preview: InvitePreview | null = null
  try {
    preview = await apiGet<InvitePreview>(`/api/v1/organizations/invites/${encodeURIComponent(token)}`)
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) redirect(`/login?next=${encodeURIComponent(`/invite/${token}`)}`)
  }

  if (!preview) {
    return (
      <>
        <h1 className="text-base font-semibold">This invitation is not valid</h1>
        <p className="text-muted-foreground mt-1 text-xs">
          It may have expired, been revoked, or already been used. Ask the person who invited you to send a new one.
        </p>
        <Link href="/" className="text-primary mt-4 inline-block text-xs hover:underline">Go to Peregrinet</Link>
      </>
    )
  }

  return (
    <>
      <h1 className="text-base font-semibold">Join {preview.organizationName}</h1>
      <p className="text-muted-foreground mt-1 text-xs">
        {preview.invitedBy} invited {preview.email} to join as {preview.role.toLowerCase()}. You will see the projects
        shared with the organisation and can triage their findings.
      </p>
      <div className="mt-4">
        {preview.emailMatches ? (
          <AcceptInvite token={token} organizationName={preview.organizationName} />
        ) : (
          <p role="alert" className="text-severity-critical text-xs">
            This invitation was sent to {preview.email}, but you are signed in with a different address. Sign out and
            sign in (or create an account) with {preview.email} to accept it.
          </p>
        )}
      </div>
    </>
  )
}

export default function InvitePage({ params }: { params: Promise<{ token: string }> }) {
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="border-line bg-surface w-full max-w-sm rounded-md border p-6">
        <Suspense fallback={<Skeleton className="h-24 w-full" />}>
          <Invite params={params} />
        </Suspense>
      </div>
    </main>
  )
}
