import { Suspense } from "react"
import { redirect } from "next/navigation"
import { connection } from "next/server"
import { ApiError, apiGet } from "@/lib/api/client"
import { AccountSecurity } from "@/components/auth/password-forms"
import { EmptyState } from "@/components/empty-state"
import { Skeleton } from "@/components/ui/skeleton"

export const metadata = { title: "Account" }

type Me = { id: string; email: string; displayName: string; emailConfirmed: boolean }

async function AccountContent() {
  await connection()
  let me: Me
  try {
    me = await apiGet<Me>("/api/v1/auth/me")
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) redirect("/login")
    return <EmptyState title="Could not load your account" description="The API may be unavailable. Try again in a moment." />
  }

  return (
    <div className="flex flex-col gap-6">
      <dl className="grid max-w-sm grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <dt className="text-muted-foreground">Name</dt>
        <dd>{me.displayName}</dd>
        <dt className="text-muted-foreground">Email</dt>
        <dd>
          {me.email} <span className="text-muted-foreground">({me.emailConfirmed ? "verified" : "not verified"})</span>
        </dd>
      </dl>
      <AccountSecurity canUsePassword />
    </div>
  )
}

export default function AccountPage() {
  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <h1 className="text-base font-semibold">Account</h1>
      <Suspense fallback={<Skeleton className="h-48 max-w-sm" />}>
        <AccountContent />
      </Suspense>
    </div>
  )
}
