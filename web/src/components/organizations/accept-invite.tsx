"use client"

import { useState } from "react"
import { useRouter } from "next/navigation"
import { Button } from "@/components/ui/button"
import { callApi } from "@/lib/api/mutate"
import type { OrganizationSummary } from "@/lib/api/types"

export function AcceptInvite({ token, organizationName }: { token: string; organizationName: string }) {
  const router = useRouter()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function accept() {
    setBusy(true)
    setError(null)
    const result = await callApi<OrganizationSummary>("POST", "/api/v1/organizations/invites/accept", { token })
    setBusy(false)
    if (!result.ok) {
      setError(result.message)
      return
    }
    router.push(`/organizations/${result.data.id}`)
    router.refresh()
  }

  return (
    <div className="flex flex-col gap-2">
      <Button type="button" disabled={busy} onClick={() => void accept()}>
        {busy ? "Joining…" : `Join ${organizationName}`}
      </Button>
      {error && (
        <p role="alert" className="text-severity-critical text-xs">
          {error}
        </p>
      )}
    </div>
  )
}
