"use client"

import { useState } from "react"
import { useRouter } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { callApi } from "@/lib/api/mutate"
import { endSession } from "@/lib/auth"
import type { OrganizationSummary } from "@/lib/api/types"

export function NewOrganization() {
  const router = useRouter()
  const [name, setName] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit() {
    setBusy(true)
    setError(null)
    const result = await callApi<OrganizationSummary>("POST", "/api/v1/organizations", { name })
    setBusy(false)
    if (!result.ok) {
      if (result.status === 401) {
        await endSession()
        router.push("/login")
        router.refresh()
        return
      }
      setError(result.message)
      return
    }
    router.push(`/organizations/${result.data.id}`)
    router.refresh()
  }

  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(event) => {
        event.preventDefault()
        void submit()
      }}
    >
      <label className="flex flex-col gap-1 text-xs">
        Organisation name
        <Input value={name} maxLength={80} placeholder="e.g. Acme Engineering" onChange={(e) => setName(e.target.value)} className="h-8 w-64 text-xs" />
      </label>
      <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
        {busy ? "Creating…" : "Create organisation"}
      </Button>
      {error && (
        <p role="alert" className="text-severity-critical w-full text-xs">
          {error}
        </p>
      )}
    </form>
  )
}
