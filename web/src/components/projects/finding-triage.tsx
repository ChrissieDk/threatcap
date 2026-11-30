"use client"

import { useRef, useState } from "react"
import { useRouter } from "next/navigation"
import { ChevronDown } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { callApi } from "@/lib/api/mutate"
import { endSession } from "@/lib/auth"
import type { TriageStatus } from "@/lib/api/types"

const LABELS: Record<TriageStatus, string> = {
  Acknowledged: "Acknowledged",
  Snoozed: "Snoozed",
  Ignored: "Ignored",
}

type Decision = { status: TriageStatus; snoozeDays?: number; label: string }

const DECISIONS: Decision[] = [
  { status: "Acknowledged", label: "Acknowledge (working on it)" },
  { status: "Snoozed", snoozeDays: 7, label: "Snooze 7 days" },
  { status: "Snoozed", snoozeDays: 30, label: "Snooze 30 days" },
  { status: "Snoozed", snoozeDays: 90, label: "Snooze 90 days" },
  { status: "Ignored", label: "Ignore (does not apply)" },
]

/**
 * Mark a finding acknowledged, snoozed or ignored, or reopen it, with an optional note that teammates and
 * auditors see. Triaged findings drop out of counts and alerts.
 */
export function FindingTriage({
  projectId,
  vulnerabilityId,
  triage,
}: {
  projectId: string
  vulnerabilityId: string
  triage: TriageStatus | null
}) {
  const router = useRouter()
  const dialog = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const [decision, setDecision] = useState<Decision | null>(null)
  const [note, setNote] = useState("")

  async function send(request: Promise<Awaited<ReturnType<typeof callApi>>>) {
    setBusy(true)
    setFailed(false)
    const result = await request
    setBusy(false)
    if (!result.ok) {
      if (result.status === 401) {
        await endSession()
        router.push("/login")
        router.refresh()
        return
      }
      setFailed(true)
      return
    }
    dialog.current?.close()
    setNote("")
    router.refresh()
  }

  const path = `/api/v1/projects/${projectId}/findings/${vulnerabilityId}/triage`

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            size="sm"
            variant={triage ? "secondary" : "ghost"}
            disabled={busy}
            aria-label={triage ? `Triage: ${LABELS[triage]}. Change` : "Triage this finding"}
            className="shrink-0"
          >
            {failed ? "Try again" : triage ? LABELS[triage] : "Triage"}
            <ChevronDown aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="text-xs">
          {DECISIONS.map((d) => (
            <DropdownMenuItem
              key={d.label}
              className="text-xs"
              onSelect={() => {
                setDecision(d)
                dialog.current?.showModal()
              }}
            >
              {d.label}
            </DropdownMenuItem>
          ))}
          {triage && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem className="text-xs" onSelect={() => void send(callApi("DELETE", path))}>
                Reopen
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>

      <dialog
        ref={dialog}
        aria-labelledby={`triage-${vulnerabilityId}`}
        className="border-line bg-background text-foreground m-auto w-[min(26rem,92vw)] rounded-md border p-4 backdrop:bg-black/50"
        onClose={() => setDecision(null)}
      >
        <form
          method="dialog"
          className="flex flex-col gap-3"
          onSubmit={(event) => {
            event.preventDefault()
            if (!decision) return
            void send(
              callApi("PUT", path, {
                status: decision.status,
                snoozeDays: decision.snoozeDays,
                note: note.trim() === "" ? undefined : note.trim(),
              })
            )
          }}
        >
          <h3 id={`triage-${vulnerabilityId}`} className="text-sm font-semibold">{decision?.label}</h3>
          <label className="flex flex-col gap-1 text-xs">
            Why? (optional, visible to your team)
            <textarea
              value={note}
              maxLength={500}
              rows={3}
              placeholder="e.g. We only use this package in tests"
              onChange={(e) => setNote(e.target.value)}
              className="border-line bg-surface focus-visible:ring-primary/50 rounded-md border p-2 text-xs focus-visible:ring-2 focus-visible:outline-none"
            />
          </label>
          {failed && (
            <p role="alert" className="text-severity-critical text-xs">Could not save. Try again.</p>
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => dialog.current?.close()}>Cancel</Button>
            <Button type="submit" size="sm" disabled={busy}>{busy ? "Saving…" : "Save"}</Button>
          </div>
        </form>
      </dialog>
    </>
  )
}
