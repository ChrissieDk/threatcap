"use client"

import { useState } from "react"
import { useRouter } from "next/navigation"
import { Check, Copy, Crown, Mail, Shield, User } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { RelativeTime } from "@/components/relative-time"
import { callApi, type ApiResult } from "@/lib/api/mutate"
import { endSession } from "@/lib/auth"
import type { OrganizationDetail, OrganizationRole } from "@/lib/api/types"

const ROLE_ICON = { Owner: Crown, Admin: Shield, Member: User } as const

type InviteResult = { link: string; emailed: boolean }

/** Members, invitations and settings for one organisation. What each person can do follows their role. */
export function OrganizationAdmin({ org, currentUserId }: { org: OrganizationDetail; currentUserId: string }) {
  const router = useRouter()
  const isOwner = org.role === "Owner"
  const isAdmin = org.role === "Owner" || org.role === "Admin"
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState(org.name)
  const [email, setEmail] = useState("")
  const [inviteRole, setInviteRole] = useState<OrganizationRole>("Member")
  const [invited, setInvited] = useState<InviteResult | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [copied, setCopied] = useState(false)

  async function run<T>(request: Promise<ApiResult<T>>, after?: (data: T) => void) {
    setBusy(true)
    setError(null)
    const result = await request
    setBusy(false)
    if (!result.ok) {
      if (result.status === 401) {
        await endSession()
        router.push("/login")
        router.refresh()
        return false
      }
      setError(result.message)
      return false
    }
    after?.(result.data)
    router.refresh()
    return true
  }

  const base = `/api/v1/organizations/${org.id}`

  return (
    <div className="flex flex-col gap-6">
      {isAdmin && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            void run(callApi("PUT", base, { name }))
          }}
        >
          <label className="flex flex-col gap-1 text-xs">
            Organisation name
            <Input value={name} maxLength={80} onChange={(e) => setName(e.target.value)} className="h-8 w-64 text-xs" />
          </label>
          <Button type="submit" size="sm" variant="outline" disabled={busy || name.trim() === "" || name.trim() === org.name}>
            Rename
          </Button>
        </form>
      )}

      <section aria-labelledby="members-heading" className="flex flex-col gap-2">
        <h2 id="members-heading" className="text-sm font-semibold">Members ({org.members.length})</h2>
        <ul className="border-line divide-line divide-y rounded-md border text-xs">
          {org.members.map((m) => {
            const Icon = ROLE_ICON[m.role]
            const self = m.userId === currentUserId
            const canRemove = m.role !== "Owner" && (self || (isAdmin && (m.role === "Member" || isOwner)))
            return (
              <li key={m.userId} className="flex flex-wrap items-center gap-3 px-3 py-2">
                <Icon className="text-muted-foreground size-3.5 shrink-0" aria-hidden />
                <div className="min-w-0 flex-1">
                  <p className="truncate font-medium">{m.displayName}{self && <span className="text-muted-foreground"> (you)</span>}</p>
                  <p className="text-muted-foreground truncate text-[11px]">{m.email}</p>
                </div>
                {isOwner && m.role !== "Owner" ? (
                  <select
                    aria-label={`Role of ${m.displayName}`}
                    value={m.role}
                    disabled={busy}
                    onChange={(e) => void run(callApi("PUT", `${base}/members/${m.userId}`, { role: e.target.value }))}
                    className="border-line bg-surface h-7 rounded-md border px-1.5 text-xs"
                  >
                    <option value="Member">Member</option>
                    <option value="Admin">Admin</option>
                  </select>
                ) : (
                  <span className="text-muted-foreground">{m.role}</span>
                )}
                {canRemove && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      void run(callApi("DELETE", `${base}/members/${m.userId}`), () => {
                        if (self) router.push("/organizations")
                      })
                    }
                  >
                    {self ? "Leave" : "Remove"}
                  </Button>
                )}
              </li>
            )
          })}
        </ul>
      </section>

      {isAdmin && (
        <section aria-labelledby="invite-heading" className="flex flex-col gap-2">
          <h2 id="invite-heading" className="text-sm font-semibold">Invite someone</h2>
          <p className="text-muted-foreground text-xs">
            They get an email with a link that works for 7 days and only for that address. Members see and triage every
            project shared with the organisation{isOwner ? "; admins can also invite people and manage tokens" : ""}.
          </p>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(event) => {
              event.preventDefault()
              void run(
                callApi<InviteResult>("POST", `${base}/invites`, { email, role: inviteRole }),
                (data) => {
                  setInvited(data)
                  setEmail("")
                }
              )
            }}
          >
            <label className="flex flex-col gap-1 text-xs">
              Email
              <Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="h-8 w-64 text-xs" />
            </label>
            {isOwner && (
              <label className="flex flex-col gap-1 text-xs">
                Role
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as OrganizationRole)}
                  className="border-line bg-surface h-8 rounded-md border px-1.5 text-xs"
                >
                  <option value="Member">Member</option>
                  <option value="Admin">Admin</option>
                </select>
              </label>
            )}
            <Button type="submit" size="sm" disabled={busy || email.trim() === ""}>
              <Mail aria-hidden /> Send invitation
            </Button>
          </form>

          {invited && (
            <div className="border-primary/40 bg-primary/10 flex flex-col gap-2 rounded-md border p-3 text-xs" role="status">
              <p className="font-medium">
                {invited.emailed ? "Invitation sent." : "Invitation created, but we could not email it."} You can also share this link yourself:
              </p>
              <div className="flex items-center gap-2">
                <code className="bg-surface min-w-0 flex-1 overflow-x-auto rounded px-2 py-1.5 text-[11px]">{invited.link}</code>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    void navigator.clipboard.writeText(invited.link).then(() => {
                      setCopied(true)
                      setTimeout(() => setCopied(false), 1500)
                    })
                  }}
                >
                  {copied ? <Check aria-hidden /> : <Copy aria-hidden />} {copied ? "Copied" : "Copy"}
                </Button>
              </div>
            </div>
          )}

          {org.invites.length > 0 && (
            <ul className="border-line divide-line divide-y rounded-md border text-xs">
              {org.invites.map((i) => (
                <li key={i.id} className="flex items-center gap-3 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium">{i.email}</p>
                    <p className="text-muted-foreground text-[11px]">
                      Invited as {i.role.toLowerCase()} · expires <RelativeTime iso={i.expiresAt} />
                    </p>
                  </div>
                  <Button type="button" size="sm" variant="outline" disabled={busy}
                    onClick={() => void run(callApi("DELETE", `${base}/invites/${i.id}`))}>
                    Revoke
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {error && (
        <p role="alert" className="text-severity-critical text-xs">
          {error}
        </p>
      )}

      {isOwner && (
        <section aria-labelledby="danger-heading" className="border-line flex flex-col gap-2 rounded-md border p-3">
          <h2 id="danger-heading" className="text-sm font-semibold">Delete organisation</h2>
          <p className="text-muted-foreground text-xs">
            Removes the organisation, all {org.projectCount} of its projects, and everyone&apos;s access. This cannot be undone.
          </p>
          <div className="flex gap-2">
            {confirmDelete ? (
              <>
                <Button type="button" size="sm" variant="destructive" disabled={busy}
                  onClick={() => void run(callApi("DELETE", base), () => router.push("/organizations"))}>
                  Yes, delete {org.name}
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setConfirmDelete(false)}>Keep it</Button>
              </>
            ) : (
              <Button type="button" size="sm" variant="outline" onClick={() => setConfirmDelete(true)}>Delete…</Button>
            )}
          </div>
        </section>
      )}
    </div>
  )
}
