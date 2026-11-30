"use client"

import { useState } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { callApi } from "@/lib/api/mutate"

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="border-line bg-surface w-full max-w-sm rounded-md border p-6">
        <h1 className="text-base font-semibold">{title}</h1>
        {children}
      </div>
    </main>
  )
}

const RULES = "At least 12 characters, with uppercase, lowercase, a number, and a symbol."

export function ForgotPasswordForm() {
  const [email, setEmail] = useState("")
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit() {
    setBusy(true)
    setError(null)
    const result = await callApi("POST", "/api/v1/auth/forgot-password", { email })
    setBusy(false)
    if (result.ok) setSent(true)
    else setError(result.message)
  }

  if (sent) {
    return (
      <Card title="Check your email">
        <p role="status" className="text-muted-foreground mt-1 text-xs">
          If an account exists for {email}, we sent a link to choose a new password. It can be used once and expires
          within 24 hours.
        </p>
        <Link href="/login" className="text-primary mt-4 inline-block text-xs hover:underline">Back to sign in</Link>
      </Card>
    )
  }

  return (
    <Card title="Reset your password">
      <form
        className="mt-1 flex flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        <p className="text-muted-foreground text-xs">Enter your email and we will send you a link to choose a new password.</p>
        <label className="flex flex-col gap-1 text-xs">
          Email
          <Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" className="h-9 text-sm" />
        </label>
        {error && <p role="alert" className="text-severity-critical text-xs">{error}</p>}
        <Button type="submit" className="h-9 w-full text-sm" disabled={busy}>{busy ? "Please wait…" : "Send reset link"}</Button>
        <Link href="/login" className="text-primary text-xs hover:underline">Back to sign in</Link>
      </form>
    </Card>
  )
}

export function ResetPasswordForm() {
  const params = useSearchParams()
  const userId = params.get("uid")
  const token = params.get("token")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!userId || !token) {
    return (
      <Card title="Reset link incomplete">
        <p role="alert" className="text-muted-foreground mt-1 text-xs">This reset link is incomplete. Request a new one.</p>
        <Link href="/forgot-password" className="text-primary mt-4 inline-block text-xs hover:underline">Request a new link</Link>
      </Card>
    )
  }

  if (done) {
    return (
      <Card title="Password changed">
        <p role="status" className="text-muted-foreground mt-1 text-xs">You can now sign in with your new password.</p>
        <Button asChild size="sm" className="mt-4"><Link href="/login">Sign in</Link></Button>
      </Card>
    )
  }

  return (
    <Card title="Choose a new password">
      <form
        className="mt-3 flex flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          if (password !== confirm) {
            setError("Passwords do not match.")
            return
          }
          setBusy(true)
          setError(null)
          void callApi("POST", "/api/v1/auth/reset-password", { userId, token, newPassword: password }).then((result) => {
            setBusy(false)
            if (result.ok) setDone(true)
            else setError(result.message)
          })
        }}
      >
        <label className="flex flex-col gap-1 text-xs">
          New password
          <Input type="password" required minLength={12} maxLength={128} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" className="h-9 text-sm" />
        </label>
        <label className="flex flex-col gap-1 text-xs">
          Confirm new password
          <Input type="password" required minLength={12} maxLength={128} value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" className="h-9 text-sm" />
        </label>
        <p className="text-muted-foreground text-xs">{RULES}</p>
        {error && <p role="alert" className="text-severity-critical text-xs">{error}</p>}
        <Button type="submit" className="h-9 w-full text-sm" disabled={busy}>{busy ? "Please wait…" : "Change password"}</Button>
      </form>
    </Card>
  )
}

/** Change password and delete account, for the Account page. */
export function AccountSecurity({ canUsePassword }: { canUsePassword: boolean }) {
  const router = useRouter()
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [deletePassword, setDeletePassword] = useState("")
  const [deleteError, setDeleteError] = useState<string | null>(null)

  if (!canUsePassword) return null

  return (
    <div className="flex flex-col gap-6">
      <form
        className="flex max-w-sm flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          setBusy(true)
          setNotice(null)
          void callApi("POST", "/api/v1/auth/change-password", { currentPassword: current, newPassword: next }).then((result) => {
            setBusy(false)
            if (result.ok) {
              setCurrent("")
              setNext("")
              setNotice({ ok: true, text: "Password changed." })
            } else {
              setNotice({ ok: false, text: result.message })
            }
          })
        }}
      >
        <h2 className="text-sm font-semibold">Change password</h2>
        <label className="flex flex-col gap-1 text-xs">
          Current password
          <Input type="password" required value={current} maxLength={128} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" className="h-8 text-xs" />
        </label>
        <label className="flex flex-col gap-1 text-xs">
          New password
          <Input type="password" required minLength={12} maxLength={128} value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" className="h-8 text-xs" />
        </label>
        <p className="text-muted-foreground text-xs">{RULES}</p>
        {notice && (
          <p role={notice.ok ? "status" : "alert"} className={notice.ok ? "text-xs text-emerald-600" : "text-severity-critical text-xs"}>{notice.text}</p>
        )}
        <div><Button type="submit" size="sm" disabled={busy || current === "" || next === ""}>{busy ? "Saving…" : "Change password"}</Button></div>
      </form>

      <section className="border-line flex max-w-sm flex-col gap-2 rounded-md border p-3">
        <h2 className="text-sm font-semibold">Delete account</h2>
        <p className="text-muted-foreground text-xs">
          Permanently deletes your account, personal projects, follows and alert settings. Organisations you own move to
          another member, or are deleted if you are the only one in them.
        </p>
        {deleting ? (
          <form
            className="flex flex-col gap-2"
            onSubmit={(event) => {
              event.preventDefault()
              setBusy(true)
              setDeleteError(null)
              void callApi("DELETE", "/api/v1/auth/account", { password: deletePassword }).then((result) => {
                setBusy(false)
                if (result.ok) {
                  router.push("/")
                  router.refresh()
                } else {
                  setDeleteError(result.message)
                }
              })
            }}
          >
            <label className="flex flex-col gap-1 text-xs">
              Confirm with your password
              <Input type="password" required value={deletePassword} maxLength={128} onChange={(e) => setDeletePassword(e.target.value)} autoComplete="current-password" className="h-8 text-xs" />
            </label>
            {deleteError && <p role="alert" className="text-severity-critical text-xs">{deleteError}</p>}
            <div className="flex gap-2">
              <Button type="submit" size="sm" variant="destructive" disabled={busy || deletePassword === ""}>Delete my account</Button>
              <Button type="button" size="sm" variant="outline" onClick={() => setDeleting(false)}>Cancel</Button>
            </div>
          </form>
        ) : (
          <div><Button type="button" size="sm" variant="outline" onClick={() => setDeleting(true)}>Delete account…</Button></div>
        )}
      </section>
    </div>
  )
}
