"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { REQUEST_HEADER, safeNextPath } from "@/lib/auth"
import type { RegistrationStatus } from "@/lib/api/types"

type Mode = "login" | "register"

export function AuthForm({ mode }: { mode: Mode }) {
  const router = useRouter()
  const searchParams = useSearchParams()
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [displayName, setDisplayName] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const [inviteCode, setInviteCode] = useState("")
  const [signup, setSignup] = useState<RegistrationStatus>({
    open: true,
    inviteRequired: false,
    passwordResetAvailable: false,
    githubEnabled: false,
  })
  const isRegister = mode === "register"
  const next = searchParams.get("next")
  const nextQuery = next ? `?next=${encodeURIComponent(safeNextPath(next))}` : ""
  const oauthError = OAUTH_ERRORS[searchParams.get("error") ?? ""]

  useEffect(() => {
    let cancelled = false
    fetch("/api/v1/auth/registration")
      .then((res) => (res.ok ? res.json() : null))
      .then((body: RegistrationStatus | null) => {
        if (body && !cancelled) setSignup(body)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)

    if (isRegister && password !== confirm) {
      setError("Passwords do not match.")
      return
    }

    setPending(true)
    try {
      const res = await fetch(isRegister ? "/api/v1/auth/register" : "/api/v1/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [REQUEST_HEADER]: "1",
        },
        body: JSON.stringify({
          email,
          password,
          displayName: isRegister ? displayName : undefined,
          inviteCode: isRegister && signup.inviteRequired ? inviteCode : undefined,
        }),
      })

      if (!res.ok) {
        setError(await readError(res))
        return
      }

      // A new account that arrived through a link (an invitation, say) goes back to it before onboarding.
      router.push(isRegister && !next ? "/preferences?welcome=1" : safeNextPath(next))
      router.refresh()
    } catch {
      setError("Could not reach the server. Try again.")
    } finally {
      setPending(false)
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <form
        onSubmit={onSubmit}
        className="border-line bg-surface w-full max-w-sm rounded-md border p-6"
      >
        <h1 className="text-base font-semibold">{isRegister ? "Create account" : "Sign in"}</h1>
        <p className="text-muted-foreground mt-1 text-xs">
          {isRegister
            ? "Use an email you can access. You can verify it later to get alerts by email."
            : "Sign in with your email and password."}
        </p>

        {oauthError && (
          <p role="alert" className="text-severity-critical mt-3 text-xs">
            {oauthError}
          </p>
        )}

        {isRegister && !signup.open && (
          <p role="status" className="text-muted-foreground mt-3 text-xs">
            Sign-up is currently closed.
          </p>
        )}

        <div className="mt-5 flex flex-col gap-3">
          {isRegister && signup.inviteRequired && (
            <label className="flex flex-col gap-1 text-xs">
              Invite code
              <Input
                required
                value={inviteCode}
                onChange={(event) => setInviteCode(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                maxLength={128}
                className="h-9 text-sm"
              />
            </label>
          )}
          {isRegister && (
            <label className="flex flex-col gap-1 text-xs">
              Display name
              <Input
                value={displayName}
                onChange={(event) => setDisplayName(event.target.value)}
                autoComplete="nickname"
                maxLength={80}
                className="h-9 text-sm"
              />
            </label>
          )}
          <label className="flex flex-col gap-1 text-xs">
            Email
            <Input
              type="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              autoComplete="email"
              spellCheck={false}
              className="h-9 text-sm"
            />
          </label>
          <label className="flex flex-col gap-1 text-xs">
            Password
            <Input
              type="password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete={isRegister ? "new-password" : "current-password"}
              minLength={isRegister ? 12 : undefined}
              maxLength={128}
              aria-describedby={isRegister ? "password-rules" : undefined}
              className="h-9 text-sm"
            />
          </label>
          {isRegister && (
            <>
              <label className="flex flex-col gap-1 text-xs">
                Confirm password
                <Input
                  type="password"
                  required
                  value={confirm}
                  onChange={(event) => setConfirm(event.target.value)}
                  autoComplete="new-password"
                  minLength={12}
                  maxLength={128}
                  className="h-9 text-sm"
                />
              </label>
              <p id="password-rules" className="text-muted-foreground text-xs">
                At least 12 characters, with uppercase, lowercase, a number, and a symbol.
              </p>
            </>
          )}
        </div>

        {error && (
          <p role="alert" className="text-severity-critical mt-3 text-xs">
            {error}
          </p>
        )}

        <Button type="submit" className="mt-5 h-9 w-full text-sm" disabled={pending || (isRegister && !signup.open)}>
          {pending ? "Please wait…" : isRegister ? "Create account" : "Sign in"}
        </Button>

        {!isRegister && signup.passwordResetAvailable && (
          <p className="mt-3 text-xs">
            <Link href="/forgot-password" className="text-primary hover:underline">
              Forgot your password?
            </Link>
          </p>
        )}

        {signup.githubEnabled && (
          <>
            <div className="text-muted-foreground my-4 flex items-center gap-2 text-[11px]" aria-hidden>
              <span className="bg-line h-px flex-1" /> or <span className="bg-line h-px flex-1" />
            </div>
            {/* A full navigation, not fetch: GitHub's consent screen replaces the page. */}
            {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
            <a
              href="/api/v1/auth/github/start"
              className="border-line-strong hover:bg-surface-2 focus-visible:ring-primary/50 flex h-9 w-full items-center justify-center gap-2 rounded-md border text-sm font-medium focus-visible:ring-2 focus-visible:outline-none"
            >
              Continue with GitHub
            </a>
            <p className="text-muted-foreground mt-2 text-[11px]">
              We only read your name and verified email address. No access to your repositories.
            </p>
          </>
        )}

        <p className="text-muted-foreground mt-4 text-xs">
          {isRegister ? (
            <>
              Already have an account?{" "}
              <Link href={`/login${nextQuery}`} className="text-primary hover:underline">
                Sign in
              </Link>
            </>
          ) : (
            <>
              Need an account?{" "}
              <Link href={`/register${nextQuery}`} className="text-primary hover:underline">
                Create one
              </Link>
            </>
          )}
        </p>
      </form>
    </main>
  )
}

const OAUTH_ERRORS: Record<string, string> = {
  github_state: "The GitHub sign-in expired or was interrupted. Try again.",
  github_unavailable: "GitHub could not be reached. Try again in a moment.",
  github_no_verified_email: "Your GitHub account has no verified primary email address, so we cannot sign you in with it.",
  github_failed: "Signing in with GitHub failed. Try again, or use your email and password.",
  registration_closed: "Sign-up is currently closed, and no account exists for that GitHub email.",
  locked: "This account is temporarily locked. Try again in 15 minutes.",
}

async function readError(res: Response): Promise<string> {
  if (res.status === 429) {
    return "Too many attempts. Wait a minute and try again."
  }
  try {
    const body = (await res.json()) as { error?: { message?: string } }
    if (body.error?.message) return body.error.message
  } catch {
    // The response was not JSON.
  }
  return "Something went wrong. Try again."
}
