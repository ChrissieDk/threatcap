import { Suspense } from "react"
import { cookies } from "next/headers"
import { LogoMark } from "@/components/brand/logo-mark"
import { Landing } from "@/components/landing/landing"
import { OverviewContent } from "@/components/overview/overview-content"
import { OverviewSkeleton } from "@/components/overview/overview-skeleton"
import { hasSessionCookie } from "@/lib/auth"
import { getPublicStats } from "@/lib/api/public-stats"

export default function Page({
  searchParams,
}: {
  searchParams: Promise<{ scope?: string }>
}) {
  return (
    <Suspense fallback={<PageLoading />}>
      <Home searchParams={searchParams} />
    </Suspense>
  )
}

/** Neutral first paint, shown for the instant before we know whether this is the landing page or the overview. */
function PageLoading() {
  return (
    <div role="status" aria-label="Loading" className="flex min-h-[60vh] items-center justify-center">
      <LogoMark size={44} className="text-muted-foreground animate-pulse" />
    </div>
  )
}

/** Only reads the session cookie, so it resolves at once; the slow data loads inside its own boundaries. */
async function Home({ searchParams }: { searchParams: Promise<{ scope?: string }> }) {
  const signedIn = hasSessionCookie((await cookies()).getAll())
  if (!signedIn) {
    // The stats promise is not awaited here: the page renders now and the counter and ticker fill in.
    return <Landing stats={getPublicStats()} />
  }
  return (
    <Suspense fallback={<OverviewSkeleton />}>
      <Overview searchParams={searchParams} />
    </Suspense>
  )
}

async function Overview({ searchParams }: { searchParams: Promise<{ scope?: string }> }) {
  const { scope } = await searchParams
  return <OverviewContent scope={scope} />
}
