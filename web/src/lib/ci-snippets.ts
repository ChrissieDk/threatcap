export type SnippetId = "curl" | "github" | "gitlab" | "sbom"

export const SNIPPET_LABELS: Record<SnippetId, string> = {
  curl: "curl",
  github: "GitHub Actions",
  gitlab: "GitLab CI",
  sbom: "SBOM",
}

const TOKEN_VAR = "$PEREGRINET_TOKEN"

/**
 * Ready-to-paste ways to push a lockfile. All of them send only the dependency file, authenticated by a
 * project token, so Peregrinet never needs access to the repository.
 */
export function ciSnippet(id: SnippetId, origin: string): string {
  const url = `${origin}/api/ingest`
  switch (id) {
    case "curl":
      return `# Send one or more dependency files. Add &fail_on=high to make this exit non-zero when the project has a
# high or critical finding (also: critical, exploited).
curl -fsS -X PUT "${url}?source=local" \\
  -H "Authorization: Bearer ${TOKEN_VAR}" \\
  -F files=@package-lock.json`
    case "github":
      return `# .github/workflows/peregrinet.yml  (add the token as a repository secret named PEREGRINET_TOKEN)
name: Peregrinet
on:
  push:
    branches: [main]
    paths: ["**/package-lock.json", "**/pnpm-lock.yaml", "**/requirements.txt", "**/go.mod", "**/*.csproj"]
  workflow_dispatch:
jobs:
  sync:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Send the dependency list to Peregrinet
        env:
          PEREGRINET_TOKEN: \${{ secrets.PEREGRINET_TOKEN }}
        run: |
          curl -fsS -X PUT "${url}?source=github-actions" \\
            -H "Authorization: Bearer $PEREGRINET_TOKEN" \\
            -F files=@package-lock.json`
    case "gitlab":
      return `# .gitlab-ci.yml  (add the token as a masked CI/CD variable named PEREGRINET_TOKEN)
peregrinet:
  stage: .post
  image: curlimages/curl:8.10.1
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
      changes: [package-lock.json]
  script:
    - curl -fsS -X PUT "${url}?source=gitlab-ci" -H "Authorization: Bearer $PEREGRINET_TOKEN" -F files=@package-lock.json`
    case "sbom":
      return `# Any language or build system: generate a CycloneDX or SPDX SBOM and send that.
syft . -o cyclonedx-json > sbom.cdx.json
curl -fsS -X PUT "${url}?source=sbom" \\
  -H "Authorization: Bearer ${TOKEN_VAR}" \\
  -F files=@sbom.cdx.json`
  }
}
