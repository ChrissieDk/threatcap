/** Save text as a file from the browser. */
export function downloadText(fileName: string, content: string, type = "text/markdown;charset=utf-8"): void {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const link = document.createElement("a")
  link.href = url
  link.download = fileName
  link.click()
  URL.revokeObjectURL(url)
}
