const DEFAULT_STALL_MS = 8_000

export async function readLimitedText(
  response: Response,
  limit: number,
  stallMs = DEFAULT_STALL_MS
): Promise<string> {
  const reader = response.body?.getReader()
  if (!reader) return ""
  const chunks: Buffer[] = []
  let received = 0
  try {
    while (received < limit) {
      const result = await readChunkWithStall(reader, stallMs)
      if (result.done || !result.value) break
      const chunk = Buffer.from(result.value)
      chunks.push(chunk)
      received += chunk.byteLength
    }
  } finally {
    await reader.cancel().catch(() => undefined)
  }
  return Buffer.concat(chunks).subarray(0, limit).toString("utf8")
}

async function readChunkWithStall(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  stallMs: number
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timeoutId: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      reader.read(),
      new Promise<ReadableStreamReadResult<Uint8Array>>((resolve) => {
        timeoutId = setTimeout(() => resolve({ done: true, value: undefined }), stallMs)
      }),
    ])
  } finally {
    if (timeoutId) clearTimeout(timeoutId)
  }
}
