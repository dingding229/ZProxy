import http from 'node:http'

const PORT = 18999
const CHUNK = Buffer.alloc(1024, 'x') // 1 KiB
const INTERVAL_MS = 100
const DURATION_MS = 120_000

const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/slow-upload') {
    // 限速接收端（约 5 MiB/s），用于验证代理上传反压与内存上限
    const rateBytesPerSec = 5 * 1024 * 1024
    const startMs = Date.now()
    let total = 0
    let paused = false

    req.on('data', (chunk) => {
      total += chunk.length
      const expectedMs = (total / rateBytesPerSec) * 1000
      const elapsedMs = Date.now() - startMs
      const delayMs = expectedMs - elapsedMs
      if (delayMs > 10 && !paused) {
        paused = true
        req.pause()
        setTimeout(() => {
          paused = false
          req.resume()
        }, Math.min(delayMs, 200))
      }
    })
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end(`received=${total}\n`)
    })
    return
  }

  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Cache-Control': 'no-store',
  })
  const started = Date.now()
  const timer = setInterval(() => {
    if (res.destroyed || Date.now() - started >= DURATION_MS) {
      clearInterval(timer)
      if (!res.destroyed) res.end()
      return
    }
    res.write(CHUNK)
  }, INTERVAL_MS)

  req.on('close', () => {
    clearInterval(timer)
  })
})

server.listen(PORT, '0.0.0.0', () => {
  console.log(`slow-upstream listening on :${PORT}`)
})
