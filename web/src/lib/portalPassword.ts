// 64 symbols: each independent 6-bit sample selects one character without modulo bias.
const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%_-+'

export function generatePortalPassword(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(bytes, (b) => alphabet[b & 63]).join('')
}

export function portalPasswordError(password: string): string {
  if (Array.from(password).length < 8) return '门户密码至少 8 个字符'
  if (new TextEncoder().encode(password).length > 72) return '门户密码最多 72 字节'
  return ''
}
