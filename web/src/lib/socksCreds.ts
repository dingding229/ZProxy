const USERNAME_RE = /^[A-Za-z0-9._@-]{1,64}$/
const PASSWORD_FORBIDDEN_RE = /[\s,"'\\]/

function randomFromAlphabet(alphabet: string, length: number): string {
  const bytes = new Uint8Array(length)
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < length; i++) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  let out = ''
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length]
  }
  return out
}

export function generateRandomSocksUsername(): string {
  return 'u' + randomFromAlphabet('abcdefghijklmnopqrstuvwxyz0123456789', 12)
}

export function generateRandomSocksPassword(): string {
  return randomFromAlphabet(
    'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=',
    16,
  )
}

export function validateSocksUsernameClient(value: string): string | null {
  if (value.length < 1 || value.length > 64) {
    return 'Socks5 用户名长度需为 1–64 位'
  }
  if (!USERNAME_RE.test(value)) {
    return 'Socks5 用户名仅支持字母、数字及 . _ @ -'
  }
  return null
}

export function validateSocksPasswordClient(value: string, username: string): string | null {
  if (value.length < 8 || value.length > 128) {
    return 'Socks5 密码长度需为 8–128 位'
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x21 || code > 0x7e) {
      return 'Socks5 密码仅支持可见 ASCII 字符且不能包含空白'
    }
  }
  if (PASSWORD_FORBIDDEN_RE.test(value)) {
    return 'Socks5 密码不能包含逗号、引号或反斜杠'
  }
  if (username && value.toLowerCase() === username.toLowerCase()) {
    return 'Socks5 密码不能与用户名相同'
  }
  return null
}
