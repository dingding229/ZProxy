// 套餐、证书和 DNS 凭据使用同一上限。原生 maxLength 按 UTF-16 代码单元计数，
// 这里按 Unicode 码点计数，与主控 utf8.RuneCountInString 一致。
export function isValidDisplayName(name: string): boolean {
  const trimmed = name.trim()
  return trimmed !== '' && Array.from(trimmed).length <= 64
}
