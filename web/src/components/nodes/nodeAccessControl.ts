/**
 * 将节点上报的访问控制严格模式能力转为可读中文标签。
 * 缺省/未上报（undefined / null）时必须返回「未知」，不得误报「支持严格模式」（FR5-F）。
 */
export function formatAccessControlCapability(capable?: boolean | null): string {
  if (capable === true) return '支持严格模式'
  if (capable === false) return '不支持严格模式'
  return '未知'
}
