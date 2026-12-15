/**
 * 新建入站表单的默认值与协议切换/编辑态还原辅助函数（INBDEFAULT）。
 * 抽离为无路径别名依赖的纯模块，便于 Node --test 直接单测。
 */
export const DEFAULT_CREATE_ACCESS_LOG = true
export const DEFAULT_CREATE_SNELL_IPV6 = true

/** 编辑已有入站时读取实际 access_log 值，不因新建默认值开启而被误覆盖。 */
export function resolveEditAccessLog(accessLog: boolean | undefined | null): boolean {
  return accessLog === true
}

/** 编辑已有 Snell 入站时读取实际 settings.ipv6 值，缺失或 false 均保持 false。 */
export function resolveEditSnellIPv6(settings: Record<string, unknown> | undefined | null): boolean {
  return settings?.ipv6 === true
}

/** 切换协议时仅更新协议/传输/安全层字段，保留用户已修改或既有的其他字段（如 accessLog、snell.ipv6）。 */
export function applyProtocolSwitchValues<
  T extends { protocol: string; transport: string; security: string },
>(
  current: T,
  nextProto: T['protocol'],
  resolved: { transport: T['transport']; security: T['security'] },
): T {
  return {
    ...current,
    protocol: nextProto,
    transport: resolved.transport,
    security: resolved.security,
  }
}
