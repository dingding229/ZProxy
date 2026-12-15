import { NodeInstallCommandContent } from '@/components/nodes/NodeInstallCard'

export function TokenReveal({
  token,
  installCommand,
  installCommandInsecure,
  uninstallCommand,
  installCommandOpenWrt,
  installCommandOpenWrtInsecure,
  uninstallCommandOpenWrt,
  nodeOs,
  masterUrlConfigured,
  nodeOnline,
}: {
  token: string
  installCommand: string
  installCommandInsecure?: string
  uninstallCommand?: string
  installCommandOpenWrt?: string
  installCommandOpenWrtInsecure?: string
  uninstallCommandOpenWrt?: string
  nodeOs?: string
  masterUrlConfigured?: boolean
  nodeOnline?: boolean
}) {
  return (
    <NodeInstallCommandContent
      token={token}
      installCommand={installCommand}
      installCommandInsecure={installCommandInsecure}
      uninstallCommand={uninstallCommand}
      installCommandOpenWrt={installCommandOpenWrt}
      installCommandOpenWrtInsecure={installCommandOpenWrtInsecure}
      uninstallCommandOpenWrt={uninstallCommandOpenWrt}
      nodeOs={nodeOs}
      masterUrlConfigured={masterUrlConfigured}
      nodeOnline={nodeOnline}
    />
  )
}
