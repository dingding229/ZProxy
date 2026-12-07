import { NodeInstallCommandContent } from '@/components/nodes/NodeInstallCard'

export function TokenReveal({
  token,
  installCommand,
  installCommandInsecure,
  uninstallCommand,
  masterUrlConfigured,
  nodeOnline,
}: {
  token: string
  installCommand: string
  installCommandInsecure?: string
  uninstallCommand?: string
  masterUrlConfigured?: boolean
  nodeOnline?: boolean
}) {
  return (
    <NodeInstallCommandContent
      token={token}
      installCommand={installCommand}
      installCommandInsecure={installCommandInsecure}
      uninstallCommand={uninstallCommand}
      masterUrlConfigured={masterUrlConfigured}
      nodeOnline={nodeOnline}
    />
  )
}
