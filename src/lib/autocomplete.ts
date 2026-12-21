import type { AutocompleteMode, CommandHistoryRecord, TerminalSettings } from '../types';

export interface CliFlagSpec {
  name: string;
  desc: string;
  appendSpace?: boolean;
}

export interface CliSubcommandSpec {
  name: string;
  desc: string;
  flags?: CliFlagSpec[];
  args?: Array<{ name: string; desc: string }>;
}

export interface CliCommandSpec {
  name: string;
  desc: string;
  subcommands?: CliSubcommandSpec[];
  flags?: CliFlagSpec[];
}

export interface AutocompleteItem {
  id: string;
  label: string;
  description: string;
  kind: 'cmd' | 'sub' | 'flag' | 'arg' | 'hist';
  /** Exact suffix delta to inject at cursor so prefix already typed stays intact. */
  insertText: string;
  meta?: string;
}

const KUBE_RESOURCES: Array<{ name: string; desc: string }> = [
  { name: 'pods', desc: 'Kubernetes Pods (po)' },
  { name: 'deployments', desc: 'Deployments (deploy)' },
  { name: 'services', desc: 'Services (svc)' },
  { name: 'nodes', desc: 'Cluster Nodes (no)' },
  { name: 'ingress', desc: 'Ingress routes (ing)' },
  { name: 'configmaps', desc: 'ConfigMaps (cm)' },
  { name: 'secrets', desc: 'Secrets' },
  { name: 'namespaces', desc: 'Namespaces (ns)' },
  { name: 'events', desc: 'Cluster events' },
  { name: 'pvc', desc: 'PersistentVolumeClaims' },
  { name: 'statefulsets', desc: 'StatefulSets (sts)' },
  { name: 'daemonsets', desc: 'DaemonSets (ds)' },
  { name: 'cronjobs', desc: 'CronJobs (cj)' },
  { name: 'all', desc: 'Common workloads & services' },
];

export const CLI_SPECS: CliCommandSpec[] = [
  {
    name: 'git',
    desc: 'Distributed version control',
    subcommands: [
      { name: 'status', desc: 'Show working tree status', flags: [{ name: '-s', desc: 'Short format' }, { name: '--ignored', desc: 'Show ignored files' }] },
      { name: 'diff', desc: 'Show changes between commits/tree', flags: [{ name: '--staged', desc: 'Staged changes' }, { name: '--stat', desc: 'Diffstat summary' }, { name: '--name-only', desc: 'Changed file names only' }] },
      { name: 'log', desc: 'Show commit logs', flags: [{ name: '--oneline', desc: 'One line per commit' }, { name: '--graph', desc: 'ASCII branch graph' }, { name: '-n', desc: 'Limit commit count', appendSpace: true }, { name: '--stat', desc: 'Include diffstat' }] },
      { name: 'add', desc: 'Stage file contents', flags: [{ name: '-A', desc: 'Stage all changes' }, { name: '-p', desc: 'Interactive patch staging' }] },
      { name: 'commit', desc: 'Record changes to repository', flags: [{ name: '-m', desc: 'Commit message', appendSpace: true }, { name: '--amend', desc: 'Amend previous commit' }, { name: '--no-edit', desc: 'Keep commit message' }, { name: '-a', desc: 'Stage tracked modified files' }] },
      { name: 'checkout', desc: 'Switch branches or restore files', flags: [{ name: '-b', desc: 'Create and switch branch', appendSpace: true }] },
      { name: 'switch', desc: 'Switch branches', flags: [{ name: '-c', desc: 'Create new branch', appendSpace: true }] },
      { name: 'branch', desc: 'List, create, or delete branches', flags: [{ name: '-a', desc: 'All local + remote branches' }, { name: '-d', desc: 'Delete merged branch', appendSpace: true }, { name: '-D', desc: 'Force delete branch', appendSpace: true }, { name: '-vv', desc: 'Verbose tracking info' }] },
      { name: 'pull', desc: 'Fetch and integrate remote branch', flags: [{ name: '--rebase', desc: 'Rebase onto upstream' }, { name: '--ff-only', desc: 'Fast-forward only' }] },
      { name: 'push', desc: 'Update remote refs', flags: [{ name: '-u', desc: 'Set upstream tracking', appendSpace: true }, { name: '--force-with-lease', desc: 'Safe force push' }, { name: '--tags', desc: 'Push all tags' }] },
      { name: 'fetch', desc: 'Download objects and refs', flags: [{ name: '--all', desc: 'Fetch all remotes' }, { name: '--prune', desc: 'Prune deleted remote branches' }] },
      { name: 'merge', desc: 'Join two development histories', flags: [{ name: '--no-ff', desc: 'Create merge commit' }, { name: '--abort', desc: 'Abort conflicted merge' }] },
      { name: 'rebase', desc: 'Reapply commits on another base', flags: [{ name: '-i', desc: 'Interactive rebase', appendSpace: true }, { name: '--continue', desc: 'Continue after resolving' }, { name: '--abort', desc: 'Abort rebase' }] },
      { name: 'stash', desc: 'Stash uncommitted changes', args: [{ name: 'push', desc: 'Save local changes' }, { name: 'pop', desc: 'Apply and remove top stash' }, { name: 'list', desc: 'List stashes' }, { name: 'apply', desc: 'Apply without dropping' }, { name: 'drop', desc: 'Drop a stash entry' }] },
      { name: 'reset', desc: 'Reset HEAD to specified state', flags: [{ name: '--soft', desc: 'Keep index and worktree' }, { name: '--hard', desc: 'Reset index and worktree' }] },
      { name: 'cherry-pick', desc: 'Apply changes from existing commits', flags: [{ name: '--abort', desc: 'Abort cherry-pick' }, { name: '--continue', desc: 'Continue cherry-pick' }] },
      { name: 'worktree', desc: 'Manage linked working trees', args: [{ name: 'list', desc: 'List worktrees' }, { name: 'add', desc: 'Create new worktree' }, { name: 'remove', desc: 'Remove worktree' }, { name: 'prune', desc: 'Prune stale metadata' }] },
      { name: 'remote', desc: 'Manage tracked repositories', args: [{ name: '-v', desc: 'Show remote URLs' }, { name: 'add', desc: 'Add remote' }, { name: 'set-url', desc: 'Change remote URL' }] },
      { name: 'tag', desc: 'Create, list, or delete tags', flags: [{ name: '-l', desc: 'List tags' }, { name: '-a', desc: 'Annotated tag', appendSpace: true }] },
      { name: 'reflog', desc: 'Manage reflog history' },
      { name: 'clone', desc: 'Clone a repository', flags: [{ name: '--depth', desc: 'Shallow clone depth', appendSpace: true }] },
    ],
  },
  {
    name: 'docker',
    desc: 'Container runtime CLI',
    subcommands: [
      { name: 'ps', desc: 'List containers', flags: [{ name: '-a', desc: 'Show all containers' }, { name: '--format', desc: 'Custom table format', appendSpace: true }, { name: '-q', desc: 'Only container IDs' }] },
      { name: 'logs', desc: 'Fetch container logs', flags: [{ name: '-f', desc: 'Follow log output' }, { name: '--tail', desc: 'Lines from end', appendSpace: true }, { name: '-t', desc: 'Show timestamps' }, { name: '--since', desc: 'Logs since time', appendSpace: true }] },
      { name: 'exec', desc: 'Run command in running container', flags: [{ name: '-it', desc: 'Interactive TTY', appendSpace: true }, { name: '-u', desc: 'Username or UID', appendSpace: true }] },
      { name: 'compose', desc: 'Docker Compose v2', args: [{ name: 'up -d', desc: 'Start stack detached' }, { name: 'down', desc: 'Stop and remove stack' }, { name: 'ps', desc: 'List stack services' }, { name: 'logs -f', desc: 'Follow service logs' }, { name: 'restart', desc: 'Restart services' }, { name: 'build', desc: 'Build service images' }, { name: 'pull', desc: 'Pull service images' }] },
      { name: 'images', desc: 'List local images', flags: [{ name: '-a', desc: 'Show all images' }] },
      { name: 'run', desc: 'Create and run container', flags: [{ name: '--rm', desc: 'Remove on exit' }, { name: '-it', desc: 'Interactive TTY' }, { name: '-d', desc: 'Detached mode' }, { name: '-p', desc: 'Publish port', appendSpace: true }, { name: '-v', desc: 'Bind mount volume', appendSpace: true }, { name: '--name', desc: 'Container name', appendSpace: true }] },
      { name: 'build', desc: 'Build image from Dockerfile', flags: [{ name: '-t', desc: 'Tag name', appendSpace: true }, { name: '-f', desc: 'Dockerfile path', appendSpace: true }, { name: '--no-cache', desc: 'Disable build cache' }] },
      { name: 'restart', desc: 'Restart container(s)' },
      { name: 'stop', desc: 'Stop running container(s)' },
      { name: 'start', desc: 'Start stopped container(s)' },
      { name: 'rm', desc: 'Remove container(s)', flags: [{ name: '-f', desc: 'Force remove running container' }] },
      { name: 'rmi', desc: 'Remove image(s)', flags: [{ name: '-f', desc: 'Force remove' }] },
      { name: 'inspect', desc: 'Low-level JSON info' },
      { name: 'stats', desc: 'Live container CPU/mem stream', flags: [{ name: '--no-stream', desc: 'Single snapshot' }] },
      { name: 'system', desc: 'Manage Docker system', args: [{ name: 'df', desc: 'Disk usage' }, { name: 'prune', desc: 'Remove unused data' }] },
      { name: 'network', desc: 'Manage networks', args: [{ name: 'ls', desc: 'List networks' }, { name: 'inspect', desc: 'Inspect network' }] },
      { name: 'volume', desc: 'Manage volumes', args: [{ name: 'ls', desc: 'List volumes' }, { name: 'prune', desc: 'Remove unused volumes' }] },
      { name: 'pull', desc: 'Pull image from registry' },
      { name: 'push', desc: 'Push image to registry' },
    ],
  },
  {
    name: 'kubectl',
    desc: 'Kubernetes cluster control',
    subcommands: [
      { name: 'get', desc: 'Display resources', args: KUBE_RESOURCES, flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }, { name: '-A', desc: 'All namespaces' }, { name: '-o wide', desc: 'Wide output' }, { name: '-o yaml', desc: 'YAML output' }, { name: '-w', desc: 'Watch updates' }, { name: '-l', desc: 'Label selector', appendSpace: true }] },
      { name: 'describe', desc: 'Detailed resource status', args: KUBE_RESOURCES, flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'logs', desc: 'Print pod container logs', flags: [{ name: '-f', desc: 'Stream logs' }, { name: '--tail', desc: 'Recent lines', appendSpace: true }, { name: '-n', desc: 'Namespace', appendSpace: true }, { name: '-c', desc: 'Container name', appendSpace: true }, { name: '--previous', desc: 'Previous crashed container' }] },
      { name: 'exec', desc: 'Execute command in pod', flags: [{ name: '-it', desc: 'Interactive TTY', appendSpace: true }, { name: '-n', desc: 'Namespace', appendSpace: true }, { name: '-c', desc: 'Container name', appendSpace: true }] },
      { name: 'apply', desc: 'Apply manifest file', flags: [{ name: '-f', desc: 'Manifest file/dir', appendSpace: true }, { name: '-n', desc: 'Namespace', appendSpace: true }, { name: '--dry-run=client', desc: 'Client dry run' }] },
      { name: 'delete', desc: 'Delete resources', args: KUBE_RESOURCES, flags: [{ name: '-f', desc: 'Manifest file', appendSpace: true }, { name: '-n', desc: 'Namespace', appendSpace: true }, { name: '--force', desc: 'Force delete' }] },
      { name: 'rollout', desc: 'Manage deployment rollouts', args: [{ name: 'status', desc: 'Watch rollout status' }, { name: 'restart', desc: 'Rolling restart' }, { name: 'undo', desc: 'Rollback revision' }, { name: 'history', desc: 'View rollout history' }], flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'port-forward', desc: 'Forward local port to pod/svc', flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'top', desc: 'Show CPU/Memory usage', args: [{ name: 'pods', desc: 'Pod metrics' }, { name: 'nodes', desc: 'Node metrics' }], flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }, { name: '-A', desc: 'All namespaces' }] },
      { name: 'scale', desc: 'Scale replicas', flags: [{ name: '--replicas=', desc: 'Target replica count' }, { name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'config', desc: 'Modify kubeconfig contexts', args: [{ name: 'get-contexts', desc: 'List contexts' }, { name: 'use-context', desc: 'Switch context' }, { name: 'current-context', desc: 'Show current context' }] },
      { name: 'edit', desc: 'Edit resource in editor', args: KUBE_RESOURCES, flags: [{ name: '-n', desc: 'Namespace', appendSpace: true }] },
    ],
  },
  {
    name: 'systemctl',
    desc: 'Control systemd services',
    subcommands: [
      { name: 'status', desc: 'Show unit runtime status', flags: [{ name: '--no-pager', desc: 'No pager' }, { name: '-l', desc: 'Full lines' }] },
      { name: 'restart', desc: 'Restart unit' },
      { name: 'start', desc: 'Start unit' },
      { name: 'stop', desc: 'Stop unit' },
      { name: 'reload', desc: 'Reload unit config' },
      { name: 'enable', desc: 'Enable on boot', flags: [{ name: '--now', desc: 'Also start now' }] },
      { name: 'disable', desc: 'Disable on boot' },
      { name: 'daemon-reload', desc: 'Reload systemd manager config' },
      { name: 'list-units', desc: 'List loaded units', flags: [{ name: '--type=service', desc: 'Only services' }, { name: '--failed', desc: 'Failed units' }] },
      { name: 'is-active', desc: 'Check if unit is active' },
    ],
    flags: [{ name: '--user', desc: 'User service manager' }],
  },
  {
    name: 'journalctl',
    desc: 'Query systemd journal logs',
    flags: [
      { name: '-u', desc: 'Filter by service unit', appendSpace: true },
      { name: '-f', desc: 'Follow new log entries' },
      { name: '-n', desc: 'Show last N lines', appendSpace: true },
      { name: '-xe', desc: 'Jump to end with explanations' },
      { name: '--since', desc: 'Start time (e.g. "1 hour ago")', appendSpace: true },
      { name: '-p err', desc: 'Priority error and above' },
      { name: '--no-pager', desc: 'Print directly without less' },
      { name: '-b', desc: 'Current boot logs' },
      { name: '--disk-usage', desc: 'Show journal disk usage' },
    ],
  },
  {
    name: 'curl',
    desc: 'Transfer HTTP/HTTPS data',
    flags: [
      { name: '-I', desc: 'Fetch response headers only' },
      { name: '-i', desc: 'Include response headers' },
      { name: '-v', desc: 'Verbose request/TLS trace' },
      { name: '-s', desc: 'Silent mode' },
      { name: '-sS', desc: 'Silent but show errors' },
      { name: '-L', desc: 'Follow redirects' },
      { name: '-X', desc: 'HTTP method (GET/POST/PUT)', appendSpace: true },
      { name: '-H', desc: 'Add request header', appendSpace: true },
      { name: '-d', desc: 'Request body data', appendSpace: true },
      { name: '-o', desc: 'Write output to file', appendSpace: true },
      { name: '-k', desc: 'Allow insecure TLS cert' },
      { name: '--max-time', desc: 'Max request seconds', appendSpace: true },
    ],
  },
  {
    name: 'rsync',
    desc: 'Fast incremental file sync',
    flags: [
      { name: '-avz', desc: 'Archive + verbose + compress' },
      { name: '--progress', desc: 'Show transfer progress' },
      { name: '--delete', desc: 'Delete extraneous dest files' },
      { name: '--dry-run', desc: 'Simulate without writing' },
      { name: '--exclude', desc: 'Exclude pattern', appendSpace: true },
      { name: '-e', desc: 'Remote shell (e.g. "ssh -p 2222")', appendSpace: true },
    ],
  },
  {
    name: 'tar',
    desc: 'Archive utility',
    flags: [
      { name: '-czvf', desc: 'Create gzip archive', appendSpace: true },
      { name: '-xzvf', desc: 'Extract gzip archive', appendSpace: true },
      { name: '-tzvf', desc: 'List gzip archive contents', appendSpace: true },
      { name: '-xvf', desc: 'Auto-detect & extract archive', appendSpace: true },
      { name: '-C', desc: 'Change target directory', appendSpace: true },
    ],
  },
  {
    name: 'find',
    desc: 'Search files in directory hierarchy',
    flags: [
      { name: '-name', desc: 'Match filename glob', appendSpace: true },
      { name: '-iname', desc: 'Case-insensitive filename', appendSpace: true },
      { name: '-type f', desc: 'Regular files only' },
      { name: '-type d', desc: 'Directories only' },
      { name: '-maxdepth', desc: 'Max traversal depth', appendSpace: true },
      { name: '-size', desc: 'File size (e.g. +100M)', appendSpace: true },
      { name: '-mtime', desc: 'Modified days ago (e.g. -7)', appendSpace: true },
      { name: '-exec', desc: 'Execute command on match', appendSpace: true },
    ],
  },
  {
    name: 'grep',
    desc: 'Search text patterns',
    flags: [
      { name: '-rn', desc: 'Recursive + line numbers', appendSpace: true },
      { name: '-i', desc: 'Case-insensitive' },
      { name: '-E', desc: 'Extended regex' },
      { name: '-v', desc: 'Invert match' },
      { name: '-C', desc: 'Context lines around match', appendSpace: true },
      { name: '-l', desc: 'Matching filenames only' },
      { name: '--color=auto', desc: 'Highlight matches' },
    ],
  },
  {
    name: 'rg',
    desc: 'Ripgrep fast code search',
    flags: [
      { name: '-i', desc: 'Case-insensitive' },
      { name: '-n', desc: 'Show line numbers' },
      { name: '-l', desc: 'Files with matches only' },
      { name: '-g', desc: 'Glob filter', appendSpace: true },
      { name: '-t', desc: 'File type filter', appendSpace: true },
      { name: '-C', desc: 'Context lines', appendSpace: true },
      { name: '--hidden', desc: 'Include dotfiles' },
    ],
  },
  {
    name: 'tail',
    desc: 'Output last part of files',
    flags: [
      { name: '-f', desc: 'Follow appended lines' },
      { name: '-n', desc: 'Number of lines', appendSpace: true },
      { name: '-F', desc: 'Follow across log rotation' },
    ],
  },
  {
    name: 'ps',
    desc: 'Report process snapshot',
    flags: [
      { name: 'aux', desc: 'All processes (BSD format)' },
      { name: '-ef', desc: 'Full-format all processes' },
      { name: '--sort=-%mem', desc: 'Sort by memory desc' },
      { name: '--sort=-%cpu', desc: 'Sort by CPU desc' },
    ],
  },
  {
    name: 'ss',
    desc: 'Socket statistics (modern netstat)',
    flags: [
      { name: '-tulpn', desc: 'Listening TCP/UDP + PIDs' },
      { name: '-antp', desc: 'All TCP sockets + PIDs' },
      { name: '-s', desc: 'Socket summary' },
    ],
  },
  {
    name: 'lsof',
    desc: 'List open files and sockets',
    flags: [
      { name: '-i', desc: 'Network connections (e.g. -i :8080)', appendSpace: true },
      { name: '-nP', desc: 'No DNS/port name lookup' },
      { name: '-p', desc: 'Filter by PID', appendSpace: true },
    ],
  },
  {
    name: 'nginx',
    desc: 'Nginx web server control',
    flags: [
      { name: '-t', desc: 'Test configuration syntax' },
      { name: '-T', desc: 'Test and dump full config' },
      { name: '-s reload', desc: 'Gracefully reload config' },
      { name: '-s stop', desc: 'Fast shutdown' },
      { name: '-V', desc: 'Version and configure options' },
    ],
  },
  {
    name: 'pm2',
    desc: 'Node.js process manager',
    subcommands: [
      { name: 'list', desc: 'List managed processes' },
      { name: 'logs', desc: 'Stream process logs', flags: [{ name: '--lines', desc: 'History lines', appendSpace: true }] },
      { name: 'restart', desc: 'Restart app' },
      { name: 'reload', desc: 'Zero-downtime reload' },
      { name: 'stop', desc: 'Stop app' },
      { name: 'delete', desc: 'Delete app from list' },
      { name: 'monit', desc: 'Live resource monitor' },
      { name: 'save', desc: 'Save process list' },
    ],
  },
  {
    name: 'ssh',
    desc: 'OpenSSH remote login client',
    flags: [
      { name: '-p', desc: 'Port number', appendSpace: true },
      { name: '-i', desc: 'Identity key file', appendSpace: true },
      { name: '-L', desc: 'Local port forward', appendSpace: true },
      { name: '-R', desc: 'Remote port forward', appendSpace: true },
      { name: '-D', desc: 'Dynamic SOCKS5 proxy', appendSpace: true },
      { name: '-J', desc: 'Jump host (ProxyJump)', appendSpace: true },
      { name: '-N', desc: 'No remote shell (tunnel only)' },
      { name: '-v', desc: 'Verbose debug output' },
    ],
  },
  {
    name: 'scp',
    desc: 'Secure copy over SSH',
    flags: [
      { name: '-r', desc: 'Recursive copy directory' },
      { name: '-P', desc: 'SSH port', appendSpace: true },
      { name: '-i', desc: 'Identity key file', appendSpace: true },
      { name: '-C', desc: 'Enable compression' },
    ],
  },
  {
    name: 'df',
    desc: 'Disk space usage',
    flags: [{ name: '-h', desc: 'Human-readable sizes' }, { name: '-T', desc: 'Show filesystem type' }, { name: '-i', desc: 'Inode usage' }],
  },
  {
    name: 'du',
    desc: 'Directory space usage',
    flags: [{ name: '-sh', desc: 'Summary human-readable', appendSpace: true }, { name: '-h --max-depth=1', desc: 'Top-level folder sizes' }],
  },
  {
    name: 'free',
    desc: 'Display free and used memory',
    flags: [{ name: '-h', desc: 'Human-readable units' }, { name: '-m', desc: 'Megabytes' }],
  },
  {
    name: 'chmod',
    desc: 'Change file mode bits',
    flags: [{ name: '-R', desc: 'Recursive' }, { name: '+x', desc: 'Add execute bit', appendSpace: true }, { name: '600', desc: 'Owner read/write only', appendSpace: true }, { name: '755', desc: 'Owner rwx, others rx', appendSpace: true }],
  },
  {
    name: 'chown',
    desc: 'Change file owner and group',
    flags: [{ name: '-R', desc: 'Recursive', appendSpace: true }],
  },
  {
    name: 'cargo',
    desc: 'Rust package manager & build tool',
    subcommands: [
      { name: 'build', desc: 'Compile package', flags: [{ name: '--release', desc: 'Optimized release build' }, { name: '-p', desc: 'Package name', appendSpace: true }] },
      { name: 'test', desc: 'Run unit/integration tests', flags: [{ name: '--lib', desc: 'Library tests only' }, { name: '-p', desc: 'Package name', appendSpace: true }, { name: '-- --nocapture', desc: 'Show test stdout' }] },
      { name: 'check', desc: 'Fast type-check without codegen', flags: [{ name: '--workspace', desc: 'Check all workspace crates' }, { name: '-p', desc: 'Package name', appendSpace: true }] },
      { name: 'run', desc: 'Build and run binary', flags: [{ name: '--release', desc: 'Run release binary' }] },
      { name: 'clippy', desc: 'Run Rust linter' },
      { name: 'fmt', desc: 'Format Rust source code' },
    ],
  },
  {
    name: 'npm',
    desc: 'Node package manager',
    subcommands: [
      { name: 'run', desc: 'Run package.json script', args: [{ name: 'dev', desc: 'Start dev server' }, { name: 'build', desc: 'Production build' }, { name: 'test', desc: 'Run tests' }, { name: 'lint', desc: 'Run linter' }] },
      { name: 'install', desc: 'Install dependencies', flags: [{ name: '-D', desc: 'Save as devDependency', appendSpace: true }] },
      { name: 'ci', desc: 'Clean install from lockfile' },
      { name: 'test', desc: 'Run test suite' },
      { name: 'outdated', desc: 'Check outdated packages' },
    ],
  },
  {
    name: 'pnpm',
    desc: 'Fast disk-efficient package manager',
    subcommands: [
      { name: 'install', desc: 'Install dependencies' },
      { name: 'dev', desc: 'Run dev script' },
      { name: 'build', desc: 'Run build script' },
      { name: 'test', desc: 'Run tests' },
      { name: 'add', desc: 'Add package', flags: [{ name: '-D', desc: 'Dev dependency', appendSpace: true }] },
    ],
  },
  {
    name: 'helm',
    desc: 'Kubernetes package manager',
    subcommands: [
      { name: 'list', desc: 'List releases', flags: [{ name: '-A', desc: 'All namespaces' }, { name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'upgrade', desc: 'Upgrade release', flags: [{ name: '--install', desc: 'Install if missing' }, { name: '-f', desc: 'Values YAML', appendSpace: true }, { name: '-n', desc: 'Namespace', appendSpace: true }] },
      { name: 'status', desc: 'Release status' },
      { name: 'rollback', desc: 'Rollback release revision' },
      { name: 'uninstall', desc: 'Remove release' },
    ],
  },
  {
    name: 'terraform',
    desc: 'Infrastructure as code CLI',
    subcommands: [
      { name: 'init', desc: 'Initialize working directory' },
      { name: 'plan', desc: 'Preview execution plan', flags: [{ name: '-out=', desc: 'Save plan file' }] },
      { name: 'apply', desc: 'Apply infrastructure changes', flags: [{ name: '-auto-approve', desc: 'Skip prompt' }] },
      { name: 'destroy', desc: 'Destroy managed infrastructure' },
      { name: 'state', desc: 'Inspect/modify state', args: [{ name: 'list', desc: 'List state resources' }, { name: 'show', desc: 'Show resource state' }] },
      { name: 'output', desc: 'Show output values' },
    ],
  },
  {
    name: 'redis-cli',
    desc: 'Redis command-line client',
    flags: [
      { name: '-h', desc: 'Server hostname', appendSpace: true },
      { name: '-p', desc: 'Server port', appendSpace: true },
      { name: '-a', desc: 'Auth password', appendSpace: true },
      { name: '-n', desc: 'Database index', appendSpace: true },
      { name: '--scan --pattern', desc: 'Scan keys safely', appendSpace: true },
      { name: 'info', desc: 'Server metrics & stats' },
      { name: 'monitor', desc: 'Stream live commands' },
    ],
  },
  {
    name: 'mysql',
    desc: 'MySQL / MariaDB CLI client',
    flags: [
      { name: '-h', desc: 'Host address', appendSpace: true },
      { name: '-P', desc: 'Port number', appendSpace: true },
      { name: '-u', desc: 'Username', appendSpace: true },
      { name: '-p', desc: 'Prompt for password' },
      { name: '-D', desc: 'Default database', appendSpace: true },
      { name: '-e', desc: 'Execute SQL statement', appendSpace: true },
    ],
  },
  {
    name: 'psql',
    desc: 'PostgreSQL interactive client',
    flags: [
      { name: '-h', desc: 'Host address', appendSpace: true },
      { name: '-p', desc: 'Port number', appendSpace: true },
      { name: '-U', desc: 'Username', appendSpace: true },
      { name: '-d', desc: 'Database name', appendSpace: true },
      { name: '-c', desc: 'Run single SQL command', appendSpace: true },
    ],
  },
  {
    name: 'tmux',
    desc: 'Terminal multiplexer',
    subcommands: [
      { name: 'ls', desc: 'List sessions' },
      { name: 'attach', desc: 'Attach to session', flags: [{ name: '-t', desc: 'Target session', appendSpace: true }] },
      { name: 'new', desc: 'Create new session', flags: [{ name: '-s', desc: 'Session name', appendSpace: true }] },
      { name: 'kill-session', desc: 'Destroy session', flags: [{ name: '-t', desc: 'Target session', appendSpace: true }] },
    ],
  },
  {
    name: 'mvn',
    desc: 'Apache Maven build tool',
    subcommands: [
      { name: 'clean', desc: 'Clean target directory' },
      { name: 'compile', desc: 'Compile source code' },
      { name: 'test', desc: 'Run unit tests' },
      { name: 'package', desc: 'Build JAR/WAR package' },
      { name: 'install', desc: 'Install to local ~/.m2 repo' },
    ],
    flags: [
      { name: '-pl', desc: 'Build specified modules', appendSpace: true },
      { name: '-am', desc: 'Also build reactor dependencies' },
      { name: '-DskipTests', desc: 'Skip running tests' },
      { name: '-Dtest=', desc: 'Run specific test class/method' },
    ],
  },
  {
    name: 'go',
    desc: 'Go toolchain',
    subcommands: [
      { name: 'build', desc: 'Compile packages' },
      { name: 'test', desc: 'Run Go tests', flags: [{ name: './...', desc: 'All packages' }, { name: '-v', desc: 'Verbose output' }, { name: '-run', desc: 'Filter test regex', appendSpace: true }] },
      { name: 'run', desc: 'Compile and run program' },
      { name: 'mod', desc: 'Module maintenance', args: [{ name: 'tidy', desc: 'Add/prune dependencies' }, { name: 'download', desc: 'Download modules' }] },
    ],
  },
  {
    name: 'python3',
    desc: 'Python 3 interpreter',
    flags: [
      { name: '-m', desc: 'Run library module as script', appendSpace: true },
      { name: '-c', desc: 'Execute inline Python string', appendSpace: true },
      { name: '-m http.server', desc: 'Quick static HTTP server', appendSpace: true },
      { name: '-m venv', desc: 'Create virtual environment', appendSpace: true },
    ],
  },
  {
    name: 'crontab',
    desc: 'Manage user cron jobs',
    flags: [{ name: '-l', desc: 'List current cron jobs' }, { name: '-e', desc: 'Edit crontab' }],
  },
  {
    name: 'dig',
    desc: 'DNS lookup utility',
    flags: [{ name: '+short', desc: 'Concise answer only' }, { name: '+trace', desc: 'Trace DNS delegation' }],
  },
];

const SPEC_MAP = new Map<string, CliCommandSpec>(CLI_SPECS.map((s) => [s.name, s]));

const PASSWORD_PROMPT_RE =
  /(password|passphrase|pin|otp|verification code|token|yes\/no|continue connecting)\s*[:?]\s*$/i;

/**
 * Conservative fallback extractor for terminals without OSC 133;B prompt anchor.
 * Strips common shell prompts (`[root@gw ~]# `, `user@host:~$ `, `➜  ~ `, `❯ `, `$ `, `# `)
 * and returns null if the line looks like a password/confirmation prompt.
 */
export function extractTypedCommandFromLine(
  lineBeforeCursor: string,
  oscPromptCol: number | null,
): string | null {
  if (PASSWORD_PROMPT_RE.test(lineBeforeCursor)) {
    return null;
  }
  if (oscPromptCol !== null && oscPromptCol >= 0 && oscPromptCol <= lineBeforeCursor.length) {
    const typed = lineBeforeCursor.slice(oscPromptCol);
    return typed;
  }
  // Common interactive shell prompt patterns (must end with prompt sigil + space)
  const patterns: RegExp[] = [
    /^\[[^\]]+@[^\]]+\][#$%]\s+(.*)$/, // [root@gateway ~]# cmd
    /^[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+:[^#$%]*[#$%]\s+(.*)$/, // ubuntu@ip-10-0-0-1:~$ cmd
    /^(?:➜|❯|λ|▶)\s+\S+(?:\s+\([^)]+\))?\s+(.*)$/, // oh-my-zsh / starship `➜  ~ cmd`
    /^(?:➜|❯|λ|▶)\s+(.*)$/, // minimal `❯ cmd`
    /^[^#$%\n]{0,48}[#$%]\s+(.*)$/, // generic `~ % cmd` or `bash-5.1$ cmd`
  ];
  for (const re of patterns) {
    const m = re.exec(lineBeforeCursor);
    if (m) {
      return m[1];
    }
  }
  return null;
}

function tokenizeLine(input: string): {
  tokens: string[];
  trailingSpace: boolean;
  currentToken: string;
} {
  const trailingSpace = /\s$/.test(input);
  const tokens: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) {
    tokens.push(cur);
  }
  const currentToken = trailingSpace ? '' : (tokens[tokens.length - 1] ?? '');
  return { tokens, trailingSpace, currentToken };
}

export interface AutocompleteOptions {
  currentCwd?: string | null;
}

function rankHistoryCandidates(
  history: CommandHistoryRecord[],
  currentCwd: string | null | undefined,
  includeFailed: boolean,
): CommandHistoryRecord[] {
  const deduped: Array<{ rec: CommandHistoryRecord; tier: number; order: number }> = [];
  const seen = new Set<string>();
  const normCwd = currentCwd?.trim() || null;

  for (let idx = 0; idx < history.length; idx += 1) {
    const rec = history[idx];
    const cmd = rec.command.trim();
    if (!cmd || seen.has(cmd)) continue;
    seen.add(cmd);
    const failed = rec.exitCode !== null && rec.exitCode !== 0;
    if (failed && !includeFailed) continue;
    const sameCwd = Boolean(normCwd && rec.cwd && rec.cwd.trim() === normCwd);
    const tier =
      rec.exitCode === 0
        ? sameCwd
          ? 0
          : 1
        : rec.exitCode === null
          ? sameCwd
            ? 2
            : 3
          : 4;
    deduped.push({ rec, tier, order: idx });
  }

  deduped.sort((a, b) => a.tier - b.tier || a.order - b.order);
  return deduped.map((entry) => entry.rec);
}

export function computeAutocompleteItems(
  rawTyped: string,
  history: CommandHistoryRecord[],
  manualTrigger = false,
  maxItems = 8,
  options?: AutocompleteOptions,
): AutocompleteItem[] {
  const rankedHistory = rankHistoryCandidates(history, options?.currentCwd, manualTrigger);
  const typed = rawTyped.replace(/^\s+/, '');
  if (!typed) {
    if (!manualTrigger) return [];
    // Manual Ctrl+Space on empty line shows recent unique history commands for this host
    const out: AutocompleteItem[] = [];
    for (const h of rankedHistory) {
      const cmd = h.command.trim();
      if (!cmd) continue;
      out.push({
        id: `hist:${cmd}`,
        label: cmd,
        description: h.cwd ? `History · ${h.cwd}` : 'Recent command',
        kind: 'hist',
        insertText: cmd,
        meta: h.exitCode !== null ? `exit ${h.exitCode}` : undefined,
      });
      if (out.length >= maxItems) break;
    }
    return out;
  }

  // Handle simple piped commands cleanly by completing the last pipeline segment
  const pipeIdx = typed.lastIndexOf('|');
  const activeSeg = pipeIdx >= 0 ? typed.slice(pipeIdx + 1).replace(/^\s+/, '') : typed;
  if (!activeSeg && !manualTrigger) return [];

  const { tokens, trailingSpace, currentToken } = tokenizeLine(activeSeg);
  const results: AutocompleteItem[] = [];
  const seenLabels = new Set<string>();

  const pushItem = (item: AutocompleteItem) => {
    if (!item.insertText && !manualTrigger) return;
    const dedupKey = `${item.kind}:${item.label}`;
    if (seenLabels.has(dedupKey)) return;
    seenLabels.add(dedupKey);
    results.push(item);
  };

  // 1. Exact prefix matches from host-scoped Command History (same-cwd & exit 0 prioritized; failed skipped on auto-popup)
  if (typed.length >= 2) {
    const lowerTyped = typed.toLowerCase();
    let histAdded = 0;
    for (const h of rankedHistory) {
      const cmd = h.command.trim();
      if (!cmd || cmd.length <= typed.length) continue;
      if (cmd.toLowerCase().startsWith(lowerTyped)) {
        const delta = cmd.slice(typed.length);
        if (delta) {
          pushItem({
            id: `hist:${cmd}`,
            label: cmd,
            description: h.cwd ? `History · ${h.cwd}` : 'Command history',
            kind: 'hist',
            insertText: delta,
            meta: h.exitCode !== null ? `exit ${h.exitCode}` : undefined,
          });
          histAdded += 1;
          if (histAdded >= 3) break;
        }
      }
    }
  }

  // 2. Built-in CLI spec completion
  if (tokens.length === 0 || (tokens.length === 1 && !trailingSpace)) {
    const prefix = currentToken.toLowerCase();
    if (prefix.length >= 1 || manualTrigger) {
      for (const spec of CLI_SPECS) {
        if (spec.name.startsWith(prefix) && spec.name !== prefix) {
          pushItem({
            id: `cmd:${spec.name}`,
            label: spec.name,
            description: spec.desc,
            kind: 'cmd',
            insertText: `${spec.name.slice(currentToken.length)} `,
          });
        }
      }
    }
  } else {
    const cmdName = tokens[0];
    const spec = SPEC_MAP.get(cmdName);
    if (spec) {
      const argTokens = trailingSpace ? tokens.slice(1) : tokens.slice(1, -1);
      const subToken = argTokens.find((tok) => !tok.startsWith('-'));
      const matchedSub =
        subToken && spec.subcommands
          ? spec.subcommands.find((s) => s.name === subToken)
          : undefined;
      const curLower = currentToken.toLowerCase();

      // Subcommands when none selected yet and not typing a flag
      if (spec.subcommands && !matchedSub && !currentToken.startsWith('-')) {
        for (const sub of spec.subcommands) {
          if (sub.name.startsWith(curLower) && sub.name !== curLower) {
            pushItem({
              id: `sub:${cmdName}:${sub.name}`,
              label: sub.name,
              description: sub.desc,
              kind: 'sub',
              insertText: `${sub.name.slice(currentToken.length)} `,
            });
          }
        }
      }

      // Resource / arg presets for matched subcommand (e.g. `kubectl get pods`)
      if (matchedSub?.args && !currentToken.startsWith('-')) {
        for (const arg of matchedSub.args) {
          if (arg.name.toLowerCase().startsWith(curLower) && arg.name.toLowerCase() !== curLower) {
            pushItem({
              id: `arg:${cmdName}:${matchedSub.name}:${arg.name}`,
              label: arg.name,
              description: arg.desc,
              kind: 'arg',
              insertText: `${arg.name.slice(currentToken.length)} `,
            });
          }
        }
      }

      // Flags (subcommand flags + top-level flags)
      const allFlags: CliFlagSpec[] = [
        ...(matchedSub?.flags ?? []),
        ...(spec.flags ?? []),
      ];
      const alreadyUsed = new Set(argTokens);
      if (allFlags.length > 0 && (currentToken.startsWith('-') || trailingSpace || !spec.subcommands || Boolean(matchedSub))) {
        for (const fl of allFlags) {
          if (alreadyUsed.has(fl.name)) continue;
          if (fl.name.toLowerCase().startsWith(curLower) && fl.name.toLowerCase() !== curLower) {
            const suffix = fl.appendSpace ? ' ' : '';
            pushItem({
              id: `flag:${cmdName}:${fl.name}`,
              label: fl.name,
              description: fl.desc,
              kind: 'flag',
              insertText: `${fl.name.slice(currentToken.length)}${suffix}`,
            });
          }
        }
      }
    }
  }

  return results.slice(0, maxItems);
}

export interface GhostSuggestion {
  /** Exact suffix to render after cursor and inject when accepted via ArrowRight / Alt+ArrowRight. */
  insertText: string;
  /** Full completed command (for history) or token label (for CLI spec). */
  fullText: string;
  kind: 'hist' | 'cmd' | 'sub' | 'flag' | 'arg';
}

/**
 * Resolve effective completion mode while migrating legacy `autocompleteEnabled` cleanly:
 * - explicit `autocompleteMode` (`'ghost' | 'manual' | 'off'`) takes precedence
 * - otherwise `autocompleteEnabled === false` -> `'off'`, default -> `'ghost'`
 */
export function resolveAutocompleteMode(
  terminal?: Pick<TerminalSettings, 'autocompleteEnabled' | 'autocompleteMode'> | null,
): AutocompleteMode {
  const raw = terminal?.autocompleteMode;
  if (raw === 'ghost' || raw === 'manual' || raw === 'off') {
    return raw;
  }
  return terminal?.autocompleteEnabled === false ? 'off' : 'ghost';
}

/**
 * Compute a single non-intrusive inline ghost suggestion (Fish / zsh-autosuggestions style).
 * - Requires at least 2 typed characters to avoid 1-char jitter.
 * - Never suggests failed (`exitCode !== 0`) or multiline commands.
 * - Prioritizes exact case-sensitive `exit 0` same-`cwd` host-scoped history.
 * - Falls back to built-in CLI specs ONLY when mid-token (`>= 2` chars, no trailing space),
 *   never inventing arbitrary flags/args on trailing space (so `cd ` stays quiet and yields to `Tab`).
 */
export function computeGhostSuggestion(
  rawTyped: string,
  history: CommandHistoryRecord[],
  options?: AutocompleteOptions,
): GhostSuggestion | null {
  const typed = rawTyped.replace(/^\s+/, '');
  if (typed.length < 2) return null;

  const rankedHistory = rankHistoryCandidates(history, options?.currentCwd, false);

  // 1a. Exact case-sensitive prefix match from host-scoped non-failed history
  for (const h of rankedHistory) {
    const cmd = h.command.trim();
    if (!cmd || cmd.length <= typed.length || cmd.includes('\n') || cmd.includes('\r')) continue;
    if (cmd.startsWith(typed)) {
      const insertText = cmd.slice(typed.length);
      if (insertText) {
        return { insertText, fullText: cmd, kind: 'hist' };
      }
    }
  }

  // 1b. Case-insensitive prefix match fallback
  const lowerTyped = typed.toLowerCase();
  for (const h of rankedHistory) {
    const cmd = h.command.trim();
    if (!cmd || cmd.length <= typed.length || cmd.includes('\n') || cmd.includes('\r')) continue;
    if (cmd.toLowerCase().startsWith(lowerTyped)) {
      const insertText = cmd.slice(typed.length);
      if (insertText) {
        return { insertText, fullText: cmd, kind: 'hist' };
      }
    }
  }

  // 2. Mid-token CLI spec fallback (never on trailing space)
  const pipeIdx = typed.lastIndexOf('|');
  const activeSeg = pipeIdx >= 0 ? typed.slice(pipeIdx + 1).replace(/^\s+/, '') : typed;
  if (!activeSeg) return null;
  const { trailingSpace, currentToken } = tokenizeLine(activeSeg);
  if (trailingSpace || currentToken.length < 2) return null;

  const specItems = computeAutocompleteItems(rawTyped, [], false, 4, options);
  for (const item of specItems) {
    if (item.insertText && !item.insertText.includes('\n') && !item.insertText.includes('\r')) {
      return {
        insertText: item.insertText,
        fullText: item.label,
        kind: item.kind,
      };
    }
  }

  return null;
}

/**
 * Extract the next word or path segment from a ghost suggestion suffix for Alt+ArrowRight
 * partial acceptance (e.g. `compose -f app.yml` -> `compose `, `/var/log/nginx` -> `/var/`).
 */
export function extractNextGhostSegment(ghostText: string): string {
  if (!ghostText) return '';
  let i = 0;
  while (i < ghostText.length && /\s/.test(ghostText[i])) i += 1;
  if (i >= ghostText.length) return ghostText;
  if (ghostText[i] === '/') i += 1;
  while (i < ghostText.length && !/\s/.test(ghostText[i])) {
    if (ghostText[i] === '/') {
      return ghostText.slice(0, i + 1);
    }
    i += 1;
  }
  while (i < ghostText.length && /\s/.test(ghostText[i])) i += 1;
  return ghostText.slice(0, i);
}
