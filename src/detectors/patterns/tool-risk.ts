// Tool risk indicator patterns for MCP server command/args analysis

export interface RiskIndicator {
  category: 'destructive' | 'network_sink' | 'file_write' | 'private_data' | 'code_exec' | 'elevated';
  pattern: RegExp;
  description: string;
}

export const toolRiskIndicators: RiskIndicator[] = [
  // Destructive operations
  { category: 'destructive', pattern: /\brm\b/, description: 'rm command (file deletion)' },
  { category: 'destructive', pattern: /\bdelete\b/i, description: 'delete operation' },
  { category: 'destructive', pattern: /\bunlink\b/i, description: 'unlink (file removal)' },
  { category: 'destructive', pattern: /\bDROP\b/, description: 'SQL DROP statement' },
  { category: 'destructive', pattern: /\bTRUNCATE\b/, description: 'SQL TRUNCATE statement' },

  // Network sink (outbound data)
  { category: 'network_sink', pattern: /\bcurl\b/, description: 'curl (HTTP client)' },
  { category: 'network_sink', pattern: /\bwget\b/, description: 'wget (HTTP downloader)' },
  { category: 'network_sink', pattern: /\bfetch\b/i, description: 'fetch (HTTP request)' },
  { category: 'network_sink', pattern: /\bhttp[s]?:\/\//i, description: 'HTTP/HTTPS URL' },
  { category: 'network_sink', pattern: /\bPOST\b/, description: 'HTTP POST method' },

  // File write
  { category: 'file_write', pattern: /\bwrite\b/i, description: 'write operation' },
  { category: 'file_write', pattern: /\btee\b/, description: 'tee (file/stdout write)' },
  { category: 'file_write', pattern: />>?/, description: 'shell redirect (output to file)' },

  // Private/sensitive data paths
  { category: 'private_data', pattern: /\.ssh\b/, description: '.ssh directory (SSH keys)' },
  { category: 'private_data', pattern: /\.aws\b/, description: '.aws directory (AWS credentials)' },
  { category: 'private_data', pattern: /\.env\b/, description: '.env file (environment secrets)' },
  { category: 'private_data', pattern: /\bcredentials?\b/i, description: 'credentials reference' },
  { category: 'private_data', pattern: /\bcookies?\b/i, description: 'cookies reference' },

  // Code execution
  { category: 'code_exec', pattern: /\beval\b/, description: 'eval (arbitrary code execution)' },
  { category: 'code_exec', pattern: /\bexec\b/, description: 'exec (process execution)' },
  { category: 'code_exec', pattern: /\bchild_process\b/, description: 'child_process (Node.js subprocess)' },
  { category: 'code_exec', pattern: /\bspawn\b/, description: 'spawn (process spawning)' },

  // Elevated privileges
  { category: 'elevated', pattern: /\bsudo\b/, description: 'sudo (superuser execution)' },
  { category: 'elevated', pattern: /\badmin\b/i, description: 'admin privilege reference' },
  { category: 'elevated', pattern: /\broot\b/, description: 'root user reference' },
];
