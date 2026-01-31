/**
 * SecretSweep - Scan code for hardcoded secrets
 * Security-focused tool for detecting sensitive data in codebases
 */

import { readFileSync, readdirSync, statSync, existsSync } from 'fs';
import { join, extname, relative } from 'path';

export interface SecretPattern {
  name: string;
  pattern: RegExp;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
}

export interface SecretMatch {
  file: string;
  line: number;
  column: number;
  pattern: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  snippet: string;
  description: string;
}

export interface ScanOptions {
  directory: string;
  exclude?: string[];
  include?: string[];
  maxFileSize?: number;
  showSnippets?: boolean;
  customPatterns?: SecretPattern[];
}

export interface ScanResult {
  totalFiles: number;
  scannedFiles: number;
  skippedFiles: number;
  secrets: SecretMatch[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

// Default secret patterns
export const DEFAULT_PATTERNS: SecretPattern[] = [
  {
    name: 'AWS Access Key ID',
    pattern: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
    severity: 'critical',
    description: 'AWS Access Key ID detected'
  },
  {
    name: 'AWS Secret Key',
    pattern: /(?:aws)?_?(?:secret)?_?(?:access)?_?key["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}/gi,
    severity: 'critical',
    description: 'AWS Secret Access Key detected'
  },
  {
    name: 'GitHub Token',
    pattern: /gh[pousr]_[A-Za-z0-9_]{36,255}/g,
    severity: 'critical',
    description: 'GitHub Personal Access Token detected'
  },
  {
    name: 'OpenAI API Key',
    pattern: /sk-[A-Za-z0-9]{48,}/g,
    severity: 'critical',
    description: 'OpenAI API Key detected'
  },
  {
    name: 'Anthropic API Key',
    pattern: /sk-ant-[A-Za-z0-9-]{40,}/g,
    severity: 'critical',
    description: 'Anthropic API Key detected'
  },
  {
    name: 'Stripe API Key',
    pattern: /sk_(?:live|test)_[A-Za-z0-9]{24,}/g,
    severity: 'critical',
    description: 'Stripe Secret Key detected'
  },
  {
    name: 'Slack Token',
    pattern: /xox[baprs]-[0-9]{10,13}-[A-Za-z0-9-]{24,}/g,
    severity: 'critical',
    description: 'Slack API Token detected'
  },
  {
    name: 'Private Key',
    pattern: /-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP)? ?PRIVATE KEY-----/g,
    severity: 'critical',
    description: 'Private Key detected'
  },
  {
    name: 'JWT Token',
    pattern: /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g,
    severity: 'high',
    description: 'JWT Token detected'
  },
  {
    name: 'Generic API Key',
    pattern: /(?:api[_-]?key|apikey)["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?/gi,
    severity: 'high',
    description: 'Generic API Key pattern detected'
  },
  {
    name: 'Generic Secret',
    pattern: /(?:secret|password|passwd|pwd)["']?\s*[:=]\s*["']?[A-Za-z0-9!@#$%^&*()_+={}\[\]:;<>,.?/~`-]{8,}["']?/gi,
    severity: 'high',
    description: 'Generic secret or password detected'
  },
  {
    name: 'Database URL',
    pattern: /(?:mysql|postgres|postgresql|mongodb|redis):\/\/[^\s"']+:[^\s"']+@[^\s"']+/gi,
    severity: 'high',
    description: 'Database connection string with credentials'
  },
  {
    name: 'Bearer Token',
    pattern: /(?:bearer|authorization)["']?\s*[:=]\s*["']?[A-Za-z0-9._-]{20,}["']?/gi,
    severity: 'medium',
    description: 'Bearer or Authorization token detected'
  },
  {
    name: 'Basic Auth',
    pattern: /basic\s+[A-Za-z0-9+/=]{20,}/gi,
    severity: 'medium',
    description: 'Basic Auth credentials detected'
  },
  {
    name: 'Hardcoded IP with Port',
    pattern: /(?:https?:\/\/)?(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}/g,
    severity: 'low',
    description: 'Hardcoded IP address with port'
  }
];

// File extensions to scan by default
const DEFAULT_EXTENSIONS = [
  '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
  '.py', '.rb', '.php', '.java', '.go', '.rs',
  '.env', '.yaml', '.yml', '.json', '.xml', '.toml',
  '.sh', '.bash', '.zsh', '.ps1',
  '.tf', '.tfvars', '.hcl',
  '.properties', '.conf', '.config', '.ini'
];

// Directories to exclude by default
const DEFAULT_EXCLUDES = [
  'node_modules', '.git', 'dist', 'build', 'coverage',
  '.next', '.nuxt', '__pycache__', 'venv', '.venv',
  'vendor', 'target', 'bin', 'obj'
];

function shouldScanFile(filePath: string, options: ScanOptions): boolean {
  const ext = extname(filePath).toLowerCase();
  const fileName = filePath.split('/').pop() || '';
  
  // Check excludes
  const excludes = options.exclude || DEFAULT_EXCLUDES;
  for (const exclude of excludes) {
    if (filePath.includes(`/${exclude}/`) || filePath.includes(`\\${exclude}\\`)) {
      return false;
    }
  }
  
  // Check includes
  const includes = options.include || DEFAULT_EXTENSIONS;
  if (!includes.includes(ext) && !fileName.startsWith('.env')) {
    return false;
  }
  
  return true;
}

function getFilesRecursive(dir: string, options: ScanOptions): string[] {
  const files: string[] = [];
  
  try {
    const entries = readdirSync(dir);
    
    for (const entry of entries) {
      const fullPath = join(dir, entry);
      
      try {
        const stat = statSync(fullPath);
        
        if (stat.isDirectory()) {
          const excludes = options.exclude || DEFAULT_EXCLUDES;
          if (!excludes.includes(entry)) {
            files.push(...getFilesRecursive(fullPath, options));
          }
        } else if (stat.isFile()) {
          const maxSize = options.maxFileSize || 1024 * 1024; // 1MB default
          if (stat.size <= maxSize && shouldScanFile(fullPath, options)) {
            files.push(fullPath);
          }
        }
      } catch {
        // Skip files we can't access
      }
    }
  } catch {
    // Skip directories we can't read
  }
  
  return files;
}

function maskSecret(snippet: string): string {
  // Mask potential secrets in snippets for safe display
  return snippet.replace(/([A-Za-z0-9+/=_-]{8})[A-Za-z0-9+/=_-]{4,}/g, '$1***MASKED***');
}

function scanFileContent(
  content: string,
  filePath: string,
  patterns: SecretPattern[],
  showSnippets: boolean
): SecretMatch[] {
  const matches: SecretMatch[] = [];
  const lines = content.split('\n');
  
  for (const patternDef of patterns) {
    // Reset regex state
    const pattern = new RegExp(patternDef.pattern.source, patternDef.pattern.flags);
    
    for (let lineNum = 0; lineNum < lines.length; lineNum++) {
      const line = lines[lineNum];
      let match: RegExpExecArray | null;
      
      // Reset lastIndex for each line
      pattern.lastIndex = 0;
      
      while ((match = pattern.exec(line)) !== null) {
        // Skip common false positives
        if (line.includes('example') || line.includes('placeholder') || 
            line.includes('your_') || line.includes('xxx') ||
            line.includes('dummy') || line.includes('test_key')) {
          continue;
        }
        
        const snippet = showSnippets 
          ? maskSecret(line.trim().substring(0, 100))
          : '[snippet hidden]';
        
        matches.push({
          file: filePath,
          line: lineNum + 1,
          column: match.index + 1,
          pattern: patternDef.name,
          severity: patternDef.severity,
          snippet,
          description: patternDef.description
        });
        
        // Prevent infinite loops
        if (pattern.lastIndex === match.index) {
          pattern.lastIndex++;
        }
      }
    }
  }
  
  return matches;
}

export function scan(options: ScanOptions): ScanResult {
  const { directory, showSnippets = false, customPatterns = [] } = options;
  
  if (!existsSync(directory)) {
    throw new Error(`Directory not found: ${directory}`);
  }
  
  const patterns = [...DEFAULT_PATTERNS, ...customPatterns];
  const files = getFilesRecursive(directory, options);
  const allSecrets: SecretMatch[] = [];
  let scannedFiles = 0;
  let skippedFiles = 0;
  
  for (const file of files) {
    try {
      const content = readFileSync(file, 'utf-8');
      const relativePath = relative(directory, file);
      const secrets = scanFileContent(content, relativePath, patterns, showSnippets);
      allSecrets.push(...secrets);
      scannedFiles++;
    } catch {
      skippedFiles++;
    }
  }
  
  const summary = {
    critical: allSecrets.filter(s => s.severity === 'critical').length,
    high: allSecrets.filter(s => s.severity === 'high').length,
    medium: allSecrets.filter(s => s.severity === 'medium').length,
    low: allSecrets.filter(s => s.severity === 'low').length
  };
  
  return {
    totalFiles: files.length,
    scannedFiles,
    skippedFiles,
    secrets: allSecrets,
    summary
  };
}

export function formatReport(result: ScanResult, format: 'text' | 'json' = 'text'): string {
  if (format === 'json') {
    return JSON.stringify(result, null, 2);
  }
  
  const lines: string[] = [];
  lines.push('\n🔍 SecretSweep Scan Report');
  lines.push('═'.repeat(50));
  lines.push(`📁 Files scanned: ${result.scannedFiles}/${result.totalFiles}`);
  lines.push(`⏭️  Files skipped: ${result.skippedFiles}`);
  lines.push('');
  
  if (result.secrets.length === 0) {
    lines.push('✅ No secrets detected!');
  } else {
    lines.push(`⚠️  Found ${result.secrets.length} potential secret(s):`);
    lines.push(`   🔴 Critical: ${result.summary.critical}`);
    lines.push(`   🟠 High: ${result.summary.high}`);
    lines.push(`   🟡 Medium: ${result.summary.medium}`);
    lines.push(`   🟢 Low: ${result.summary.low}`);
    lines.push('');
    
    const severityIcons = {
      critical: '🔴',
      high: '🟠',
      medium: '🟡',
      low: '🟢'
    };
    
    for (const secret of result.secrets) {
      lines.push(`${severityIcons[secret.severity]} ${secret.pattern}`);
      lines.push(`   📄 ${secret.file}:${secret.line}:${secret.column}`);
      lines.push(`   📝 ${secret.description}`);
      lines.push(`   💬 ${secret.snippet}`);
      lines.push('');
    }
  }
  
  lines.push('═'.repeat(50));
  return lines.join('\n');
}

export { DEFAULT_PATTERNS as patterns };
