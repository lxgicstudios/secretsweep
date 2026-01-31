#!/usr/bin/env node
/**
 * SecretSweep CLI - Scan code for hardcoded secrets
 */

import { scan, formatReport } from './index.js';

function printHelp(): void {
  console.log(`
SecretSweep - Scan code for hardcoded secrets

Usage: secretsweep [options] <directory>

Options:
  -h, --help          Show this help message
  -v, --version       Show version
  -j, --json          Output as JSON
  -s, --snippets      Show code snippets (masked)
  -e, --exclude <dir> Exclude directory (can be repeated)
  --max-size <bytes>  Max file size to scan (default: 1MB)

Examples:
  secretsweep .
  secretsweep --json ./src
  secretsweep -s -e tests -e fixtures ./project
`);
}

function main(): void {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }
  
  if (args.includes('-v') || args.includes('--version')) {
    console.log('secretsweep v1.0.0');
    process.exit(0);
  }
  
  let directory = '.';
  let jsonOutput = false;
  let showSnippets = false;
  const exclude: string[] = [];
  let maxFileSize = 1024 * 1024;
  
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    
    if (arg === '-j' || arg === '--json') {
      jsonOutput = true;
    } else if (arg === '-s' || arg === '--snippets') {
      showSnippets = true;
    } else if (arg === '-e' || arg === '--exclude') {
      if (args[i + 1]) {
        exclude.push(args[++i]);
      }
    } else if (arg === '--max-size') {
      if (args[i + 1]) {
        maxFileSize = parseInt(args[++i], 10);
      }
    } else if (!arg.startsWith('-')) {
      directory = arg;
    }
  }
  
  try {
    const result = scan({
      directory,
      exclude: exclude.length > 0 ? exclude : undefined,
      showSnippets,
      maxFileSize
    });
    
    const report = formatReport(result, jsonOutput ? 'json' : 'text');
    console.log(report);
    
    // Exit with error code if critical or high severity secrets found
    if (result.summary.critical > 0 || result.summary.high > 0) {
      process.exit(1);
    }
  } catch (error) {
    console.error('Error:', (error as Error).message);
    process.exit(1);
  }
}

main();
