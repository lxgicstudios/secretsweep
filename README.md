# SecretSweep

🔍 Scan code for hardcoded secrets, API keys, and sensitive data.

## Installation

```bash
npm install -g secretsweep
```

## Usage

### CLI

```bash
# Scan current directory
secretsweep .

# Scan with JSON output
secretsweep --json ./src

# Show code snippets (masked for safety)
secretsweep -s ./project

# Exclude directories
secretsweep -e tests -e fixtures ./project
```

### Programmatic

```typescript
import { scan, formatReport } from 'secretsweep';

const result = scan({
  directory: './src',
  showSnippets: true,
  exclude: ['node_modules', 'dist']
});

console.log(formatReport(result));

// Or access raw results
console.log(`Found ${result.secrets.length} secrets`);
for (const secret of result.secrets) {
  console.log(`${secret.severity}: ${secret.pattern} in ${secret.file}:${secret.line}`);
}
```

## Detected Patterns

SecretSweep detects 15+ common secret patterns:

| Pattern | Severity |
|---------|----------|
| AWS Access Key ID | 🔴 Critical |
| AWS Secret Key | 🔴 Critical |
| GitHub Token | 🔴 Critical |
| OpenAI API Key | 🔴 Critical |
| Anthropic API Key | 🔴 Critical |
| Stripe Secret Key | 🔴 Critical |
| Slack Token | 🔴 Critical |
| Private Keys | 🔴 Critical |
| JWT Tokens | 🟠 High |
| Generic API Keys | 🟠 High |
| Generic Secrets/Passwords | 🟠 High |
| Database URLs | 🟠 High |
| Bearer Tokens | 🟡 Medium |
| Basic Auth | 🟡 Medium |
| Hardcoded IPs | 🟢 Low |

## Custom Patterns

```typescript
import { scan, SecretPattern } from 'secretsweep';

const customPatterns: SecretPattern[] = [
  {
    name: 'Internal API Key',
    pattern: /MYCOMPANY_[A-Z0-9]{32}/g,
    severity: 'critical',
    description: 'Internal company API key detected'
  }
];

const result = scan({
  directory: './src',
  customPatterns
});
```

## CI/CD Integration

SecretSweep exits with code 1 if critical or high severity secrets are found:

```yaml
# GitHub Actions
- name: Scan for secrets
  run: npx secretsweep .
```

## API

### `scan(options: ScanOptions): ScanResult`

Scan a directory for secrets.

**Options:**
- `directory` - Path to scan
- `exclude` - Directories to exclude (default: node_modules, .git, etc.)
- `include` - File extensions to include (default: .js, .ts, .py, .env, etc.)
- `maxFileSize` - Max file size in bytes (default: 1MB)
- `showSnippets` - Show code snippets (default: false)
- `customPatterns` - Additional patterns to detect

### `formatReport(result: ScanResult, format?: 'text' | 'json'): string`

Format scan results for display.

## License

MIT © LXGIC Studios
