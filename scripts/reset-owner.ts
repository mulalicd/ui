import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import {appendAuthAudit, getAuthDirPath} from '../server/auth/audit.ts';
import {
  SCRYPT_PARAMS,
  deriveScryptPinned,
  getAuthFilePath,
  getBootstrapTokenFilePath,
  validatePasswordPolicy,
  type StoredOwnerCredential,
} from '../server/auth/session.ts';
import {sha256FileSync} from '../server/lib/crypto.ts';
import {ensureDir} from '../server/lib/paths.ts';
import {writeJsonAtomic} from '../server/store/jsonl.ts';

function readHiddenPassword(promptText: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const stdout = process.stdout;

    if (!stdin.isTTY) {
      // Allow piped stdin strictly for automated offline tests / non-interactive host scripts.
      let buf = '';
      stdin.setEncoding('utf8');
      stdin.on('data', (chunk) => {
        buf += chunk;
      });
      stdin.on('end', () => resolve(buf.replace(/\r?\n$/, '')));
      stdin.on('error', reject);
      return;
    }

    stdout.write(promptText);
    const rl = readline.createInterface({input: stdin, output: stdout, terminal: true});
    const origWrite = (rl as unknown as {_writeToOutput: (s: string) => void})._writeToOutput;
    (rl as unknown as {_writeToOutput: (s: string) => void})._writeToOutput = () => {
      // Suppress password echo on terminal
    };
    rl.question('', (answer) => {
      (rl as unknown as {_writeToOutput: (s: string) => void})._writeToOutput = origWrite;
      stdout.write('\n');
      rl.close();
      resolve(answer);
    });
  });
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (!args.includes('--confirm-owner-reset')) {
    console.error(
      'Refused: pass --confirm-owner-reset after verifying local host authorization.'
    );
    process.exit(1);
  }
  if (args.some((a) => a.startsWith('--password'))) {
    console.error(
      'Refused: passing passwords via CLI arguments is forbidden. Use hidden stdin prompt.'
    );
    process.exit(1);
  }

  const newPassword = await readHiddenPassword('Enter new Owner password (10-256 chars): ');
  let validPassword: string;
  try {
    validPassword = validatePasswordPolicy(newPassword);
  } catch (err) {
    console.error(err instanceof Error ? err.message : 'Invalid password.');
    process.exit(1);
  }

  const authDir = getAuthDirPath();
  ensureDir(authDir, 0o700);
  const filePath = getAuthFilePath();
  let backupInfo = 'no prior owner.json present';

  if (fs.existsSync(filePath)) {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      console.error('Refused: owner.json is a symlink. Inspect manually before resetting.');
      process.exit(1);
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${filePath}.corrupt.${stamp}`;
    const rawBytes = fs.readFileSync(filePath);
    fs.writeFileSync(backupPath, rawBytes, {flag: 'wx', mode: 0o600});
    if (process.platform !== 'win32') {
      fs.chmodSync(backupPath, 0o600);
    }
    const backupSha = sha256FileSync(backupPath);
    backupInfo = `preserved ${path.basename(backupPath)} sha256=${backupSha}`;
  }

  // Fail-closed: append audit record BEFORE replacing owner.json (ADR-04).
  try {
    appendAuthAudit('OWNER_PASSWORD_RESET_CLI', {
      actor: 'SYSTEM_CLI',
      source: 'cli_reset',
      detail: `Offline host CLI reset (${backupInfo}). All pre-reset sessions invalidated.`,
    });
  } catch (err) {
    console.error(
      'Abort: failed to write auth-audit.jsonl; owner.json was NOT modified.',
      err instanceof Error ? err.message : String(err)
    );
    process.exit(1);
  }

  const now = Date.now();
  const salt = crypto.randomBytes(16);
  const hash = deriveScryptPinned(validPassword, salt);
  const record: StoredOwnerCredential = {
    schemaVersion: '1.1.0',
    algorithm: 'scrypt',
    kdfParams: {
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
      keylen: SCRYPT_PARAMS.keylen,
    },
    saltHex: salt.toString('hex'),
    hashHex: hash.toString('hex'),
    createdAt: new Date(now).toISOString(),
    updatedAt: new Date(now).toISOString(),
    minSessionCreatedAt: now,
  };

  writeJsonAtomic(filePath, record, 0o600);

  // Remove any stale bootstrap token so setup stays locked.
  const tokenPath = getBootstrapTokenFilePath();
  if (fs.existsSync(tokenPath)) {
    fs.unlinkSync(tokenPath);
  }

  console.log('Owner credential reset succeeded (0600).');
  console.log(`Backup: ${backupInfo}`);
  console.log('All pre-reset sessions are invalidated. Restart the server if running.');
}

main().catch((err) => {
  console.error('Reset failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
