import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync, closeSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { userInfo } from 'node:os';
import { join, resolve } from 'node:path';

const privateWindowsDirectory = `
$ErrorActionPreference = 'Stop'
$directory = $env:REA_EVIDENCE_DIRECTORY
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $user, 'FullControl', $inheritance, 'None', 'Allow'))
[void][IO.Directory]::CreateDirectory($directory, $acl)

$attributes = [IO.File]::GetAttributes($directory)
$acl = [IO.Directory]::GetAccessControl($directory)
$rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $user -or
    $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $user -or
    $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl' -or
    $rules[0].InheritanceFlags -ne $inheritance -or $rules[0].PropagationFlags -ne 'None') {
  throw 'Evidence directory must be owned and accessible only by the current user'
}
`;

function privateDirectory() {
  const { homedir, uid } = userInfo();
  const directory = join(homedir, '.rea-evidence');
  if (process.platform === 'win32') {
    try {
      execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', privateWindowsDirectory], {
        env: { ...process.env, REA_EVIDENCE_DIRECTORY: directory },
        stdio: 'pipe',
        windowsHide: true
      });
    } catch (error) {
      const detail = error.stderr?.toString().trim() || error.code || 'PowerShell failed';
      throw new Error(`Cannot verify private evidence permissions for ${directory}: ${detail}`);
    }
  } else {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const stat = lstatSync(directory);
    if (!stat.isDirectory() || stat.uid !== uid || (stat.mode & 0o777) !== 0o700) {
      throw new Error(`Evidence directory must be owned by the current user with mode 0700: ${directory}`);
    }
  }
  return directory;
}

export function openEvidence(mode, output, detailed) {
  const directory = detailed ? privateDirectory() : resolve(output || 'evidence/runs');
  if (!detailed) mkdirSync(directory, { recursive: true, mode: 0o700 });
  const file = join(directory, `${new Date().toISOString().replace(/[:.]/g, '-')}-${mode}-${randomUUID()}.jsonl`);
  const handle = openSync(file, 'ax', 0o600);
  let closed = false;
  return {
    file,
    record(event) {
      if (!closed) appendFileSync(handle, JSON.stringify({ time: new Date().toISOString(), ...event }) + '\n');
    },
    close() {
      closed = true;
      closeSync(handle);
    }
  };
}
