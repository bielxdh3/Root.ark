[CmdletBinding()]
param(
  [string]$WorkspacePath = $env:GITHUB_WORKSPACE,
  [string]$RunnerWorkspacePath = $env:RUNNER_WORKSPACE,
  [string]$RunnerTempPath = $env:RUNNER_TEMP
)

$ErrorActionPreference = 'Stop'

try {
  if (-not (Get-Module -Name Microsoft.PowerShell.Security)) {
    Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
  }
  if ([string]::IsNullOrWhiteSpace($WorkspacePath) -or
    [string]::IsNullOrWhiteSpace($RunnerWorkspacePath) -or
    [string]::IsNullOrWhiteSpace($RunnerTempPath)) {
    throw 'Runner workspace paths are required.'
  }

  $workspace = [System.IO.Path]::GetFullPath($WorkspacePath).TrimEnd([char] '\')
  $runnerWorkspace = [System.IO.Path]::GetFullPath($RunnerWorkspacePath).TrimEnd([char] '\')
  $runnerTemp = [System.IO.Path]::GetFullPath($RunnerTempPath).TrimEnd([char] '\')
  $runnerWorkRootInfo = [System.IO.Directory]::GetParent($runnerWorkspace)
  if ($null -eq $runnerWorkRootInfo) { throw 'The runner work area must not be a volume root.' }
  $runnerWorkRootPath = $runnerWorkRootInfo.FullName
  $workspaceEntryParentPath = $runnerWorkRootPath
  $volumeRoot = [System.IO.Path]::GetPathRoot($runnerWorkRootPath)
  if ($runnerWorkRootPath.Equals($volumeRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'The runner work area must not be a volume root.'
  }
  $runnerWorkRoot = $runnerWorkRootPath.TrimEnd([char] '\')
  $runnerWorkRootPrefix = $runnerWorkRoot + [System.IO.Path]::DirectorySeparatorChar
  if (-not $runnerWorkspace.StartsWith($runnerWorkRootPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    -not $runnerTemp.StartsWith($runnerWorkRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Runner workspace and temporary paths must remain inside the runner work area.'
  }
  $runnerPrefix = $runnerWorkspace + [System.IO.Path]::DirectorySeparatorChar
  if (-not $workspace.StartsWith($runnerPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'The checkout must be inside RUNNER_WORKSPACE.'
  }

  $workspaceParent = [System.IO.Directory]::GetParent($workspace)
  if ($null -eq $workspaceParent -or
    (-not $workspaceParent.FullName.Equals($runnerWorkspace, [System.StringComparison]::OrdinalIgnoreCase) -and
      -not $workspaceParent.FullName.StartsWith($runnerPrefix, [System.StringComparison]::OrdinalIgnoreCase))) {
    throw 'The checkout parent must remain inside RUNNER_WORKSPACE.'
  }

  # Protect RUNNER_WORKSPACE's entry parent and checkout descendants; the native guard verifies both.
  $targetCandidates = @($workspaceEntryParentPath, $runnerWorkspace, $workspaceParent.FullName, $workspace)
  $targets = @($targetCandidates | Select-Object -Unique)
  $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $trustedSids = @(
    $currentSid,
    [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
    [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  )
  $trustedValues = @($trustedSids | ForEach-Object { $_.Value })
  $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
  $fullControl = [long][System.Security.AccessControl.FileSystemRights]::FullControl
  $workspaceEntryParentVerified = $false

  foreach ($target in $targets) {
    if (-not $target.Equals($runnerWorkRootPath, [System.StringComparison]::OrdinalIgnoreCase) -and
      -not $target.StartsWith($runnerWorkRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
      throw 'A workspace ACL target escaped the runner work area.'
    }
    if (-not [System.IO.Directory]::Exists($target)) { throw 'A workspace ACL target is missing.' }
    $item = Get-Item -LiteralPath $target -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A workspace ACL target is a reparse point.' }

    $acl = Get-Acl -LiteralPath $target -ErrorAction Stop
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleAll($rule) }
    foreach ($sid in $trustedSids) {
      $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
      )
      [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $target -AclObject $acl -ErrorAction Stop

    $verified = Get-Acl -LiteralPath $target -ErrorAction Stop
    $owner = $verified.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not $verified.AreAccessRulesProtected -or $owner -notin $trustedValues) {
      throw 'A workspace ACL target did not retain trusted ownership and protection.'
    }
    $rules = @($verified.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne $trustedSids.Count) { throw 'A workspace ACL target has an unexpected ACE count.' }
    foreach ($rule in $rules) {
      $sid = $rule.IdentityReference.Value
      $mask = [long]$rule.FileSystemRights
      if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
        $sid -notin $trustedValues -or ($mask -band $fullControl) -ne $fullControl -or
        ($rule.InheritanceFlags -band $inheritance) -ne $inheritance) {
        throw 'A workspace ACL target has an unsafe access rule.'
      }
    }
    if ($target.Equals($workspaceEntryParentPath, [System.StringComparison]::OrdinalIgnoreCase)) {
      $workspaceEntryParentVerified = $true
    }
  }

  if (-not $workspaceEntryParentVerified) { throw 'The runner workspace entry parent was not ACL-verified.' }
  [Console]::Out.WriteLine('WORKSPACE_ENTRY_PARENT_ACL:protected=true;owner=trusted;principals=runner,system,administrators;untrusted-writable=none')
  [Console]::Out.WriteLine("WORKSPACE_ACL_PREPARED:$($targets.Count)")
} catch {
  $errorType = $_.Exception.GetType().Name
  [Console]::Error.WriteLine("Windows workspace ACL preparation failed (errorType=$errorType)")
  exit 1
}
