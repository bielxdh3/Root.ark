[CmdletBinding()]
param(
  [string]$WorkspacePath = $env:GITHUB_WORKSPACE,
  [string]$RunnerWorkspacePath = $env:RUNNER_WORKSPACE
)

$ErrorActionPreference = 'Stop'

try {
  if (-not (Get-Module -Name Microsoft.PowerShell.Security)) {
    Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
  }
  if ([string]::IsNullOrWhiteSpace($WorkspacePath) -or [string]::IsNullOrWhiteSpace($RunnerWorkspacePath)) {
    throw 'Runner workspace paths are required.'
  }

  $workspace = [System.IO.Path]::GetFullPath($WorkspacePath).TrimEnd([char] '\')
  $runnerWorkspace = [System.IO.Path]::GetFullPath($RunnerWorkspacePath).TrimEnd([char] '\')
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

  # Restrict only RUNNER_WORKSPACE and the checkout path below it; the native guard checks higher ancestors.
  $targets = @($runnerWorkspace, $workspaceParent.FullName, $workspace)
  $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $trustedSids = @(
    $currentSid,
    [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
    [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  )
  $trustedValues = @($trustedSids | ForEach-Object { $_.Value })
  $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
  $fullControl = [long][System.Security.AccessControl.FileSystemRights]::FullControl

  foreach ($target in $targets) {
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
  }

  [Console]::Out.WriteLine("WORKSPACE_ACL_PREPARED:$($targets.Count)")
} catch {
  $errorType = $_.Exception.GetType().Name
  [Console]::Error.WriteLine("Windows workspace ACL preparation failed (errorType=$errorType)")
  exit 1
}
