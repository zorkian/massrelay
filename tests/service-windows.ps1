#Requires -Version 7
<#
Exercises 'massrelay install', 'start', 'stop' and 'restart' against the real Windows Service
Control Manager, using a profile whose relay is an unused loopback port.

The service logs on as the account running this script, so Windows needs that account's
password:

  -ResetAccountPassword   Sets the account's password to a random one. Only allowed on a
                          GitHub Actions runner, which is thrown away afterwards.
  -Password               The account's existing password, on a machine you keep:
                          ./tests/service-windows.ps1 -Password (Read-Host -AsSecureString)

Run it from an independent elevated PowerShell under a disposable account, after 'cargo build --release'.
Outside GitHub Actions, set MASSRELAY_DISPOSABLE_SSH_HOME=1 to confirm the account is disposable.
Install edits that account's OpenSSH configuration and may grant "Log on as a service".
The fixture removes its service and throwaway state directory on exit.

-ConPty also launches PowerShell through ConPTY under a service logon (session 0,
no interactive console) by registering a test executable as a throwaway service.
#>
[CmdletBinding()]
param(
    [string]$Binary,
    [securestring]$Password,
    [switch]$ResetAccountPassword,
    [switch]$ConPty
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $IsWindows) {
    throw 'This fixture needs Windows.'
}
if ($env:GITHUB_ACTIONS -ne 'true' -and $env:MASSRELAY_DISPOSABLE_SSH_HOME -ne '1') {
    throw 'Run with a disposable OS account and set MASSRELAY_DISPOSABLE_SSH_HOME=1; install modifies its SSH config.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$administrator = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole($administrator)) {
    throw 'Run this fixture from an elevated PowerShell.'
}
$repository = Split-Path $PSScriptRoot -Parent
if (-not $Binary) {
    $Binary = Join-Path $repository 'target\release\massrelay.exe'
}
$user = $identity.Name.Split('\')[-1]

if ($Password) {
    $secret = [Net.NetworkCredential]::new('', $Password).Password
} elseif ($ResetAccountPassword) {
    if ($env:GITHUB_ACTIONS -ne 'true') {
        throw '-ResetAccountPassword changes this account''s password and is only allowed on a CI runner. Pass -Password instead.'
    }
    $random = [byte[]]::new(24)
    [Security.Cryptography.RandomNumberGenerator]::Fill($random)
    # The prefix satisfies a password complexity policy.
    $secret = 'Mr1!' + [Convert]::ToHexString($random)
    ([ADSI]"WinNT://$env:COMPUTERNAME/$user,user").SetPassword($secret)
} else {
    throw 'Pass -Password, or -ResetAccountPassword on a disposable CI runner.'
}

# Run a program with exact arguments and standard input, without PowerShell's own handling
# of native output.
function Invoke-Tool {
    param([string]$Path, [string[]]$Arguments, [string]$Stdin)
    $start = [Diagnostics.ProcessStartInfo]::new($Path)
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    if ($Stdin) {
        $process.StandardInput.WriteLine($Stdin)
    }
    $process.StandardInput.Close()
    $process.WaitForExit()
    [pscustomobject]@{
        ExitCode = $process.ExitCode
        Output   = $output.GetAwaiter().GetResult()
        Error    = $errors.GetAwaiter().GetResult()
    }
}

function Assert {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw $Message
    }
}

$id = [Guid]::NewGuid().ToString('N')
# Under the user profile, which only this account and administrators can write. The
# temporary directory is avoided: its path is often a short (8.3) name.
$root = Join-Path $env:USERPROFILE "massrelay-service-test-$id"
$state = Join-Path $root 'state with spaces'
$exe = Join-Path $root 'bin\massrelay.exe'
$marker = Join-Path $state 'private-experimental-0\private-runtime.json'
$install = @('--state-dir', $state, 'install', '--password-stdin', '--yes')

# Every service this run registered has the throwaway directory in its command line.
function Get-TestService {
    Get-CimInstance Win32_Service -Filter "PathName LIKE '%$id%'"
}

function Get-DeviceService {
    param([string]$Name)
    Get-CimInstance Win32_Service -Filter "Name='$Name'"
}

function Invoke-Device {
    param([string[]]$Arguments)
    Invoke-Tool $exe (@('--state-dir', $state) + $Arguments) ''
}

function Test-Runtime {
    (Invoke-Device @('status')).Output -match 'Runtime: running'
}

function Wait-Install {
    param([string]$Log, [string]$Description)
    $deadline = (Get-Date).AddSeconds(120)
    do {
        $said = Get-Content -LiteralPath $Log -Raw -ErrorAction SilentlyContinue
        Assert ($null -eq $said -or -not $said.Contains($secret)) 'The install log contains the password.'
        if ($said -match 'MassRelay installation finished\.') {
            return
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw "$Description did not finish. $said"
}

function Wait-InstallResult {
    param($Result, [string]$Description)
    Assert (-not ($Result.Output + $Result.Error).Contains($secret)) 'The installer printed the password.'
    Assert ($Result.ExitCode -eq 0) "$Description failed: $($Result.Error)"
    if ($Result.Output -match '(?m)^Install log[ \t]+([^\r\n]+)') {
        Wait-Install -Log $Matches[1] -Description $Description
        return
    }
    throw "$Description returned without queuing the install."
}

Push-Location $repository
try {
    New-Item -ItemType Directory -Path (Split-Path $exe -Parent) | Out-Null
    Copy-Item -LiteralPath $Binary -Destination $exe

    $env:MASSRELAY_FIXTURE_STATE_DIR = $state
    try {
        & cargo +stable test --locked --release write_an_offline_fixture_profile -- --ignored
        Assert ($LASTEXITCODE -eq 0) 'The fixture profile test failed.'
    } finally {
        Remove-Item Env:MASSRELAY_FIXTURE_STATE_DIR
    }
    Assert (Test-Path -LiteralPath (Join-Path $state 'private-experimental-0\private-device.json')) 'No fixture profile was written.'

    # An administrator account must opt in to a service with administrator rights.
    $refused = Invoke-Tool $exe $install $secret
    Assert ($refused.ExitCode -ne 0 -and $refused.Error -match '--allow-administrator') "An administrator's service was not refused: $($refused.Error)"
    $install += '--allow-administrator'

    # An account with read access to enrollment secrets could impersonate the service.
    $profile = Join-Path $state 'private-experimental-0\private-device.json'
    & icacls.exe $profile /grant '*S-1-5-32-545:(R)' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not make the deliberately readable profile.'
    $refused = Invoke-Tool $exe $install $secret
    Assert ($refused.ExitCode -ne 0 -and $refused.Error -match 'unsafe access') "A readable profile was not refused: $($refused.Error)"
    & icacls.exe $profile /remove:g '*S-1-5-32-545' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not restore the private profile permissions.'

    # A program that other accounts can replace must not become a service.
    $loose = Join-Path $root 'loose'
    New-Item -ItemType Directory -Path $loose | Out-Null
    Copy-Item -LiteralPath $exe -Destination $loose
    & icacls.exe $loose /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not loosen the test directory.'
    $refused = Invoke-Tool (Join-Path $loose 'massrelay.exe') $install $secret
    Assert ($refused.ExitCode -ne 0 -and $refused.Error -match 'S-1-5-32-545') "A program writable by Users was not refused: $($refused.Error)"

    # A wrong password is found before anything is registered.
    $refused = Invoke-Tool $exe $install 'not-the-password'
    Assert ($refused.ExitCode -ne 0) 'A wrong password was accepted.'
    Assert (@(Get-TestService).Count -eq 0) 'A refused install left a service behind.'

    $installed = Invoke-Tool $exe $install $secret
    Assert ($installed.ExitCode -eq 0) "install failed: $($installed.Error)"
    Assert ($installed.Output -match 'MassRelay-[0-9a-f]{16}') "install did not name its service: $($installed.Output)"
    $name = $Matches[0]
    $service = Get-DeviceService $name
    Assert ($null -ne $service) "The service $name is not registered."
    Assert ($service.StartMode -eq 'Auto') "The service does not start with Windows: $($service.StartMode)"
    Assert ($service.StartName -match ('\\' + [regex]::Escape($user) + '$')) "The service runs as $($service.StartName), not $user."
    Assert ($service.PathName.StartsWith("`"$exe`" ", [StringComparison]::OrdinalIgnoreCase)) "Unexpected command line: $($service.PathName)"
    Assert ($service.State -eq 'Running') "The service is $($service.State) after install."
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"
    Assert ($process.SessionId -eq 0) "The service runs in session $($process.SessionId), not the services session."
    $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner
    Assert ($owner.User -eq $user) "The service process belongs to $($owner.User)."
    Assert (Test-Runtime) 'The runtime does not answer local commands under the service.'
    $sshConfig = Join-Path $env:USERPROFILE '.ssh\config'
    $sshConfigAfterInstall = [IO.File]::ReadAllText($sshConfig)
    $includePattern = '(?im)^\s*Include[ \t]+"?massrelay\.d/\*\.conf"?[ \t]*\r?$'
    Assert ([regex]::Matches($sshConfigAfterInstall, $includePattern).Count -eq 1) 'The installer did not register exactly one OpenSSH Include.'
    $managedSshConfig = Join-Path $state 'private-experimental-0\ssh-client.conf'
    Assert (Test-Path -LiteralPath $managedSshConfig -PathType Leaf) 'The installed profile has no managed SSH config.'
    Assert (Get-Acl -LiteralPath $marker).AreAccessRulesProtected 'The control key inherits the directory ACL.'
    $audit = Join-Path $state 'connections.jsonl'
    Assert (Get-Acl -LiteralPath $audit).AreAccessRulesProtected 'The audit log inherits the directory ACL.'
    $logged = Invoke-Device @('logs')
    Assert ($logged.ExitCode -eq 0 -and $logged.Output -match 'the runtime started') "Service diagnostics did not reach the Windows Event Log: $($logged.Output) $($logged.Error)"
    Assert ($logged.Output -match '\[audit\] device started') "Logs did not show the Windows service audit: $($logged.Output)"
    $first = $service.ProcessId

    # A second install replaces the registration. Put the dedicated CI PowerShell and its
    # children in a job that forbids breakaway, independent of the runner's own job policy.
    if ($env:GITHUB_ACTIONS -eq 'true') {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class MassRelayFixtureJob {
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, IntPtr name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    public static void Restrict() {
        IntPtr job = CreateJobObject(IntPtr.Zero, IntPtr.Zero);
        if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            if (!AssignProcessToJobObject(job, GetCurrentProcess()))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        } finally {
            CloseHandle(job);
        }
    }
}
'@
        [MassRelayFixtureJob]::Restrict()
    }
    $again = Invoke-Tool $exe $install $secret
    Wait-InstallResult $again 'The second install'
    if ($env:GITHUB_ACTIONS -eq 'true') {
        $relayPath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "MassRelay\Recovery\$name\handoff-relay.exe"
        Assert (Test-Path -LiteralPath $relayPath -PathType Leaf) 'The restricted install did not stage the handoff relay.'
    }
    Assert (-not (Get-ScheduledTask -TaskPath '\' -TaskName "$name-Handoff" -ErrorAction SilentlyContinue)) 'The handoff task survived the reinstall.'
    Assert ([IO.File]::ReadAllText($sshConfig) -ceq $sshConfigAfterInstall) 'Reinstall changed the existing SSH config.'
    Assert (@(Get-TestService).Count -eq 1) 'The second install registered another service.'
    $service = Get-DeviceService $name
    Assert ($service.State -eq 'Running' -and $service.ProcessId -ne $first) 'The second install did not restart the service.'

    # Start from a custom shell so installing with the default requires a restart.
    $otherShell = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $custom = Invoke-Tool $exe ($install + @('--shell', $otherShell)) $secret
    Wait-InstallResult $custom 'Installing the custom shell'
    $service = Get-DeviceService $name
    Assert ($service.PathName.EndsWith("--shell `"$otherShell`"", [StringComparison]::OrdinalIgnoreCase)) "The service does not use the custom shell: $($service.PathName)"

    # Installs from a session of the service. A throwaway service, started by the service
    # manager as the device's is, opens a shell as the device does for a peer and installs
    # from it: first with nothing to change, which keeps the service, then, with the shell's
    # marker removed, restoring the default shell. It ends that shell once the install is
    # queued, and the detached process has to finish by itself, verifying the new service.
    # Nothing here is skipped: a handoff that cannot start fails the fixture.
    $tests = & cargo +stable test --locked --release --no-run --message-format=json |
        ForEach-Object { $_ | ConvertFrom-Json } |
        Where-Object {
            $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable -and
            $_.target.name -eq 'massrelay' -and $_.target.kind -contains 'bin'
        } |
        Select-Object -ExpandProperty executable
    Assert (@($tests).Count -eq 1) 'Expected one MassRelay unit-test executable.'
    $credential = [pscredential]::new("$env:COMPUTERNAME\$user", (ConvertTo-SecureString $secret -AsPlainText -Force))
    $hostedProbe = "MassRelayHostedProbe-$($id.Substring(0, 8))"
    # Named as the device's program is, so that a shell under it is told to be remote.
    $hostedExe = Join-Path $root 'hosted-probe\massrelay.exe'
    $hostedDone = Join-Path $root 'hosted-probe.result'
    $pipeName = "massrelay-fixture-$id"
    New-Item -ItemType Directory -Path (Split-Path $hostedExe -Parent) | Out-Null
    Copy-Item -LiteralPath $tests -Destination $hostedExe
    @{
        name = $hostedProbe; state = $state; result = $hostedDone; program = $exe
        service_process = $service.ProcessId; other_shell = $otherShell; password_pipe = $pipeName
    } | ConvertTo-Json | Set-Content -LiteralPath ([IO.Path]::ChangeExtension($hostedExe, 'json')) -Encoding utf8NoBOM
    $pipe = [IO.Pipes.NamedPipeServerStream]::new(
        $pipeName, [IO.Pipes.PipeDirection]::Out, 1, [IO.Pipes.PipeTransmissionMode]::Byte,
        [IO.Pipes.PipeOptions]'CurrentUserOnly, Asynchronous')
    try {
        New-Service -Name $hostedProbe -BinaryPathName "`"$hostedExe`" scm_hosted_install_probe --ignored --test-threads=1" -Credential $credential -StartupType Manual | Out-Null
        Start-Service -Name $hostedProbe
        Assert ($pipe.WaitForConnectionAsync().Wait(60000)) 'The hosted install probe did not ask for the password.'
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($secret)
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.WaitForPipeDrain()
    } finally {
        $pipe.Dispose()
    }
    $deadline = (Get-Date).AddSeconds(420)
    while (-not (Test-Path -LiteralPath $hostedDone) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
    Assert (Test-Path -LiteralPath $hostedDone) 'The hosted install probe did not finish.'
    # The result may still be being written.
    Start-Sleep -Seconds 1
    $output = Get-Content -LiteralPath $hostedDone -Raw
    Assert ($output -eq 'ok') "Installing from a shell of the service failed: $output"
    Wait-Install -Log (Join-Path $state 'install.log') -Description 'The detached install'
    $previous = $service.ProcessId
    $service = Get-DeviceService $name
    Assert ($service.State -eq 'Running' -and $service.ProcessId -ne $previous) 'The detached install did not restart the service.'
    $defaultShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    Assert ($service.PathName.EndsWith("--shell `"$defaultShell`"", [StringComparison]::OrdinalIgnoreCase)) "The detached install did not register the default shell: $($service.PathName)"
    Assert (Test-Runtime) 'The runtime does not answer after the detached install.'
    Stop-Service -Name $hostedProbe

    foreach ($attempt in 1..2) {
        $stopped = Invoke-Device @('stop', '--force')
        Assert ($stopped.ExitCode -eq 0) "stop failed: $($stopped.Error)"
    }
    $service = Get-DeviceService $name
    Assert ($service.State -eq 'Stopped') "The service is $($service.State) after stop."
    Assert ($service.ExitCode -eq 0) "The service reported exit code $($service.ExitCode) for a requested stop."
    # The runtime removes its marker only in its ordered stop.
    Assert (-not (Test-Path -LiteralPath $marker)) 'The runtime did not stop in order.'

    & icacls.exe $audit /grant '*S-1-5-32-545:(R)' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not make the deliberately readable audit log.'
    $refused = Invoke-Device @('start')
    Assert ($refused.ExitCode -ne 0) 'A readable audit log was accepted.'
    & icacls.exe $audit /remove:g '*S-1-5-32-545' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not restore the private audit log permissions.'

    $auditTarget = Join-Path $state 'audit-target.jsonl'
    Move-Item -LiteralPath $audit -Destination $auditTarget
    $auditHash = (Get-FileHash -LiteralPath $auditTarget).Hash
    try {
        New-Item -ItemType SymbolicLink -Path $audit -Target $auditTarget | Out-Null
        $refused = Invoke-Device @('start')
        Assert ($refused.ExitCode -ne 0) 'A symlink at the audit path was accepted.'
        Assert ((Get-FileHash -LiteralPath $auditTarget).Hash -eq $auditHash) 'The service wrote through an audit symlink.'
    } finally {
        [IO.File]::Delete($audit)
        Move-Item -LiteralPath $auditTarget -Destination $audit
    }

    foreach ($attempt in 1..2) {
        $started = Invoke-Device @('start')
        Assert ($started.ExitCode -eq 0) "start failed: $($started.Error)"
    }
    $service = Get-DeviceService $name
    Assert ($service.State -eq 'Running') "The service is $($service.State) after start."
    Assert (Test-Runtime) 'The runtime does not answer after start.'
    $first = $service.ProcessId

    $restarted = Invoke-Device @('restart')
    Assert ($restarted.ExitCode -eq 0) "restart failed to queue: $($restarted.Error)"
    Assert ($restarted.Output -match '(?m)^Restart queued\. Maintenance log[ \t]+([^\r\n]+)') "The restart did not name its worker log: $($restarted.Output)"
    $log = $Matches[1]
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    do {
        $service = Get-DeviceService $name
        $restartLog = Get-Content -LiteralPath $log -Raw -ErrorAction SilentlyContinue
        if ($service.State -eq 'Running' -and $service.ProcessId -ne $first -and
            $restartLog -match 'Restarted .*verified access') {
            break
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    Assert ($service.State -eq 'Running' -and $service.ProcessId -ne $first) "restart did not replace the service process. Worker log: $restartLog"
    Assert (Test-Runtime) 'The replacement runtime does not answer after restart.'
    Assert ($restartLog -match 'Restarted .*verified access') "The restart worker did not verify access. Worker log: $restartLog"

    $stopped = Invoke-Device @('stop', '--force')
    Assert ($stopped.ExitCode -eq 0) "stop after restart failed: $($stopped.Error)"
    Start-Sleep -Seconds 6
    Assert ((Get-DeviceService $name).State -eq 'Stopped') 'The service unexpectedly started again after stop.'

    if ($ConPty) {
        $probe = "MassRelayConPtyProbe-$($id.Substring(0, 8))"
        $probeExe = Join-Path $root 'probe.exe'
        $done = Join-Path $root 'probe.result'
        Copy-Item -LiteralPath $tests -Destination $probeExe
        @{ name = $probe; state = $state; result = $done } | ConvertTo-Json |
            Set-Content -LiteralPath (Join-Path $root 'probe.json') -Encoding utf8NoBOM
        New-Service -Name $probe -BinaryPathName "`"$probeExe`" scm_powershell_probe --ignored --test-threads=1" -Credential $credential -StartupType Manual | Out-Null
        Start-Service -Name $probe
        $scmProbe = Get-DeviceService $probe
        $probeProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$($scmProbe.ProcessId)"
        Assert ($probeProcess.SessionId -eq 0) 'The PowerShell probe did not run in the services session.'
        $deadline = (Get-Date).AddSeconds(60)
        while (-not (Test-Path -LiteralPath $done) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
        }
        Assert (Test-Path -LiteralPath $done) 'PowerShell did not finish under a service logon.'
        $output = Get-Content -LiteralPath $done -Raw
        Assert ($output -eq 'ok') "PowerShell failed under a service logon: $output"
        Stop-Service -Name $probe
    }
    Write-Output "The Windows service fixture passed for $name."
} catch {
    if (Test-Path -LiteralPath $exe) {
        $logged = Invoke-Device @('logs')
        Write-Host $logged.Output
        Write-Host $logged.Error
    }
    throw
} finally {
    Pop-Location
    foreach ($service in Get-TestService) {
        if ($service.Name -match '^MassRelay-[0-9a-f]{16}$') {
            $recoveryDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "MassRelay\Recovery\$($service.Name)"
            foreach ($suffix in 'Handoff', 'Recovery') {
                $taskName = "$($service.Name)-$suffix"
                $task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
                if ($task) {
                    $helperFile = if ($suffix -eq 'Handoff') { 'handoff-relay.exe' } else { 'recovery-helper.exe' }
                    $helper = Join-Path $recoveryDir $helperFile
                    Assert (@($task.Actions).Count -eq 1 -and $task.Actions[0].Execute.Trim('"') -eq $helper -and
                        $task.Actions[0].Arguments -eq "--state-dir `"$state`" update") "The fixture task has an unexpected action: $taskName"
                    Disable-ScheduledTask -InputObject $task | Out-Null
                    Stop-ScheduledTask -InputObject $task -ErrorAction SilentlyContinue
                    Unregister-ScheduledTask -InputObject $task -Confirm:$false
                }
            }
            if (Test-Path -LiteralPath $recoveryDir) {
                # Delete only the files created for this fixture's unique service.
                foreach ($leaf in 'handoff-relay.exe', 'recovery-helper.exe', 'recovery-worker.ack', 'recovery-intent.json', 'candidate-process.json') {
                    $path = Join-Path $recoveryDir $leaf
                    if (Test-Path -LiteralPath $path) {
                        Remove-Item -LiteralPath $path -Force
                    }
                }
                if (@(Get-ChildItem -LiteralPath $recoveryDir -Force).Count -eq 0) {
                    Remove-Item -LiteralPath $recoveryDir
                }
            }
        }
        & sc.exe stop $service.Name | Out-Null
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-DeviceService $service.Name).State -ne 'Stopped' -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
        }
        & sc.exe delete $service.Name | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
