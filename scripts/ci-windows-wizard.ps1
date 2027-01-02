# Exercise the real first-install UI on the disposable runner. Capture only
# the setup child's wizard window, never a screen or another application.
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Output)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:GITHUB_REPOSITORY -ne 'ultimatevegance/jetclash' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch') {
    throw 'The wizard test requires the hosted Windows rehearsal'
}

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class WizardPreview {
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
}
'@

function Get-SetupButton([string]$Name) {
    $until = [DateTime]::UtcNow.AddSeconds(60)
    $filter = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::NameProperty, $Name)
    do {
        Start-Sleep -Milliseconds 250
        $button = $wizard.FindFirst([Windows.Automation.TreeScope]::Descendants, $filter)
        if ($button -and $button.Current.IsEnabled -and !$button.Current.IsOffscreen) {
            return $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
        }
    } while ([DateTime]::UtcNow -lt $until)
    Save-WizardPage "Unexpected-$Name"
    throw "Missing wizard button $Name"
}

function Save-WizardPage([string]$Name) {
    $bounds = $wizard.Current.BoundingRectangle
    $bitmap = [Drawing.Bitmap]::new([int]$bounds.Width, [int]$bounds.Height,
        [Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    try {
        if (![WizardPreview]::PrintWindow($wizard.Current.NativeWindowHandle, $dc, 2)) {
            throw 'Could not render the setup wizard'
        }
    } finally {
        $graphics.ReleaseHdc($dc)
        $graphics.Dispose()
    }
    $bitmap.Save((Join-Path $Output "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
}

$launcher = Start-Process -FilePath $Setup -ArgumentList '/SP-', '/NORESTART', '/LANG=en' -PassThru
$root = [Windows.Automation.AutomationElement]::RootElement
$forms = [Windows.Automation.PropertyCondition]::new(
    [Windows.Automation.AutomationElement]::ClassNameProperty, 'TWizardForm')
$until = [DateTime]::UtcNow.AddSeconds(40)
do {
    Start-Sleep -Milliseconds 250
    $wizard = $root.FindFirst([Windows.Automation.TreeScope]::Children, $forms)
} while (!$wizard -and [DateTime]::UtcNow -lt $until)
if (!$wizard -or $wizard.Current.Name -notlike '*JetClash*') { throw 'No JetClash wizard' }
$child = Get-CimInstance Win32_Process -Filter "ProcessId = $($wizard.Current.ProcessId)"
if ($child.ParentProcessId -ne $launcher.Id) { throw 'Unexpected wizard owner' }

foreach ($name in 'Install', 'Finish') {
    $button = Get-SetupButton $name
    Save-WizardPage $name
    $button.Invoke()
}
if (!$launcher.WaitForExit(60000) -or $launcher.ExitCode -ne 0) { throw 'Wizard failed' }
Write-Output 'PASS visible setup wizard: Install, Finish'
