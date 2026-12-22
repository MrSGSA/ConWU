#requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][string]$BundleRoot,[Parameter(Mandatory)][string]$OutputPath,[string]$ValidationInstance,[Parameter(Mandatory)][string]$MsiVersion,[ValidateSet('high','mszip')][string]$Compression='high',[string]$ProductCode,[switch]$AllowSameVersionUpgrade)
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'));$BundleRoot=[IO.Path]::GetFullPath($BundleRoot);$OutputPath=[IO.Path]::GetFullPath($OutputPath)
$manifest=Get-Content -LiteralPath (Join-Path $BundleRoot '.conwu-rust-package') -Raw|ConvertFrom-Json
if(-not $MsiVersion){if($manifest.version -notmatch '^1\.0\.0-aq1-personal\.([1-9][0-9]*)$'){throw 'Personal version required'};$MsiVersion='1.0.'+$Matches[1]}
if($MsiVersion -notmatch '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$' -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535){throw 'Invalid MSI version'}
$wix=Join-Path $repo 'out/wix-tools/wix.exe';if(-not(Test-Path -LiteralPath $wix)){$wix=Join-Path (Split-Path $repo -Parent) 'ConWU-Converged/out/wix-tools/wix.exe'};if(-not(Test-Path -LiteralPath $wix)){throw 'Install pinned WiX 6.0.2 (build dependency only)'}
$service='StreamLink-PersonalFeature';$productName='ConWU';$upgrade='AD076018-A9B8-47F5-B098-97479A363416';$directory='<Directory Id="INSTALLFOLDER" Name="StreamLink" />';$validationArgs='';$registryKey='Software\StreamLink\Installation'
if($ValidationInstance){
 $guid=[guid]::Empty;if(-not[guid]::TryParseExact($ValidationInstance,'N',[ref]$guid) -or $guid -eq [guid]::Empty){throw 'Canonical isolated validation GUID required'}
 $service='StreamLink-Validation-'+$ValidationInstance;$productName='ConWU Validation '+$ValidationInstance.Substring(0,8);$upgrade=$guid.ToString('D');$validationArgs='--validation-instance '+$ValidationInstance+' ';$registryKey='Software\StreamLink\Validation\'+$ValidationInstance
 $directory='<Directory Id="ValidationParent" Name="StreamLink-Validation"><Directory Id="ValidationId" Name="'+$ValidationInstance+'"><Directory Id="INSTALLFOLDER" Name="msi" /></Directory></Directory>'
}
$work=Join-Path (Split-Path -Parent $OutputPath) ('msi-build-'+[IO.Path]::GetFileNameWithoutExtension($OutputPath));New-Item -ItemType Directory -Path $work -Force|Out-Null
$file=Join-Path $work 'Package.wxs'
$xml=[xml]@'
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs" xmlns:ui="http://wixtoolset.org/schemas/v4/wxs/ui">
 <Package Name="ConWU" Manufacturer="ConWU" Version="1.0.3" UpgradeCode="AD076018-A9B8-47F5-B098-97479A363416" Language="2052" Scope="perMachine" InstallerVersion="500">
  <!-- Keep preparation inside the rollback transaction. An early removal
       cannot follow deferred actions (MSI error 2613). RepairUpgradeService
       handles removal of the older, differently named service component. -->
  <MajorUpgrade Schedule="afterInstallExecute" DowngradeErrorMessage="已安装较新的 ConWU，请使用相同或更新版本的安装包。" />
  <MediaTemplate EmbedCab="yes" CompressionLevel="high" />
  <Property Id="ARPPRODUCTICON" Value="AppIcon" />
  <Property Id="MSIRESTARTMANAGERCONTROL" Value="DisableShutdown" />
  <Property Id="REBOOT" Value="ReallySuppress" />
  <!-- Self-contained framework/ASP.NET components can have the same PE version
       with different contents. Install the exact manifest, including those
       files; the pinned official driver components below keep their originals. -->
  <Property Id="REINSTALLMODE" Value="amus" />
  <Property Id="STREAMLINK_TRANSACTION" Secure="yes" />
  <Property Id="CONWU_MAINTENANCE_PATH" Secure="yes" />
  <Property Id="STREAMLINK_DISPLAY_VERSION" Value="DISPLAYVERSION" />
  <Property Id="WIXUI_EXITDIALOGOPTIONALCHECKBOX" Value="1" />
  <Icon Id="AppIcon" SourceFile="ICON" />
  <Binary Id="InstallerActions" SourceFile="ACTIONS" />
  <Binary Id="RustMaintenance" SourceFile="RUST_MAINTENANCE" />
  <StandardDirectory Id="ProgramFiles64Folder" />
  <StandardDirectory Id="ProgramMenuFolder"><Directory Id="ApplicationMenuFolder" Name="ConWU" /><Directory Id="LegacyApplicationMenuFolder" Name="StreamLink" /></StandardDirectory>
  <StandardDirectory Id="DesktopFolder" />
  <Feature Id="MainFeature" Title="ConWU" Level="1" AllowAdvertise="no" InstallDefault="local" />
  <CustomAction Id="SetArpLocation" Property="ARPINSTALLLOCATION" Value="[INSTALLFOLDER]" />
  <CustomAction Id="NewTransaction" BinaryRef="InstallerActions" DllEntry="NewTransaction" Execute="immediate" Return="check" />
  <CustomAction Id="SetPrepare" Property="PrepareUpgrade" Value="CAD" />
  <CustomAction Id="PrepareUpgrade" BinaryRef="InstallerActions" DllEntry="PrepareUpgrade" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="RollbackSnapshot" BinaryRef="RustMaintenance" ExeCommand="ARGS--msi-rollback &quot;[STREAMLINK_TRANSACTION]&quot;" Execute="rollback" Impersonate="no" Return="check" />
  <CustomAction Id="SnapshotPrevious" BinaryRef="RustMaintenance" ExeCommand="ARGS--msi-snapshot &quot;[INSTALLFOLDER].&quot; &quot;[OriginalDatabase]&quot; &quot;[ProductCode]&quot; &quot;[STREAMLINK_TRANSACTION]&quot; &quot;[CONWU_MAINTENANCE_PATH]&quot;" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="SetRollback" Property="RollbackUpgrade" Value="CAD" />
  <CustomAction Id="RollbackUpgrade" BinaryRef="InstallerActions" DllEntry="RollbackUpgrade" Execute="rollback" Impersonate="no" Return="check" />
  <CustomAction Id="SetCommit" Property="CommitUpgrade" Value="CAD" />
  <CustomAction Id="CommitUpgrade" BinaryRef="InstallerActions" DllEntry="CommitUpgrade" Execute="commit" Impersonate="no" Return="ignore" />
  <CustomAction Id="SetRepairService" Property="RepairUpgradeService" Value="CAD" />
  <CustomAction Id="RepairUpgradeService" BinaryRef="InstallerActions" DllEntry="RepairUpgradeService" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="SetClose" Property="CloseClients" Value="CAD" />
  <CustomAction Id="CloseClients" BinaryRef="InstallerActions" DllEntry="CloseClients" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="RollbackAuthorization" FileRef="ServiceUiExe" ExeCommand="ARGS--msi-rollback &quot;[STREAMLINK_TRANSACTION]&quot;" Execute="rollback" Impersonate="no" Return="check" />
  <CustomAction Id="ConfigureAuthorization" FileRef="ServiceUiExe" ExeCommand="ARGS--msi-configure &quot;[UserSID]&quot; &quot;[STREAMLINK_TRANSACTION]&quot;" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="RemoveProjectionHost" BinaryRef="RustMaintenance" ExeCommand="ARGS--msi-remove-projection-host" Execute="commit" Impersonate="no" Return="ignore" />
  <CustomAction Id="CommitAuthorization" FileRef="ServiceUiExe" ExeCommand="ARGS--msi-commit &quot;[STREAMLINK_TRANSACTION]&quot;" Execute="commit" Impersonate="no" Return="ignore" />
  <CustomAction Id="VerifyReady" FileRef="ServiceUiExe" ExeCommand="ARGS--msi-ready" Execute="deferred" Impersonate="no" Return="check" />
  <CustomAction Id="LaunchApp" FileRef="LauncherExe" ExeCommand="ARGS" Execute="immediate" Impersonate="yes" Return="asyncNoWait" />
  <InstallExecuteSequence>
   <Custom Action="SetArpLocation" After="CostFinalize" />
   <!-- Resolve every deferred action's data after creating the transaction. -->
   <Custom Action="NewTransaction" Before="SetRollback" Condition="NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SetRollback" Before="RollbackUpgrade" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="RollbackUpgrade" Before="SetPrepare" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SetPrepare" Before="PrepareUpgrade" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="PrepareUpgrade" Before="StopServices" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="RollbackSnapshot" Before="SnapshotPrevious" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SnapshotPrevious" Before="InstallFiles" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SetClose" Before="CloseClients" Condition="REMOVE ~= &quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="CloseClients" Before="StopServices" Condition="REMOVE ~= &quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="RemoveProjectionHost" After="StopServices" Condition="REMOVE ~= &quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="RollbackAuthorization" After="InstallServices" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="ConfigureAuthorization" After="RollbackAuthorization" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SetRepairService" Before="RepairUpgradeService" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="RepairUpgradeService" After="RemoveExistingProducts" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="VerifyReady" After="RepairUpgradeService" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="CommitAuthorization" After="VerifyReady" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="SetCommit" After="CommitAuthorization" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
   <Custom Action="CommitUpgrade" After="SetCommit" Condition="NOT (REMOVE ~= &quot;ALL&quot;) AND NOT UPGRADINGPRODUCTCODE" />
  </InstallExecuteSequence>
  <UIRef Id="StreamLinkUI" />
 </Package>
</Wix>
'@
$ns='http://wixtoolset.org/schemas/v4/wxs';$manager=[Xml.XmlNamespaceManager]::new($xml.NameTable);$manager.AddNamespace('w',$ns)
function Node([string]$name,[hashtable]$attributes){$n=$xml.CreateElement($name,$ns);foreach($entry in $attributes.GetEnumerator()){if([string]$entry.Value -ne ''){$n.SetAttribute($entry.Key,[string]$entry.Value)}};return ,$n}
$package=$xml.DocumentElement.FirstChild;$package.SetAttribute('Name',$productName);$package.SetAttribute('Version',$MsiVersion);$package.SetAttribute('UpgradeCode',$upgrade)
if($ProductCode){
 $identity=[guid]::Empty
 if(-not[guid]::TryParse($ProductCode,[ref]$identity) -or $identity -eq [guid]::Empty){throw 'Invalid stable MSI product code'}
 # A revised, unpublished candidate keeps its ProductCode and is applied as a
 # standard MSI small update with REINSTALL=ALL REINSTALLMODE=vamus.
 $package.SetAttribute('ProductCode','{'+$identity.ToString('D').ToUpperInvariant()+'}')
}
if($AllowSameVersionUpgrade){
 if(-not $ProductCode){throw 'Same-version upgrades require an explicit product code'}
 $xml.SelectSingleNode('//w:MajorUpgrade',$manager).SetAttribute('AllowSameVersionUpgrades','yes')
}
$xml.SelectSingleNode('//w:MediaTemplate',$manager).SetAttribute('CompressionLevel',$Compression)
$programs=$xml.SelectSingleNode('//w:StandardDirectory[@Id="ProgramFiles64Folder"]',$manager)
$fragment=$xml.CreateDocumentFragment();$fragment.InnerXml=$directory.Replace('<Directory ','<Directory xmlns="'+$ns+'" ');$programs.AppendChild($fragment)|Out-Null
$install=$xml.SelectSingleNode('//w:Directory[@Id="INSTALLFOLDER"]',$manager);$feature=$xml.SelectSingleNode('//w:Feature',$manager)
$dirs=@{''=$install}
$all=@(Get-ChildItem -LiteralPath $BundleRoot -File -Recurse|Sort-Object FullName)
foreach($item in $all){
 $relative=[IO.Path]::GetRelativePath($BundleRoot,$item.FullName).Replace('\','/');$parent=[IO.Path]::GetDirectoryName($relative).Replace('\','/')
 if(-not $dirs.ContainsKey($parent)){
  $at='';$node=$install
  foreach($part in $parent.Split('/',[StringSplitOptions]::RemoveEmptyEntries)){$at=if($at){$at+'/'+$part}else{$part};if(-not $dirs.ContainsKey($at)){$id='D'+[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($at))).Substring(0,20);$child=Node 'Directory' @{Id=$id;Name=$part};$node.AppendChild($child)|Out-Null;$dirs[$at]=$child};$node=$dirs[$at]}
 }
 $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($relative))).Substring(0,24);$componentId='C'+$hash;$fileId='F'+$hash
 if($relative -eq 'ConWU.exe'){$fileId='LauncherExe'}elseif($relative -eq 'app/ConWU.exe'){$fileId='ServiceUiExe'}elseif($relative -eq 'app/ConWU.Service.exe'){$fileId='ServiceExe'}
 $component=Node 'Component' @{Id=$componentId;Guid='*';Bitness='always64'};$fileNode=Node 'File' @{Id=$fileId;Source=$item.FullName;KeyPath='yes'};$component.AppendChild($fileNode)|Out-Null
 # These official components are pinned to the same release across upgrades.
 # Never schedule an identical in-use driver for replacement/reboot. The app's
 # manifest verification still rejects a different or damaged existing file;
 # changing the pinned driver release requires an explicit migration policy.
 if($relative -in @('app/components/WinDivert64.sys','app/components/WinDivert.dll','app/components/wintun.dll')){$component.SetAttribute('NeverOverwrite','yes')}
 if($fileId -eq 'ServiceExe'){
  $startType=if($ValidationInstance){'demand'}else{'auto'}
  $serviceNode=Node 'ServiceInstall' @{Id='InstallNetworkService';Name=$service;DisplayName='ConWU Network';Type='ownProcess';Start=$startType;ErrorControl='normal';Account='LocalSystem';Vital='yes';Arguments=$validationArgs.Trim()};$component.AppendChild($serviceNode)|Out-Null
  $component.AppendChild((Node 'ServiceControl' @{Id='ControlNetworkService';Name=$service;Start='install';Stop='both';Remove='uninstall';Wait='yes'}))|Out-Null
 }
 if($fileId -eq 'LauncherExe'){
  $startupName=if($ValidationInstance){$service}else{'StreamLink'}
  # ConfigureAuthorization reconciles this MSI-owned entry with the preserved
  # autoStart preference; a fresh validation instance defaults to disabled.
  $component.AppendChild((Node 'RegistryValue' @{Root='HKLM';Key='Software\Microsoft\Windows\CurrentVersion\Run';Name=$startupName;Type='string';Value=('"[#LauncherExe]" '+$validationArgs+'--startup')}))|Out-Null
  foreach($value in @(@('ProductCode','[ProductCode]'),@('InstallLocation','[INSTALLFOLDER]'))){$component.AppendChild((Node 'RegistryValue' @{Root='HKLM';Key=$registryKey;Name=$value[0];Type='string';Value=$value[1]}))|Out-Null}
 }
 if($fileId -eq 'LauncherExe'){
  # Remove only the exact shortcuts previously installed for this instance.
  $oldName=if($ValidationInstance){'StreamLink Validation '+$ValidationInstance.Substring(0,8)}else{'StreamLink'}
  $component.AppendChild((Node 'RemoveFile' @{Id='OldDesktopShortcut';Directory='DesktopFolder';Name=($oldName+'.lnk');On='install'}))|Out-Null
  $component.AppendChild((Node 'RemoveFile' @{Id='OldMenuShortcut';Directory='LegacyApplicationMenuFolder';Name=($oldName+'.lnk');On='install'}))|Out-Null
  $component.AppendChild((Node 'RemoveFile' @{Id='OldUninstallShortcut';Directory='LegacyApplicationMenuFolder';Name=('卸载 '+$oldName+'.lnk');On='install'}))|Out-Null
  $component.AppendChild((Node 'RemoveFolder' @{Id='OldMenuFolder';Directory='LegacyApplicationMenuFolder';On='install'}))|Out-Null
  $component.AppendChild((Node 'Shortcut' @{Id='StartMenuApp';Directory='ApplicationMenuFolder';Name=$productName;Target='[#LauncherExe]';WorkingDirectory='INSTALLFOLDER';Arguments=$validationArgs.Trim();Icon='AppIcon';Advertise='no'}))|Out-Null
  $component.AppendChild((Node 'Shortcut' @{Id='DesktopApp';Directory='DesktopFolder';Name=$productName;Target='[#LauncherExe]';WorkingDirectory='INSTALLFOLDER';Arguments=$validationArgs.Trim();Icon='AppIcon';Advertise='no'}))|Out-Null
  $component.AppendChild((Node 'Shortcut' @{Id='StartMenuUninstall';Directory='ApplicationMenuFolder';Name='卸载 '+$productName;Target='[SystemFolder]msiexec.exe';Arguments='/x [ProductCode]';Icon='AppIcon';Advertise='no'}))|Out-Null
  $component.AppendChild((Node 'RemoveFolder' @{Id='RemoveApplicationMenu';Directory='ApplicationMenuFolder';On='uninstall'}))|Out-Null
 }
 $dirs[$parent].AppendChild($component)|Out-Null;$feature.AppendChild((Node 'ComponentRef' @{Id=$componentId}))|Out-Null
}
foreach($node in $xml.SelectNodes('//*')){foreach($attr in @($node.Attributes)){
  if($attr.Value -eq 'ICON'){$attr.Value=Join-Path $repo 'src/ConWU.App/Assets/conwu.ico'}elseif($attr.Value -eq 'ACTIONS'){$attr.Value=Join-Path $repo 'out/native/conwu-installer-actions.dll'}elseif($attr.Value -eq 'RUST_MAINTENANCE'){$attr.Value=Join-Path $BundleRoot 'app/ConWU.exe'}elseif($attr.Value -eq 'CAD'){$attr.Value='[INSTALLFOLDER]|'+$service+'|[STREAMLINK_TRANSACTION]|[ProductCode]'}elseif($attr.Value.StartsWith('ARGS')){$attr.Value=$validationArgs+$attr.Value.Substring(4)}elseif($attr.Value -eq 'DISPLAYVERSION'){$attr.Value=[string]$manifest.version}
}}
$notice="ConWU · 开源许可与第三方声明`n`nConWU 无需购买授权、激活或输入许可密钥。以下是软件及随包组件的开源使用条款。`n安装与更新会关闭当前版本的窗口并重启后台，保留配对和设备配置。卸载保留个人配置与共享驱动。`n`nConWU · MIT License`n`n"+(Get-Content -LiteralPath (Join-Path $repo 'LICENSE') -Raw)
$thirdParty=Join-Path $BundleRoot 'licenses'
if(Test-Path -LiteralPath $thirdParty){foreach($license in Get-ChildItem -LiteralPath $thirdParty -File|Sort-Object Name){
 if($license.Name -in @('StreamLink-MIT.txt','ConWU-MIT.txt')){continue}
 $notice+="`n`n------------------------------`n"+$license.Name+"`n`n"+(Get-Content -LiteralPath $license.FullName -Raw)
}}
$notice+="`n`n第三方许可证原文同时保存在 licenses；相应源码及来源说明位于 source。"
$rtf=[Text.StringBuilder]::new('{\rtf1\ansi\deff0 {\fonttbl {\f0 Microsoft YaHei;}}\f0\fs20 ')
foreach($character in $notice.ToCharArray()){
 $code=[int]$character
 if($character -eq "`n"){[void]$rtf.Append('\par ')}elseif($character -eq "`r"){continue}elseif($code -gt 127){$signed=if($code -gt 32767){$code-65536}else{$code};[void]$rtf.Append('\u'+[string]$signed+'?')}elseif($character -in '\','{','}'){[void]$rtf.Append('\'+$character)}else{[void]$rtf.Append($character)}
}
[void]$rtf.Append('}');$rtf.ToString()|Set-Content (Join-Path $work 'License.rtf') -Encoding ascii
if(([guid]$manifest.product).ToString('D') -ne ([guid]$upgrade).ToString('D')){throw 'MSI upgrade identity does not match the runtime marker'};
$xml.Save($file)
$artwork=Join-Path $work 'artwork'
& (Join-Path $repo 'scripts/Build-InstallerArtwork.ps1') -OutputDirectory $artwork | Out-Null
$ui=Join-Path $repo 'installer/ConWUUI.wxs'
& $wix build -arch x64 -culture zh-cn -ext WixToolset.UI.wixext -ext WixToolset.Util.wixext -I (Join-Path $repo 'installer') -d "StreamLinkArtwork=$artwork" -d "StreamLinkLicenseRtf=$(Join-Path $work 'License.rtf')" -o $OutputPath $file $ui > (Join-Path $work 'wix-build.log') 2>&1
if($LASTEXITCODE){throw ('MSI build failed: '+(Join-Path $work 'wix-build.log'))}
[ordered]@{version=$manifest.version;msiVersion=$MsiVersion;sourceCommit=(& git -C $repo rev-parse HEAD).Trim();service=$service;validationInstance=$ValidationInstance;upgradeCode=$upgrade;publisherSignature='UnsignedCandidate';sha256=(Get-FileHash -LiteralPath $OutputPath).Hash;files=$all.Count;installerUi='StreamLinkUI';installerUiSha256=(Get-FileHash -LiteralPath $ui).Hash;installerSidebarSha256=(Get-FileHash -LiteralPath (Join-Path $repo 'installer/Sidebar.wxi')).Hash;installerArtworkSourceSha256=(Get-FileHash -LiteralPath (Join-Path $repo 'scripts/Build-InstallerArtwork.ps1')).Hash}|ConvertTo-Json|Set-Content ($OutputPath+'.json') -Encoding utf8NoBOM
Write-Output $OutputPath
