#requires -version 3.0
<#
为指定文件夹下所有 .exe 创建或删除防火墙规则（管理员权限运行）
规则 DisplayName 格式：Blocked [文件夹路径] 方向 - 程序完整路径
删除时根据 DisplayName 中包含的文件夹路径进行匹配并批量删除。

优化改进：
1. 添加参数验证（ValidateScript）确保文件夹存在
2. 使用 [CmdletBinding()] 支持 -Verbose 参数
3. 改进错误处理，使用 try/catch 捕获异常
4. 使用 -ErrorAction Stop 确保错误被正确捕获
5. 使用哈希表参数传递提高可读性
6. 添加成功/失败统计信息
7. 使用 -like 进行安全的字符串匹配（避免正则注入）
8. 添加彩色输出提高可读性
9. 使用 ForEach-Object -Process 进行批量处理
10. 添加进度反馈和用户友好的界面
11. 添加 -Name 参数支持（更可靠的规则标识）
12. 使用 Write-Progress 显示实时进度
13. 改进规则删除逻辑（优先使用 -Name 参数）
14. 添加异步支持（使用后台作业并行处理）
15. 添加 UNC 路径验证
16. 改进规则名称生成（使用 SHA256 哈希处理特殊字符）
17. 添加后台作业完成后的清理函数
#>


# 检查管理员权限
If (-not ([bool] (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
    Write-Error "请以管理员权限运行此脚本。"
    exit 1
}

# 检查 NetSecurity 模块是否可用
if (-not (Get-Module -ListAvailable -Name NetSecurity)) {
    Write-Error "NetSecurity 模块不可用。请确保安装了 Windows 功能：'RSAT-Feature-Tools-NetSecurity'"
    exit 1
}

function Create-FolderFirewallRules {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({
                if (-not (Test-Path -LiteralPath $_ -PathType Container)) {
                    throw "指定的文件夹不存在：$_"
                }
                if ($_ -match '^\\\\') {
                    throw "不支持网络路径（UNC），请使用本地路径"
                }
                $true
            })]
        [string]$FolderPath,
        
        [Parameter(Mandatory = $false)]
        [switch]$AsJob,
        
        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    try {
        $resolved = Resolve-Path -LiteralPath $FolderPath -ErrorAction Stop
        $folderDisplay = $resolved.ProviderPath.TrimEnd('\')
        
        Write-Verbose "正在扫描文件夹：$folderDisplay"
        
        $exeFiles = Get-ChildItem -LiteralPath $folderDisplay -Recurse -Filter *.exe -File -ErrorAction Stop
        
        if (-not $exeFiles) {
            Write-Host "未在 $folderDisplay 找到任何 .exe 文件。"
            return
        }
        
        $totalFiles = $exeFiles.Count
        Write-Host "找到 $totalFiles 个 .exe 文件，正在创建防火墙规则..."

        # 如果启用 DryRun 模式
        if ($DryRun) {
            Write-Host "`n=== DryRun 模式 - 不会实际创建规则 ===" -ForegroundColor Yellow
            foreach ($file in $exeFiles) {
                foreach ($dir in @('Inbound', 'Outbound')) {
                    $displayName = "Blocked [$folderDisplay] $dir - $($file.FullName)"
                    Write-Host "[模拟] 将创建规则: $displayName"
                }
            }
            Write-Host "====================================`n" -ForegroundColor Yellow
            return
        }

        # 如果启用异步模式
        if ($AsJob) {
            Write-Host "正在使用异步模式创建防火墙规则..."
            return Create-FirewallRulesAsync -ExeFiles $exeFiles -FolderDisplay $folderDisplay -Action "Create"
        }
        
        $successCount = 0
        $errorCount = 0
        $currentIndex = 0

        $exeFiles | ForEach-Object -Process {
            $currentIndex++
            $file = $_
            $programPath = $file.FullName
            # 使用哈希生成更安全的规则名称（处理特殊字符）
            $nameHash = (Get-FileHash -Algorithm SHA256 $file.FullName).Hash.Substring(0, 8)
            $ruleNameBase = "Blocked_$($file.BaseName)_$($file.Directory.Name)_$nameHash"
            # 限制规则名称长度（最多 256 字符）
            if ($ruleNameBase.Length -gt 200) {
                $ruleNameBase = $ruleNameBase.Substring(0, 200)
            }
            
            foreach ($dir in @('Inbound', 'Outbound')) {
                $displayName = "Blocked [$folderDisplay] $dir - $programPath"
                $ruleName = "$ruleNameBase_$dir"
                
                # 显示进度
                Write-Progress -Activity "创建防火墙规则" -Status "正在处理: $($file.Name)" -PercentComplete (($currentIndex / $totalFiles) * 100)
                
                try {
                    # 先尝试使用-Name精确删除，再用DisplayName删除
                    Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
                    Remove-NetFirewallRule -DisplayName $displayName -ErrorAction SilentlyContinue
                    
                    if ($PSCmdlet.ShouldProcess($programPath, "Create firewall rule: $displayName")) {
                        $ruleParams = @{
                            Name        = $ruleName
                            DisplayName = $displayName
                            Direction   = $dir
                            Action      = 'Block'
                            Program     = $programPath
                            Profile     = 'Any'
                            Enabled     = 'True'
                            ErrorAction = 'Stop'
                        }
                        New-NetFirewallRule @ruleParams | Out-Null
                        Write-Host "创建规则：$displayName" -ForegroundColor Green
                        $successCount++
                    }
                }
                catch {
                    Write-Warning "创建规则失败：$displayName - $($_.Exception.Message)"
                    $errorCount++
                }
            }
        }
        Write-Progress -Activity "创建防火墙规则" -Completed

        Write-Host ""
        Write-Host "完成：成功创建 $successCount 条规则，失败 $errorCount 条。" -ForegroundColor Cyan
    }
    catch {
        Write-Error "处理文件夹时发生错误：$($_.Exception.Message)"
    }
}

# 异步创建防火墙规则的辅助函数
function Create-FirewallRulesAsync {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo[]]$ExeFiles,
        
        [Parameter(Mandatory = $true)]
        [string]$FolderDisplay,
        
        [Parameter(Mandatory = $true)]
        [ValidateSet("Create", "Remove")]
        [string]$Action
    )
    
    $totalFiles = $ExeFiles.Count
    $jobName = "FirewallRule_$($Action)_$((Get-Date).ToString('yyyyMMdd_HHmmss'))"
    
    Write-Verbose "启动后台作业：$jobName"
    Write-Host "正在处理 $totalFiles 个文件..."
    
    # 启动后台作业
    $job = Start-Job -Name $jobName -ScriptBlock {
        param($exeFiles, $folderDisplay, $action)
        
        $successCount = 0
        $errorCount = 0
        $currentIndex = 0
        
        foreach ($file in $exeFiles) {
            $currentIndex++
            
            $programPath = $file.FullName
            $nameHash = (Get-FileHash -Algorithm SHA256 $file.FullName).Hash.Substring(0, 8)
            $ruleNameBase = "Blocked_$($file.BaseName)_$($file.Directory.Name)_$nameHash"
            
            foreach ($dir in @('Inbound', 'Outbound')) {
                $displayName = "Blocked [$folderDisplay] $dir - $programPath"
                $ruleName = "$ruleNameBase_$dir"
                
                try {
                    if ($action -eq "Create") {
                        # 先尝试使用-Name精确删除，再用DisplayName删除
                        Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
                        Remove-NetFirewallRule -DisplayName $displayName -ErrorAction SilentlyContinue
                        
                        $ruleParams = @{
                            Name        = $ruleName
                            DisplayName = $displayName
                            Direction   = $dir
                            Action      = 'Block'
                            Program     = $programPath
                            Profile     = 'Any'
                            Enabled     = 'True'
                            ErrorAction = 'Stop'
                        }
                        New-NetFirewallRule @ruleParams | Out-Null
                        Write-Verbose "创建规则：$displayName"
                        $successCount++
                    } else {
                        # 删除规则
                        $ruleNameToRemove = "$ruleNameBase_$dir"
                        Remove-NetFirewallRule -Name $ruleNameToRemove -ErrorAction SilentlyContinue
                        Remove-NetFirewallRule -DisplayName $displayName -ErrorAction SilentlyContinue
                        $successCount++
                    }
                }
                catch {
                    Write-Warning "创建规则失败：$displayName - $($_.Exception.Message)"
                    $errorCount++
                }
            }
        }
        
        return [PSCustomObject]@{
            SuccessCount = $successCount
            ErrorCount   = $errorCount
            TotalFiles   = $exeFiles.Count
            Action       = $action
        }
    } -ArgumentList $ExeFiles, $FolderDisplay, $Action
    
    Write-Host "后台作业已启动，作业ID：$($job.ID)"
    Write-Host "使用 'Receive-Job -Id $($job.ID)' 查看输出"
    Write-Host "使用 'Wait-Job -Id $($job.ID)' 等待完成"
    Write-Host "使用 'Remove-Job -Id $($job.ID)' 清理作业"
    
    # 返回作业对象供调用者管理
    return $job
}

# 清理完成的后台作业
function Remove-CompletedJob {
    param(
        [Parameter(Mandatory = $true)]
        $Job
    )
    
    if ($Job.State -eq 'Completed') {
        Remove-Job -Job $Job
        Write-Verbose "已清理完成的作业：$($Job.Name)"
    }
}

function Remove-FolderFirewallRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({
                if (-not (Test-Path -LiteralPath $_ -PathType Container)) {
                    throw "指定的文件夹不存在：$_"
                }
                if ($_ -match '^\\\\') {
                    throw "不支持网络路径（UNC），请使用本地路径"
                }
                $true
            })]
        [string]$FolderPath,
        
        [Parameter(Mandatory = $false)]
        [switch]$AsJob
    )

    try {
        $resolved = Resolve-Path -LiteralPath $FolderPath -ErrorAction Stop
        $folderDisplay = $resolved.ProviderPath.TrimEnd('\')
        
        Write-Verbose "正在搜索匹配的规则..."
        
        # 使用 -like 进行安全的字符串匹配，避免正则表达式注入风险
        $matched = Get-NetFirewallRule | Where-Object { $_.DisplayName -like "*[$folderDisplay]*" }

        if (-not $matched -or $matched.Count -eq 0) {
            Write-Host "未找到匹配规则：DisplayName 包含 [$folderDisplay]"
            return
        }

        Write-Host "找到 $($matched.Count) 条规则，正在删除..."
        
        # 如果启用异步模式
        if ($AsJob) {
            Write-Host "正在使用异步模式删除防火墙规则..."
            return Remove-FirewallRulesAsync -MatchedRules $matched -FolderDisplay $folderDisplay
        }
        
        $deleteCount = 0
        $errorCount = 0
        $currentIndex = 0

        $matched | ForEach-Object -Process {
            $currentIndex++
            $progressPercent = [int](($currentIndex / $matched.Count) * 100)
            Write-Progress -Activity "删除防火墙规则" -Status "正在删除: $($_.DisplayName)" -PercentComplete $progressPercent
            
            try {
                # 使用-Name参数删除（更可靠），如果不存在则用DisplayName
                if ($_.Name) {
                    Remove-NetFirewallRule -Name $_.Name -ErrorAction Stop
                } else {
                    Remove-NetFirewallRule -DisplayName $_.DisplayName -ErrorAction Stop
                }
                Write-Verbose "已删除规则：$($_.DisplayName)"
                $deleteCount++
            }
            catch {
                Write-Warning "删除规则失败：$($_.DisplayName) - $($_.Exception.Message)"
                $errorCount++
            }
        }
        Write-Progress -Activity "删除防火墙规则" -Completed

        Write-Host ""
        Write-Host "完成：成功删除 $deleteCount 条规则，失败 $errorCount 条。" -ForegroundColor Cyan
    }
    catch {
        Write-Error "删除规则时发生错误：$($_.Exception.Message)"
    }
}

# 异步删除防火墙规则的辅助函数
function Remove-FirewallRulesAsync {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $MatchedRules,
        
        [Parameter(Mandatory = $true)]
        [string]$FolderDisplay
    )
    
    $totalRules = $MatchedRules.Count
    $jobName = "FirewallRule_Remove_$((Get-Date).ToString('yyyyMMdd_HHmmss'))"
    
    Write-Verbose "启动后台作业：$jobName"
    Write-Host "正在删除 $totalRules 条规则..."
    
    # 启动后台作业
    $job = Start-Job -Name $jobName -ScriptBlock {
        [CmdletBinding()]
        param($matchedRules, $folderDisplay)
        
        $deleteCount = 0
        $errorCount = 0
        $currentIndex = 0
        
        foreach ($rule in $matchedRules) {
            $currentIndex++
            $progressPercent = [int](($currentIndex / $matchedRules.Count) * 100)
            Write-Progress -Activity "删除防火墙规则" -Status "正在删除: $($rule.DisplayName)" -PercentComplete $progressPercent
            
            try {
                # 使用-Name参数删除（更可靠），如果不存在则用DisplayName
                if ($rule.Name) {
                    Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
                } else {
                    Remove-NetFirewallRule -DisplayName $rule.DisplayName -ErrorAction Stop
                }
                Write-Verbose "已删除规则：$($rule.DisplayName)"
                $deleteCount++
            }
            catch {
                Write-Warning "删除规则失败：$($rule.DisplayName) - $($_.Exception.Message)"
                $errorCount++
            }
        }
        Write-Progress -Activity "删除防火墙规则" -Completed
        
        return [PSCustomObject]@{
            DeleteCount = $deleteCount
            ErrorCount  = $errorCount
            TotalRules  = $matchedRules.Count
        }
    } -ArgumentList $MatchedRules, $FolderDisplay
    
    Write-Host "后台作业已启动，作业ID：$($job.ID)"
    Write-Host "使用 'Receive-Job -Id $($job.ID)' 查看输出"
    Write-Host "使用 'Wait-Job -Id $($job.ID)' 等待完成"
    Write-Host "使用 'Remove-Job -Id $($job.ID)' 清理作业"
    
    # 返回作业对象供调用者管理
    return $job
}

# 交互菜单函数（使用方向键选择）
function Show-Menu {
    param(
        [string]$Title,
        [string[]]$Options
    )
    
    Write-Host ""
    Write-Host $Title -ForegroundColor Cyan
    Write-Host ""
    
    $selectedIndex = 0
    
    while ($true) {
        # 清除当前行并重新绘制菜单
        $cursorPos = $host.UI.RawUI.CursorPosition
        $cursorPos.Y = $cursorPos.Y - $Options.Count - 3
        $host.UI.RawUI.CursorPosition = $cursorPos
        
        for ($i = 0; $i -lt $Options.Count; $i++) {
            if ($i -eq $selectedIndex) {
                Write-Host "> $($Options[$i])" -ForegroundColor Yellow
            }
            else {
                Write-Host "  $($Options[$i])"
            }
        }
        
        # 读取按键
        $key = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
        
        # 处理方向键
        switch ($key.VirtualKeyCode) {
            38 {
                # 上箭头
                if ($selectedIndex -gt 0) { $selectedIndex-- }
            }
            40 {
                # 下箭头
                if ($selectedIndex -lt $Options.Count - 1) { $selectedIndex++ }
            }
            13 {
                # Enter
                return $selectedIndex
            }
            27 {
                # Escape
                return -1
            }
        }
    }
}

# 主循环（使用控制变量以便正确退出）
$running = $true
while ($running) {
    # 清屏
    Clear-Host
    
    Write-Host "========================================"
    Write-Host "        防火墙规则管理工具"
    Write-Host "========================================"
    
    $menuOptions = @(
        "创建规则 — 禁止文件夹下所有程序联网",
        "创建规则（异步） — 后台创建防火墙规则",
        "删除规则 — 删除之前为该文件夹创建的规则",
        "删除规则（异步） — 后台删除防火墙规则",
        "退出"
    )
    
    $choice = Show-Menu -Title "请选择功能" -Options $menuOptions
    
    switch ($choice) {
        0 {
            $folder = Read-Host "请输入目标文件夹（绝对路径，例如 D:\）"
            if ($folder) { 
                Create-FolderFirewallRules -FolderPath $folder -Verbose:$false
            }
            Write-Host "`n按任意键返回菜单..." -ForegroundColor Gray
            $null = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
        }
        1 {
            $folder = Read-Host "请输入目标文件夹（绝对路径，例如 D:\）"
            if ($folder) { 
                Create-FolderFirewallRules -FolderPath $folder -AsJob -Verbose:$false
            }
            Write-Host "`n按任意键返回菜单..." -ForegroundColor Gray
            $null = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
        }
        2 {
            $folder = Read-Host "请输入要删除规则的文件夹（绝对路径，例如 D:\）"
            if ($folder) { 
                Remove-FolderFirewallRules -FolderPath $folder -Verbose:$false
            }
            Write-Host "`n按任意键返回菜单..." -ForegroundColor Gray
            $null = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
        }
        3 {
            $folder = Read-Host "请输入要删除规则的文件夹（绝对路径，例如 D:\）"
            if ($folder) { 
                Remove-FolderFirewallRules -FolderPath $folder -AsJob -Verbose:$false
            }
            Write-Host "`n按任意键返回菜单..." -ForegroundColor Gray
            $null = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
        }
        -1 {
            $running = $false
            Write-Host "感谢使用！" -ForegroundColor Yellow
        }
        default { 
            Write-Host "无效选择，请重试。" -ForegroundColor Red
            Start-Sleep -Milliseconds 500
        }
    }
}
