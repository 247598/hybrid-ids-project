param(
    [string]$BaseUrl = "http://127.0.0.1:5000",
    [string]$AdminUser = "admin",
    [string]$AdminPassword = "YourAdminPassword",
    [string]$ModelDir = "C:\Users\loges\Downloads\FINAL_GRAPH_IDS\FINAL_GRAPH_IDS\models"
)

$ErrorActionPreference = "Stop"

Write-Host "Starting admin API test sequence..." -ForegroundColor Cyan
Write-Host "Base URL: $BaseUrl"

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession

function Invoke-Json {
    param(
        [string]$Uri,
        [string]$Method = "GET",
        [object]$BodyObj = $null
    )
    if ($null -ne $BodyObj) {
        $body = $BodyObj | ConvertTo-Json -Depth 12
        return Invoke-RestMethod -Uri $Uri -Method $Method -WebSession $session -ContentType "application/json" -Body $body
    }
    return Invoke-RestMethod -Uri $Uri -Method $Method -WebSession $session
}

Write-Host "`n[1/10] Login..." -ForegroundColor Yellow
Invoke-WebRequest -Uri "$BaseUrl/login" -Method GET -WebSession $session | Out-Null
Invoke-WebRequest `
    -Uri "$BaseUrl/login" `
    -Method POST `
    -WebSession $session `
    -ContentType "application/x-www-form-urlencoded" `
    -Body "username=$AdminUser&password=$AdminPassword" | Out-Null
Write-Host "Login request submitted."

Write-Host "`n[2/10] Health check..." -ForegroundColor Yellow
$health = Invoke-Json -Uri "$BaseUrl/api/health"
$health | ConvertTo-Json -Depth 8

Write-Host "`n[3/10] Read settings..." -ForegroundColor Yellow
$settingsBefore = Invoke-Json -Uri "$BaseUrl/api/admin/settings"
$settingsBefore | ConvertTo-Json -Depth 8

Write-Host "`n[4/10] Update settings..." -ForegroundColor Yellow
$settingsUpdate = @{
    risk_thresholds = @{ critical = 0.86; medium = 0.62 }
    alerts = @{ min_risk = "MEDIUM"; cooldown_seconds = 90 }
}
$settingsAfter = Invoke-Json -Uri "$BaseUrl/api/admin/settings" -Method PUT -BodyObj $settingsUpdate
$settingsAfter | ConvertTo-Json -Depth 8

Write-Host "`n[5/10] User management..." -ForegroundColor Yellow
$usersBefore = Invoke-Json -Uri "$BaseUrl/api/admin/users"
$usersBefore | ConvertTo-Json -Depth 8

$newUserBody = @{
    username = "analyst2"
    password = "Analyst2@123"
    role = "analyst"
}
try {
    $createdUser = Invoke-Json -Uri "$BaseUrl/api/admin/users" -Method POST -BodyObj $newUserBody
    $createdUser | ConvertTo-Json -Depth 8
} catch {
    Write-Warning "Create user may have failed (possibly already exists): $($_.Exception.Message)"
}

$updateUserBody = @{
    role = "analyst"
    password = "Analyst2@456"
}
try {
    $updatedUser = Invoke-Json -Uri "$BaseUrl/api/admin/users/analyst2" -Method PUT -BodyObj $updateUserBody
    $updatedUser | ConvertTo-Json -Depth 8
} catch {
    Write-Warning "Update user failed: $($_.Exception.Message)"
}

Write-Host "`n[6/10] Alert rules..." -ForegroundColor Yellow
$rulesBefore = Invoke-Json -Uri "$BaseUrl/api/admin/alert-rules"
$rulesBefore | ConvertTo-Json -Depth 10

$ruleUpdateBody = @{
    rules = @(
        @{
            enabled = $true
            attack_type = "Bot"
            risk = "MEDIUM"
            min_confidence = 0.80
            override_risk = "CRITICAL"
        }
    )
}
$rulesAfter = Invoke-Json -Uri "$BaseUrl/api/admin/alert-rules" -Method PUT -BodyObj $ruleUpdateBody
$rulesAfter | ConvertTo-Json -Depth 10

Write-Host "`n[7/10] Model versions + activation..." -ForegroundColor Yellow
$versionsBefore = Invoke-Json -Uri "$BaseUrl/api/admin/model-versions"
$versionsBefore | ConvertTo-Json -Depth 8

$registerVersionBody = @{
    model_dir = $ModelDir
    notes = "Current stable model"
}
try {
    $versionCreated = Invoke-Json -Uri "$BaseUrl/api/admin/model-versions" -Method POST -BodyObj $registerVersionBody
    $versionCreated | ConvertTo-Json -Depth 8
} catch {
    Write-Warning "Register model version failed: $($_.Exception.Message)"
}

$activateVersionBody = @{ model_dir = $ModelDir }
try {
    $activated = Invoke-Json -Uri "$BaseUrl/api/admin/model-versions/activate" -Method POST -BodyObj $activateVersionBody
    $activated | ConvertTo-Json -Depth 8
} catch {
    Write-Warning "Activate model version failed: $($_.Exception.Message)"
}

Write-Host "`n[8/10] Analytics and drift..." -ForegroundColor Yellow
$analytics = Invoke-Json -Uri "$BaseUrl/api/analytics/summary"
$analytics | ConvertTo-Json -Depth 8

$drift = Invoke-Json -Uri "$BaseUrl/api/drift"
$drift | ConvertTo-Json -Depth 8

Write-Host "`n[9/10] Detection test..." -ForegroundColor Yellow
$detectBody = @{
    features = @(120,5,900,30,20,200,10,15,8,2,9,1,4,2,50,4,30,5,40,2)
}
$detectOut = Invoke-Json -Uri "$BaseUrl/api/detect" -Method POST -BodyObj $detectBody
$detectOut | ConvertTo-Json -Depth 8

Write-Host "`n[10/10] Optional cleanup user (analyst2)..." -ForegroundColor Yellow
try {
    $deleteRes = Invoke-Json -Uri "$BaseUrl/api/admin/users/analyst2" -Method DELETE
    $deleteRes | ConvertTo-Json -Depth 8
} catch {
    Write-Warning "Cleanup delete skipped/failed: $($_.Exception.Message)"
}

Write-Host "`nAdmin API tests completed." -ForegroundColor Green
