param(
    [string]$OutputPath = ".\\veeam-api-password.enc"
)

if (Test-Path -LiteralPath $OutputPath) {
    throw "Refusing to overwrite existing file: $OutputPath"
}

$securePassword = Read-Host "Enter the Veeam API password" -AsSecureString
$encryptedPassword = ConvertFrom-SecureString -SecureString $securePassword

Set-Content -LiteralPath $OutputPath -Value $encryptedPassword -Encoding ASCII
Write-Host "Encrypted password written to $OutputPath"
Write-Host "This file is only decryptable by the same Windows user on this machine."