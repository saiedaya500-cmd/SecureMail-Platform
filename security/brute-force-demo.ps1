# Demo locale : simule un brute force sur un utilisateur fictif de SecureMail.
# Resultat attendu : 401 (refuse) cinq fois, puis 429 (bloque).
$url = "http://localhost:5000/login"
$jar = New-TemporaryFile

try {
    # Comme un vrai attaquant, on recupere d'abord la session et le jeton CSRF.
    $page = (curl.exe -s -c $jar.FullName $url) -join "`n"
    if ($page -notmatch 'name="csrf_token" value="([^"]+)"') {
        throw "Jeton CSRF introuvable : SecureMail est-il demarre ?"
    }
    $token = $Matches[1]

    foreach ($i in 1..40) {
        $code = curl.exe -s -o NUL -w "%{http_code}" -b $jar.FullName `
            -d "username=demo-attaque" -d "password=essai$i" `
            --data-urlencode "csrf_token=$token" $url
        Write-Host "Essai $i : HTTP $code"
        Start-Sleep -Milliseconds 500
    }
}
finally {
    Remove-Item $jar.FullName
}
