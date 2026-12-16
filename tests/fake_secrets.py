"""Segredos falsos, montados em tempo de execução.

Nenhum arquivo do repositório contém um valor completo: assim a proteção de push do GitHub não
bloqueia o envio e o VulnRadar pode analisar o próprio código.
"""

FAKE = {
    "aws_access_key_id": "AKIA" + "Q7ZP2M4XN8RT5WJC",
    "aws_secret_access_key": "wJd8Kp2mQx7VbN4tRz6Y" + "hL9sFa3GcE5uTq1XoPiM",
    "github_token": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github_fine_grained": "github_pat_" + "11ABCDEFG0abcdefghij1234567890",
    "github_installation": "ghs_" + "123456_eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0.c2lnbmF0dXJl",
    "stripe_live_key": "sk_live_" + "51Hq8ZkT3mNvPw7RbYc2XdLf",
    "stripe_test_key": "sk_test_" + "4eC7jQ1sK9wErT6yUi2OpAs8",
    "google_api_key": "AIza" + "SyD4kQ9mZ2xV7bN1cR8tW5yH3jL6pF0gAeU",
    "private_key_header": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "private_key_body": "MIIEowIBAAKCAQEA0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78L",
}
