"""Checks what the identity provider sends."""
import jwt

KEYS = jwt.PyJWKClient("https://id.example.com/keys")


def read_id_token(token):
    key = KEYS.get_signing_key_from_jwt(token)
    return jwt.decode(token, key.key, algorithms=["RS256"], audience="shop", issuer="https://id.example.com")
