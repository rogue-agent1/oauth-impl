#!/usr/bin/env python3
"""OAuth 2.0: authorization code, PKCE, token refresh, JWT."""
import sys, hashlib, base64, json, os, time, hmac

class OAuthServer:
    def __init__(self):
        self.clients = {}; self.auth_codes = {}; self.tokens = {}
        self.secret = os.urandom(32)
    def register_client(self, client_id, client_secret, redirect_uri):
        self.clients[client_id] = {"secret":client_secret,"redirect":redirect_uri}
    def authorize(self, client_id, redirect_uri, state, code_challenge=None):
        if client_id not in self.clients: return {"error":"invalid_client"}
        code = base64.urlsafe_b64encode(os.urandom(24)).decode()
        self.auth_codes[code] = {"client":client_id,"challenge":code_challenge,"time":time.time()}
        return {"code":code,"state":state,"redirect":redirect_uri}
    def token(self, grant_type, code=None, client_id=None, client_secret=None, code_verifier=None):
        if grant_type == "authorization_code":
            auth = self.auth_codes.pop(code, None)
            if not auth: return {"error":"invalid_code"}
            if auth.get("challenge") and code_verifier:
                challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip("=")
                if challenge != auth["challenge"]: return {"error":"invalid_verifier"}
            access = self._create_jwt({"sub":client_id,"exp":time.time()+3600})
            refresh = base64.urlsafe_b64encode(os.urandom(32)).decode()
            self.tokens[refresh] = {"client":client_id}
            return {"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":3600}
        return {"error":"unsupported_grant_type"}
    def _create_jwt(self, payload):
        header = base64.urlsafe_b64encode(json.dumps({"alg":"HS256","typ":"JWT"}).encode()).decode().rstrip("=")
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        sig = base64.urlsafe_b64encode(hmac.new(self.secret,f"{header}.{body}".encode(),hashlib.sha256).digest()).decode().rstrip("=")
        return f"{header}.{body}.{sig}"

def main():
    server = OAuthServer()
    server.register_client("myapp", "secret123", "http://localhost/callback")
    verifier = base64.urlsafe_b64encode(os.urandom(32)).decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    auth = server.authorize("myapp", "http://localhost/callback", "xyz", challenge)
    print(f"  Auth code: {auth['code'][:20]}...")
    token = server.token("authorization_code", auth["code"], "myapp", "secret123", verifier)
    print(f"  Access token: {token['access_token'][:30]}...")
    print(f"  Refresh token: {token['refresh_token'][:20]}...")
    print(f"  Expires in: {token['expires_in']}s")

if __name__ == "__main__": main()
