import jwt
from jwt import PyJWKClient
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import RedirectResponse, FileResponse
import requests

app = FastAPI()

CLIENT_ID = "8c0f649d0db4831ed7c9"
CLIENT_SECRET = "e9df2d270f3d3edc7049db321a3ae814f3b190ac"
CASDOOR_URL = "http://localhost:8000"
REDIRECT_URI = "https://localhost/callback"


@app.get("/")
def read_root():
    return FileResponse("index.html")


@app.get("/login")
def login():
    auth_url = f"{CASDOOR_URL}/login/oauth/authorize?client_id={CLIENT_ID}&response_type=code&redirect_uri={REDIRECT_URI}&scope=openid profile email"
    return RedirectResponse(auth_url)


@app.get("/callback")
def callback(code: str, response: Response):
    token_url = f"{CASDOOR_URL}/api/login/oauth/access_token"
    data = {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": REDIRECT_URI
    }
    res = requests.post(token_url, data=data).json()

    access_token = res.get("access_token")
    if not access_token:
        raise HTTPException(status_code=401, detail="Unauthorized")


    response = RedirectResponse(url="/")
    response.set_cookie(key="auth_token", value=access_token)
    return response


JWKS_URL = f"{CASDOOR_URL}/.well-known/jwks"
jwks_client = PyJWKClient(JWKS_URL)


@app.get("/user-info")
def get_user_info(request: Request):
    token = request.cookies.get("auth_token")
    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized: No token provided")

    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)

        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            options={"verify_aud": False}
        )

        return {"status": "success", "message": "Signature is valid", "user": payload}

    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Unauthorized: Token has expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Unauthorized: Invalid token signature ({str(e)})")