import os

API_KEY = os.environ["SHOP_API_KEY"]
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "10"))
GATEWAY_URL = os.environ.get("GATEWAY_URL", "https://gateway.invalid")
