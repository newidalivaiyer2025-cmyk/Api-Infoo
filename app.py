import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import binascii
import requests
from flask import Flask, jsonify, request
import threading
import time

from data_pb2 import AccountPersonalShowInfo
from google.protobuf.descriptor import FieldDescriptor
import uid_generator_pb2
import GetWishListItems_pb2 

# --- BASE64 DECODED DEVELOPER CREDENTIALS ---
# Encoded strings for tamper-resistance
_DEV_NAME_B64 = "REVWRUxPUEVSIC0gU1VOTlkgRkYgRVhQRVJJTUVOVA=="  # DEVELOPER - NAJMI FF EXPERIMENT
_DEV_TG_B64 = "VEcgVVNFUk5BTUU6IEBSZXp2aVBhbmVs"            # TG USERNAME: @NAJMI_ADMIN

DEVELOPER_INFO = {
    "developer": base64.b64decode(_DEV_NAME_B64).decode('utf-8'),
    "telegram": base64.b64decode(_DEV_TG_B64).decode('utf-8')
}

print(f"[{DEVELOPER_INFO['developer']} | {DEVELOPER_INFO['telegram']}]")

app = Flask(__name__)

jwt_tokens = {}
jwt_expiry = {}
jwt_lock = threading.Lock()

def proto_to_dict(message):
    """
    Safely converts protobuf to dict without relying on buggy 'label' attributes.
    """
    result = {}
    
    for field in getattr(message.DESCRIPTOR, 'fields', []):
        value = getattr(message, field.name)
        val_type = type(value).__name__
        
        if 'MapContainer' in val_type:
            map_result = {}
            for k, v in value.items():
                if hasattr(v, 'DESCRIPTOR'):
                    map_result[k] = proto_to_dict(v)
                elif isinstance(v, bytes):
                    map_result[k] = binascii.hexlify(v).decode('utf-8')
                else:
                    map_result[k] = v
            result[field.name] = map_result
            
        elif 'Repeated' in val_type:
            list_result = []
            for item in value:
                if hasattr(item, 'DESCRIPTOR'):
                    list_result.append(proto_to_dict(item))
                elif isinstance(item, bytes):
                    list_result.append(binascii.hexlify(item).decode('utf-8'))
                else:
                    list_result.append(item)
            result[field.name] = list_result
            
        elif hasattr(value, 'DESCRIPTOR'):
            result[field.name] = proto_to_dict(value)
            
        elif getattr(field, 'type', None) == 14: # 14 is FieldDescriptor.TYPE_ENUM
            try:
                result[field.name] = field.enum_type.values_by_number[value].name
            except:
                result[field.name] = value
                
        elif isinstance(value, bytes):
            result[field.name] = binascii.hexlify(value).decode('utf-8') if value else ""
            
        else:
            result[field.name] = value

    return result


def extract_token_from_response(data, region):
    """Safely extract JWT token from API response."""
    if not isinstance(data, dict):
        return None
    
    if "jwt_token" in data:
        return data["jwt_token"]
    if "token" in data:
        return data["token"]
        
    if data.get("success") is True and "token" in data:
        return data["token"]
    
    if region == "IND":
        if data.get('status') in ['success', 'live']:
            return data.get('token')
    elif region in ["BR", "US", "SAC", "BD", "PK", "VN", "ME", "TH"]:
        if 'token' in data:
            return data['token']
    else:
        if data.get('status') == 'success':
            return data.get('token')
    
    return None

def ensure_jwt_token_sync(region):
    """Ensure JWT token is available; fetch/refresh automatically using the new JWT API."""
    global jwt_tokens, jwt_expiry
    current_time = time.time()

    if region in jwt_tokens and current_time < jwt_expiry.get(region, 0):
        return jwt_tokens[region]

    with jwt_lock:
        if region in jwt_tokens and current_time < jwt_expiry.get(region, 0):
            return jwt_tokens[region]

        print(f"[JWT] Token missing or expired for region {region}. Fetching...")

        # Updated API endpoint provided
        url = "https://najmi-jwt-toekn-gen.vercel.app/api/get_jwt?guest_uid=4536993411&guest_password=EFDDEC1D960EF0C3E3153037E0A19BA06C5515067DCC2D405EBCB4C5400E27D9"

        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()

            data = response.json()
            token = extract_token_from_response(data, region)

            if token:
                jwt_tokens[region] = token
                jwt_expiry[region] = current_time + 300
                print(f"[JWT] Token updated successfully: {token[:50]}...")
                return token
            else:
                print(f"[JWT] Failed to extract token from response: {data}")

        except Exception as e:
            print(f"[JWT] Request error: {e}")

    return jwt_tokens.get(region)


def get_api_endpoint(region):
    endpoints = {
        "IND": "https://client.ind.freefiremobile.com/GetPlayerPersonalShow",
        "BR": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "US": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "SAC": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "BD": "https://clientbp.ggblueshark.com/GetPlayerPersonalShow",
        "ID": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "PK": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "VN": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "ME": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "TH": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "default": "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
    }
    return endpoints.get(region, endpoints["default"])

default_key = "Yg&tc%DEuh6%Zc^8"
default_iv = "6oyZDr22E3ychjM%"

def encrypt_aes(hex_data, key, iv):
    key = key.encode()[:16]
    iv = iv.encode()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(bytes.fromhex(hex_data), AES.block_size)
    encrypted_data = cipher.encrypt(padded_data)
    return binascii.hexlify(encrypted_data).decode()

def apis(idd, region):
    token = ensure_jwt_token_sync(region)
    if not token:
        raise Exception(f"Failed to get JWT token for region {region}")
    
    endpoint = get_api_endpoint(region)
    headers = {
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)',
        'Connection': 'Keep-Alive',
        'Expect': '100-continue',
        'Authorization': f'Bearer {token}',
        'X-Unity-Version': '2018.4.11f1',
        'X-GA': 'v1 1',
        'ReleaseVersion': 'OB54',
        'Content-Type': 'application/x-www-form-urlencoded',
    }
    
    try:
        data = bytes.fromhex(idd)
        response = requests.post(endpoint, headers=headers, data=data, timeout=10)
        response.raise_for_status()
        return response.content.hex()
    except requests.exceptions.RequestException as e:
        print(f"[API] Request to {endpoint} failed: {e}")
        raise



@app.route('/', methods=['GET'])
def home():
    import json

    dev_name = DEVELOPER_INFO['developer']
    telegram = DEVELOPER_INFO['telegram'].split(':')[-1].strip()
    telegram_url = "https://t.me/" + telegram.lstrip('@')

    html_content = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<meta name="theme-color" content="#080b18">
<title>Free Fire API | Premium</title>

<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">

<style>
:root {
    --bg:#080b18;
    --glass:rgba(255,255,255,.065);
    --border:rgba(255,255,255,.12);
    --text:#f8fafc;
    --muted:#8993ac;
    --blue:#6685ff;
    --cyan:#38d9ff;
    --green:#00e6a0;
}

* {
    margin:0;
    padding:0;
    box-sizing:border-box;
    -webkit-tap-highlight-color:transparent;
}

body {
    min-height:100vh;
    background:var(--bg);
    color:var(--text);
    font-family:'Outfit',sans-serif;
    padding:22px 16px 45px;
    overflow-x:hidden;
}

.bg {
    position:fixed;
    inset:0;
    z-index:-2;
    overflow:hidden;
}

.orb {
    position:absolute;
    width:280px;
    height:280px;
    border-radius:50%;
    filter:blur(100px);
    opacity:.35;
}

.orb.one {
    background:#5649ff;
    top:-100px;
    left:-100px;
}

.orb.two {
    background:#00b8db;
    bottom:5%;
    right:-130px;
}

.orb.three {
    background:#8b3dff;
    top:45%;
    left:25%;
    opacity:.12;
}

.grid-bg {
    position:fixed;
    inset:0;
    z-index:-1;
    opacity:.16;
    background-image:
    linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);
    background-size:35px 35px;
}

.container {
    max-width:510px;
    margin:auto;
}

.topbar {
    display:flex;
    justify-content:space-between;
    align-items:center;
    margin-bottom:28px;
}

.brand {
    display:flex;
    align-items:center;
    gap:11px;
}

.logo {
    width:44px;
    height:44px;
    border-radius:15px;
    background:linear-gradient(135deg,#7188ff,#8c48e9);
    display:grid;
    place-items:center;
    font-size:20px;
    box-shadow:0 8px 30px #536bff55;
}

.brand h2 {
    font-size:17px;
    font-weight:800;
    letter-spacing:.3px;
}

.brand small {
    color:var(--muted);
    font-size:11px;
}

.status {
    display:flex;
    align-items:center;
    gap:7px;
    border:1px solid #00e6a033;
    background:#00e6a011;
    padding:8px 11px;
    border-radius:30px;
    color:var(--green);
    font-size:11px;
}

.status-dot {
    width:7px;
    height:7px;
    background:var(--green);
    border-radius:50%;
    box-shadow:0 0 12px var(--green);
}

.hero {
    text-align:center;
    margin:35px 0 28px;
}

.hero-icon {
    width:78px;
    height:78px;
    margin:0 auto 18px;
    border-radius:25px;
    display:grid;
    place-items:center;
    font-size:33px;
    background:linear-gradient(135deg,#667eff33,#a04fff33);
    border:1px solid #ffffff20;
    box-shadow:0 15px 50px #536bff22;
}

.hero h1 {
    font-size:30px;
    line-height:1.2;
    font-weight:800;
}

.hero h1 span {
    background:linear-gradient(90deg,#8a9cff,#52dcff);
    -webkit-background-clip:text;
    color:transparent;
}

.hero p {
    color:var(--muted);
    font-size:13px;
    margin-top:10px;
    line-height:1.6;
}

.card {
    background:var(--glass);
    border:1px solid var(--border);
    border-radius:23px;
    padding:21px;
    margin-bottom:17px;
    backdrop-filter:blur(25px);
    -webkit-backdrop-filter:blur(25px);
    box-shadow:0 15px 45px #00000022;
}

.card-title {
    display:flex;
    align-items:center;
    gap:11px;
    margin-bottom:20px;
}

.card-icon {
    width:39px;
    height:39px;
    border-radius:13px;
    display:grid;
    place-items:center;
    background:#718aff20;
    color:#91a5ff;
}

.card-title h3 {
    font-size:16px;
}

.card-title p {
    color:var(--muted);
    font-size:11px;
    margin-top:3px;
}

label {
    display:block;
    color:#c4cce0;
    font-size:12px;
    margin:15px 0 9px;
}

.input-wrap {
    position:relative;
}

.input-wrap i {
    position:absolute;
    left:15px;
    top:50%;
    transform:translateY(-50%);
    color:#8394ff;
}

input,select {
    width:100%;
    height:52px;
    border:1px solid var(--border);
    outline:none;
    background:rgba(0,0,0,.22);
    color:white;
    border-radius:14px;
    padding:0 15px;
    font-family:inherit;
    font-size:14px;
    transition:.25s;
}

.input-wrap input {
    padding-left:43px;
}

input:focus,select:focus {
    border-color:#8195ff;
    box-shadow:0 0 0 3px #8195ff20;
}

select option {
    background:#151a2b;
    color:white;
}

.btn {
    width:100%;
    height:51px;
    border:0;
    border-radius:14px;
    margin-top:17px;
    font-family:inherit;
    font-size:14px;
    font-weight:700;
    color:white;
    background:linear-gradient(110deg,#657cff,#8d55e9);
    box-shadow:0 9px 25px #657cff33;
    cursor:pointer;
    transition:.2s;
}

.btn:active {
    transform:scale(.97);
}

.btn i {
    margin-right:8px;
}

.btn.secondary {
    background:rgba(255,255,255,.07);
    border:1px solid var(--border);
    box-shadow:none;
}

.api-row {
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:10px;
    background:#00000025;
    border:1px solid var(--border);
    padding:13px;
    border-radius:13px;
    margin-top:12px;
}

.api-row code {
    color:#a6b5ff;
    font-size:11px;
    overflow-wrap:anywhere;
}

.copy {
    background:#718aff20;
    border:0;
    color:#a6b5ff;
    padding:10px 12px;
    border-radius:10px;
    cursor:pointer;
}

.response {
    display:none;
    margin-top:18px;
}

.response-head {
    display:flex;
    justify-content:space-between;
    align-items:center;
    margin-bottom:12px;
    font-size:13px;
}

.response pre {
    white-space:pre-wrap;
    overflow-wrap:anywhere;
    max-height:350px;
    overflow:auto;
    background:#050813;
    border:1px solid var(--border);
    padding:15px;
    border-radius:14px;
    color:#9cf0c6;
    font:11px/1.7 monospace;
}

.loading {
    opacity:.6;
    pointer-events:none;
}

.dev {
    display:flex;
    align-items:center;
    gap:13px;
}

.dev-avatar {
    width:48px;
    height:48px;
    border-radius:16px;
    display:grid;
    place-items:center;
    font-size:20px;
    background:linear-gradient(135deg,#ffb45f,#f05c85);
}

.dev-info {
    flex:1;
    min-width:0;
}

.dev-info h3 {
    font-size:14px;
}

.dev-info p {
    color:var(--muted);
    font-size:11px;
    margin-top:4px;
}

.telegram {
    color:white;
    text-decoration:none;
    padding:11px 13px;
    border-radius:12px;
    background:#229ed9;
    font-size:12px;
    font-weight:700;
}

.footer {
    text-align:center;
    color:#65708b;
    font-size:11px;
    margin-top:28px;
    line-height:1.8;
}

.toast {
    position:fixed;
    bottom:25px;
    left:50%;
    transform:translate(-50%,100px);
    opacity:0;
    background:#20283c;
    border:1px solid var(--border);
    padding:13px 20px;
    border-radius:14px;
    font-size:12px;
    z-index:10;
    transition:.35s;
    white-space:nowrap;
}

.toast.show {
    transform:translate(-50%,0);
    opacity:1;
}

@media(max-width:380px) {
    .hero h1 {font-size:26px;}
    .card {padding:17px;}
    .telegram {padding:10px;}
}
</style>
</head>

<body>

<div class="bg">
    <div class="orb one"></div>
    <div class="orb two"></div>
    <div class="orb three"></div>
</div>
<div class="grid-bg"></div>

<div class="container">

    <header class="topbar">
        <div class="brand">
            <div class="logo"><i class="fa-solid fa-fire"></i></div>
            <div>
                <h2>FF API PRO</h2>
                <small>PLAYER INFORMATION SYSTEM</small>
            </div>
        </div>

        <div class="status">
            <span class="status-dot"></span>
            <span>ONLINE</span>
        </div>
    </header>

    <section class="hero">
        <div class="hero-icon">
            <i class="fa-solid fa-gamepad"></i>
        </div>
        <h1>FREE FIRE<br><span>PLAYER API</span></h1>
        <p>Premium Player Information & Wishlist<br>API Testing Dashboard</p>
    </section>

    <section class="card">
        <div class="card-title">
            <div class="card-icon"><i class="fa-solid fa-user"></i></div>
            <div>
                <h3>Player Information</h3>
                <p>Search player details using UID</p>
            </div>
        </div>

        <label>PLAYER UID</label>
        <div class="input-wrap">
            <i class="fa-solid fa-id-card"></i>
            <input id="uid" type="number" placeholder="Enter Free Fire UID">
        </div>

        <label>SELECT REGION</label>
        <select id="region">
            <option value="default">Default</option>
            <option value="IND">India</option>
            <option value="BD">Bangladesh</option>
            <option value="BR">Brazil</option>
            <option value="US">United States</option>
            <option value="SAC">SAC</option>
            <option value="ID">Indonesia</option>
            <option value="PK">Pakistan</option>
            <option value="VN">Vietnam</option>
            <option value="ME">Middle East</option>
            <option value="TH">Thailand</option>
        </select>

        <button class="btn" onclick="testAPI('info')">
            <i class="fa-solid fa-magnifying-glass"></i>
            GET PLAYER INFO
        </button>

        <button class="btn secondary" onclick="testAPI('wishlist')">
            <i class="fa-solid fa-heart"></i>
            GET WISHLIST
        </button>

        <div class="response" id="response">
            <div class="response-head">
                <strong><i class="fa-solid fa-code"></i> API RESPONSE</strong>
                <button class="copy" onclick="copyResponse()">
                    <i class="fa-regular fa-copy"></i> Copy
                </button>
            </div>
            <pre id="result"></pre>
        </div>
    </section>

    <section class="card">
        <div class="card-title">
            <div class="card-icon"><i class="fa-solid fa-link"></i></div>
            <div>
                <h3>API Endpoints</h3>
                <p>Quick access to API routes</p>
            </div>
        </div>

        <div class="api-row">
            <code id="infoUrl">/info?uid=123456789</code>
            <button class="copy" onclick="copyEndpoint('info')">
                <i class="fa-regular fa-copy"></i>
            </button>
        </div>

        <div class="api-row">
            <code id="wishUrl">/wishlist?uid=123456789</code>
            <button class="copy" onclick="copyEndpoint('wishlist')">
                <i class="fa-regular fa-copy"></i>
            </button>
        </div>
    </section>

    <section class="card">
        <div class="dev">
            <div class="dev-avatar">
                <i class="fa-solid fa-code"></i>
            </div>
            <div class="dev-info">
                <h3 id="devName">DEVELOPER</h3>
                <p id="devTelegram">Telegram Developer</p>
            </div>
            <a id="telegramLink" class="telegram" href="#" target="_blank">
                <i class="fa-brands fa-telegram"></i> JOIN
            </a>
        </div>
    </section>

    <footer class="footer">
        <p>FREE FIRE PLAYER API • PREMIUM EDITION</p>
        <p>Designed with Glassmorphism UI</p>
        <p>© 2026 All Rights Reserved</p>
    </footer>

</div>

<div class="toast" id="toast">Copied successfully!</div>

<script>
const devName = "__DEV_NAME__";
const telegram = "__TELEGRAM__";

document.getElementById("devName").textContent = devName;
document.getElementById("devTelegram").textContent = telegram;
document.getElementById("telegramLink").href =
    "https://t.me/" + telegram.replace("@","");

let lastResponse = "";

function toast(message) {
    const el = document.getElementById("toast");
    el.textContent = message;
    el.classList.add("show");
    setTimeout(() => el.classList.remove("show"), 2200);
}

function getUID() {
    return document.getElementById("uid").value.trim();
}

function getEndpoint(type) {
    const uid = getUID() || "123456789";
    const region = document.getElementById("region").value;
    return location.origin + "/" + type +
        "?uid=" + encodeURIComponent(uid) +
        "&region=" + encodeURIComponent(region);
}

async function testAPI(type) {
    const uid = getUID();

    if (!uid || !/^\d+$/.test(uid)) {
        toast("Please enter a valid UID!");
        return;
    }

    const card = document.querySelector(".card");
    const buttons = card.querySelectorAll(".btn");

    buttons.forEach(b => b.classList.add("loading"));

    const responseBox = document.getElementById("response");
    const result = document.getElementById("result");

    responseBox.style.display = "block";
    result.textContent = "Connecting to API...\nPlease wait.";

    try {
        const response = await fetch(getEndpoint(type));
        const data = await response.json();

        lastResponse = JSON.stringify(data, null, 2);
        result.textContent = lastResponse;

        if (!response.ok) {
            toast("API returned an error!");
        } else {
            toast("Data received successfully!");
        }
    } catch (error) {
        lastResponse = JSON.stringify({
            error: error.message
        }, null, 2);

        result.textContent = lastResponse;
        toast("Connection failed!");
    } finally {
        buttons.forEach(b => b.classList.remove("loading"));
    }
}

async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        toast("Copied successfully!");
    } catch(e) {
        toast("Copy unavailable!");
    }
}

function copyEndpoint(type) {
    copyText(getEndpoint(type));
}

function copyResponse() {
    if (lastResponse) copyText(lastResponse);
    else toast("No response available!");
}
</script>

</body>
</html>
"""

    html_content = html_content.replace(
        "__DEV_NAME__", json.dumps(dev_name)[1:-1]
    )
    html_content = html_content.replace(
        "__TELEGRAM__", json.dumps(telegram)[1:-1]
    )

    return html_content


@app.route('/info', methods=['GET'])
def get_player_info():
    try:
        uid = request.args.get('uid')
        region = request.args.get('region', 'default').upper()
        custom_key = request.args.get('key', default_key)
        custom_iv = request.args.get('iv', default_iv)
        
        if not uid:
            return jsonify({"error": "UID parameter is required"}), 400
        
        message = uid_generator_pb2.uid_generator()
        message.saturn_ = int(uid)
        message.garena = 1
        protobuf_data = message.SerializeToString()
        hex_data = binascii.hexlify(protobuf_data).decode()
        
        encrypted_hex = encrypt_aes(hex_data, custom_key, custom_iv)
        
        api_response = apis(encrypted_hex, region)
        if not api_response:
            return jsonify({"error": "Empty response from API"}), 400
        
        message = AccountPersonalShowInfo()
        message.ParseFromString(bytes.fromhex(api_response))
        
        result = proto_to_dict(message)
        return jsonify(result)
    
    except ValueError:
        return jsonify({"error": "Invalid UID format"}), 400
    except Exception as e:
        print(f"[ERROR] Processing request: {e}")
        return jsonify({"error": f"Failure to process the data: {str(e)}"}), 500

@app.route('/wishlist', methods=['GET'])
def get_wishlist_info():
    try:
        uid = request.args.get('uid')
        region = request.args.get('region', 'default').upper()
        custom_key = request.args.get('key', default_key)
        custom_iv = request.args.get('iv', default_iv)
        
        if not uid:
            return jsonify({"error": "UID parameter is required"}), 400

        req = GetWishListItems_pb2.CSGetWishListItemsReq()
        req.account_id = int(uid)
        
        protobuf_data = req.SerializeToString()
        hex_data = binascii.hexlify(protobuf_data).decode()
        encrypted_hex = encrypt_aes(hex_data, custom_key, custom_iv)
        
        base_endpoint = get_api_endpoint(region)
        wishlist_url = base_endpoint.replace("GetPlayerPersonalShow", "GetWishListItems")
        
        token = ensure_jwt_token_sync(region)
        headers = {
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)',
            'Connection': 'Keep-Alive',
            'Authorization': f'Bearer {token}',
            'X-Unity-Version': '2018.4.11f1',
            'X-GA': 'v1 1',
            'ReleaseVersion': 'OB54',
            'Content-Type': 'application/x-www-form-urlencoded',
        }

        response = requests.post(wishlist_url, headers=headers, data=bytes.fromhex(encrypted_hex), timeout=10)
        response.raise_for_status()
        resp_hex = response.content.hex()
        
        res = GetWishListItems_pb2.CSGetWishListItemsRes()
        res.ParseFromString(bytes.fromhex(resp_hex))
        
        result = proto_to_dict(res)
        
        return jsonify(result)

    except Exception as e:
        print(f"[ERROR] Wishlist request: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/favicon.ico')
def favicon():
    return '', 404

# ---------------- MAIN ----------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050)