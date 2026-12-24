import ipaddress
import json
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

# Dùng danh sách hậu tố đi kèm thư viện, không gửi request ra mạng
_TLD = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

SHORTENERS = set("""bit.ly bitly.com goo.gl t.co tinyurl.com ow.ly is.gd v.gd buff.ly
cutt.ly cutt.us rebrand.ly t.ly s.id rb.gy shorturl.at tiny.cc bit.do lnkd.in db.tt
qr.ae adf.ly j.mp u.to x.co po.st bc.vc q.gs qr.net""".split())

FREE_HOSTS = (
    "github.io", "firebaseapp.com", "web.app", "weebly.com", "wixsite.com",
    "blogspot.com", "000webhostapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "sites.google.com", "forms.gle",
    # Bổ sung từ phân tích false negative 2026
    "gitbook.io", "framer.app", "godaddysites.com", "onrender.com",
    "trycloudflare.com", "systeme.io", "wasmer.app", "square.site",
    "azurewebsites.net", "rehost.page", "typedream.app",
)

SUSPICIOUS_WORDS = """login verify signin bank account update secure confirm password
billing support webscr ebayisapi bonus free lucky gift crypto wallet otp xacthuc
xacminh dangnhap nhanqua trungthuong khuyenmai vayvon appeal""".split()

SUSPICIOUS_TLDS = set(
    "cc xyz tk top gq ml cf ga ru pw work click zip mov buzz icu vip shop sbs homes help ly ss".split()
)

# Danh sách thương hiệu cốt lõi dự phòng (kết hợp với domain_rules.json)
TARGET_BRAND_KEYWORDS = {
    "roblox", "hsbc", "instagram", "walmart", "facebook", "coinbase",
    "binance", "netflix", "amazon", "paypal", "microsoft", "apple",
    "google", "trezor", "metamask", "kraken", "steam", "dhl", "usps", "aramex",
}

# Đọc toàn bộ danh sách tên miền từ domain_rules.json
_RULES_PATH = Path(__file__).resolve().parent / "domain_rules.json"


def _load_domain_rules() -> dict:
    if _RULES_PATH.exists():
        with open(_RULES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


DOMAIN_RULES = _load_domain_rules()
BRANDS = {k: set(v) for k, v in DOMAIN_RULES.get("brands", {}).items()}
SUBDOMAIN_BRAND_ALLOWLIST = set(DOMAIN_RULES.get("subdomain_brand_allowlist", []))

RISKY_EXT = (
    ".exe", ".apk", ".scr", ".bat", ".msi", ".js", ".vbs", ".jar", ".zip", ".rar", ".iso"
)

REDIRECT_KEYS = {
    "url", "redirect", "redirect_url", "redirect_uri", "next", "return", "goto", "dest"
}

GAMBLING_WORDS = (
    "kubet", "nhacai", "cacuoc", "ca-cuoc", "taixiu", "tai-xiu",
    "nohu", "no-hu", "banca", "ban-ca", "lode", "lo-de", "xoso",
    "xo-so", "casino", "slot", "poker", "baccarat", "sicbo",
    "88bet", "789bet", "hi88", "jun88", "new88", "shbet", "fb88",
    "w88", "m88", "fun88", "188bet", "1xbet", "bet88", "win88",
    "sunwin", "go88", "hitclub", "b52club", "rikvip", "bty", "8xbet", "cubet",
)

# Các từ ngắn dễ trùng chuỗi con -> chỉ khớp nguyên từ (token)
SHORT_GAMBLING_WORDS = {"slot", "lode", "banca", "m88", "w88", "nohu", "bty"}


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def parse_ip(host: str):
    """Nhận diện IPv4, IPv6, IP dạng số thập phân hoặc hex."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}|(0x[0-9a-f]+\.){3}0x[0-9a-f]+", host):
        return True
    return None


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


def strip_scheme_and_www(url: str) -> str:
    """Bỏ http://, https:// và www. ở đầu để tránh lệch dữ liệu giữa train và predict."""
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", url, flags=re.I)
    s = re.sub(r"^www\.", "", s, flags=re.I)
    return s.rstrip("/")


def is_gambling_url(url: str) -> bool:
    """Kiểm tra dấu hiệu cờ bạc / cá độ trực tuyến qua tên miền & đường dẫn."""
    clean = strip_scheme_and_www(str(url).strip()).lower()
    tokens = set(re.split(r"[\W_]+", clean))
    for w in GAMBLING_WORDS:
        if w in SHORT_GAMBLING_WORDS:
            found = w in tokens
        elif "-" in w:
            found = bool(re.search(rf"(?<![a-z]){w}(?![a-z])", clean))
        else:
            found = w in clean
        if found:
            return True
    try:
        host = (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return False
    return bool(
        re.search(r"(^|[.\-_])(bet|bong|keo|soi|slot|nohu)\d+|\d+(bet|club|win)([.\-_]|$)", host)
    )


SAFE_TYPOSQUAT_WORDS = {"apply", "ample", "apples", "clause"}


def _deleet(text: str, one_as: str = "l") -> str:
    table = str.maketrans({
        "0": "o",
        "1": one_as,
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    })
    return text.translate(table).replace("rn", "m").replace("vv", "w")


def extract_features(url: str) -> dict:
    raw = strip_scheme_and_www(str(url).strip())
    # Giữ khả năng parse nếu URL có scheme lồng (ví dụ http://https://...)
    parse_target = raw if re.match(r"^[a-z][a-z0-9+.\-]*://", raw, re.I) else "http://" + raw
    try:
        p = urlsplit(parse_target)
        host = (p.hostname or "").rstrip(".")
    except ValueError:
        p, host = urlsplit("http://invalid"), ""

    try:
        port = p.port
        bad_port = 0
    except ValueError:
        port, bad_port = None, 1

    clean = raw
    low = clean.lower()
    raw_low = raw.lower()
    path, query = p.path.lower(), p.query
    is_ip = parse_ip(host) is not None
    ext = _TLD(host)
    domain = "" if is_ip else ext.domain
    suffix = "" if is_ip else ext.suffix
    registered = f"{domain}.{suffix}" if domain and suffix else host
    subdomain = "" if is_ip else ext.subdomain
    params = parse_qsl(query, keep_blank_values=True)
    host_tokens = [t for t in re.split(r"[.\-_]", host) if t]
    tokens = [t for t in re.split(r"[\W_]+", low) if t]
    n = len(clean)
    digits = sum(c.isdigit() for c in clean)

    # Phát hiện giả mạo thương hiệu / typosquatting
    official = any(registered in d for d in BRANDS.values())
    ignore_brand_in_sub = registered in SUBDOMAIN_BRAND_ALLOWLIST
    brand_in_sub = brand_in_domain = brand_in_path = typosquat = 0
    sub_tokens = set(re.split(r"[\W_]+", subdomain.lower()))
    domain_tokens = set(re.split(r"[\W_]+", domain.lower()))
    path_tokens = set(re.split(r"[\W_]+", path.lower()))
    typo_candidates = {
        t for t in (sub_tokens | domain_tokens | {domain.lower()})
        if t and len(t) >= 5 and t not in SAFE_TYPOSQUAT_WORDS
    }
    deleet_l = {t: _deleet(t, "l") for t in typo_candidates}
    deleet_i = {t: _deleet(t, "i") for t in typo_candidates}
    for brand, domains in BRANDS.items():
        if registered in domains:
            continue
        # Thương hiệu ngắn (<= 6 ký tự như apple, zalo, momo) dễ trùng chuỗi con -> khớp theo token
        if len(brand) <= 6:
            if not ignore_brand_in_sub:
                brand_in_sub |= brand in sub_tokens
            brand_in_domain |= brand in domain_tokens
            brand_in_path |= brand in path_tokens
        else:
            if not ignore_brand_in_sub:
                brand_in_sub |= brand in subdomain.lower()
            brand_in_domain |= brand in domain.lower()
            brand_in_path |= brand in path
        if not official and len(brand) >= 5:
            for tok in typo_candidates:
                if tok == brand:
                    continue
                if deleet_l[tok] == brand or deleet_i[tok] == brand:
                    typosquat = 1
                    break
                if (tok in domain_tokens or tok == domain.lower()) and edit_distance(tok, brand) == 1:
                    typosquat = 1
                    break

        # 2 đặc trưng mới khắc phục điểm mù 2026
    is_free_host = any(host == h or host.endswith("." + h) for h in FREE_HOSTS)
    all_brands = TARGET_BRAND_KEYWORDS | set(BRANDS.keys())

    # Bỏ phần đuôi hosting miễn phí (vd: .github.io, .vercel.app) trước khi dò thương hiệu
    host_no_free_suffix = host.lower()
    for fh in FREE_HOSTS:
        if host_no_free_suffix.endswith("." + fh):
            host_no_free_suffix = host_no_free_suffix[: -(len(fh) + 1)]
            break
    target_for_brand = f"{host_no_free_suffix}{path}".lower()

    has_brand_keyword = any(b in target_for_brand for b in all_brands)
    has_suspicious_word = any(w in low for w in SUSPICIOUS_WORDS)
    is_free_host_with_brand = int(is_free_host and (has_brand_keyword or has_suspicious_word))

    # Chỉ dò trên domain + subdomain (không tính phần suffix như github.io)
    non_suffix_part = f"{subdomain}.{domain}".strip(".").lower()
    is_brand_cctld_spoof = int(
        (not official)
        and (not is_free_host)
        and any(b in non_suffix_part for b in all_brands)
        and (
            suffix.count(".") >= 1  # dạng .com.ss, .com.pt, .com.kz
            or suffix.split(".")[-1] in SUSPICIOUS_TLDS
        )
    )


    return {
        # Độ dài và ký tự
        "url_length": n,
        "hostname_length": len(host),
        "path_length": len(p.path),
        "query_length": len(query),
        "num_dots": clean.count("."),
        "num_hyphens": clean.count("-"),
        "num_hyphens_host": host.count("-"),
        "num_underscores": clean.count("_"),
        "num_slashes": clean.count("/"),
        "num_questionmarks": clean.count("?"),
        "num_equals": clean.count("="),
        "num_ampersands": clean.count("&"),
        "num_percent": clean.count("%"),
        "num_digits": digits,
        "digit_ratio": round(digits / n, 4) if n else 0.0,
        "special_char_ratio": round(sum(not c.isalnum() for c in clean) / n, 4) if n else 0.0,
        "url_entropy": round(calculate_entropy(clean), 4),
        "host_entropy": round(calculate_entropy(host), 4),
        "longest_token_length": max(map(len, tokens), default=0),
        "longest_host_token_length": max(map(len, host_tokens), default=0),
        # Cấu trúc
        "num_subdomains": len([s for s in subdomain.split(".") if s and s != "www"]),
        "path_depth": len([s for s in path.split("/") if s]),
        "query_params_count": len(params),
        "has_ip_address": int(is_ip),
        "has_at_symbol": int("@" in p.netloc),
        "has_port": int(port not in (None, 80, 443) or bad_port),
        "has_double_slash_in_path": int("//" in path),
        "has_url_in_query": int(any(re.match(r"(https?:)?//", v, re.I) for _, v in params)),
        "has_redirect_param": int(any(k.lower() in REDIRECT_KEYS for k, _ in params)),
        "has_punycode": int("xn--" in host),
        "has_non_ascii_host": int(not host.isascii()),
        "has_dangerous_scheme": int(raw_low.startswith(("data:", "javascript:"))),
        "has_https_token_in_host": int("https" in host or "http" in host),
        "has_risky_extension": int(path.endswith(RISKY_EXT)),
        # Danh sách và từ khóa
        "is_shortened_url": int(registered in SHORTENERS or host in SHORTENERS),
        "is_free_hosting": int(is_free_host),
        "has_suspicious_tld": int(suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "has_suspicious_word": int(has_suspicious_word),
        "num_suspicious_words": sum(w in low for w in SUSPICIOUS_WORDS),
        # Giả mạo thương hiệu
        "brand_in_subdomain": int(brand_in_sub),
        "brand_in_domain": int(brand_in_domain),
        "brand_in_path": int(brand_in_path),
        "is_typosquatting": int(typosquat),
        # Đặc trưng mới (2026)
        "is_free_host_with_brand": is_free_host_with_brand,
        "is_brand_cctld_spoof": is_brand_cctld_spoof,
    }

def detect_bypass_techniques(url: str, feats: dict) -> list[str]:
    """Phát hiện các kỹ thuật lách luật / làm rối URL phổ biến."""
    reasons = []
    clean_url = str(url).strip()
    lower_url = clean_url.lower()
    raw_head = clean_url.split("?", 1)[0].split("#", 1)[0].lower()

    # 1. NUL byte (thô hoặc URL-encoded %00)
    if "\x00" in clean_url or "%00" in lower_url:
        reasons.append("Chứa NUL byte (kỹ thuật cắt chuỗi lách bộ lọc)")

    # 2. Backslash trong host/path (thô hoặc %5c)
    if "\\" in raw_head or "%5c" in raw_head:
        reasons.append("Chứa dấu gạch chéo ngược '\\' bất thường trong đường dẫn")

    try:
        p = urlsplit(clean_url if "://" in clean_url else "http://" + clean_url)
    except ValueError:
        reasons.append("Cấu trúc URL không hợp lệ / cố tình làm rối parser")
        return reasons

    # 3. Ký tự '@' (userinfo trick: https://google.com@evil.com)
    if feats.get("has_at_symbol") or p.username is not None or p.password is not None:
        reasons.append("Chứa ký tự '@' (che giấu tên miền thật)")

    # 4. Double-encoding / path traversal trong path (%252f, %252e%252e)
    decoded_once = unquote(p.path)
    decoded_twice = unquote(decoded_once)
    if decoded_once != decoded_twice and any(x in decoded_twice for x in ("/", "\\", "..")):
        reasons.append("Mã hóa URL nhiều lớp (double-encoding) đáng ngờ")

    # 5. Open redirect hoặc lồng URL khác trong query
    if feats.get("has_url_in_query") or feats.get("has_redirect_param"):
        reasons.append("Chứa tham số chuyển hướng / lồng URL khác trong query")

    # 6. Cổng (port) bất thường khác 80 / 443
    try:
        port = p.port
    except ValueError:
        reasons.append("Giá trị cổng (port) không hợp lệ")
        port = None
    if port is not None and port not in (80, 443):
        reasons.append(f"Sử dụng cổng mạng bất thường (:{port})")

    return reasons
