import re
from urllib.parse import urlparse , parse_qs

SUSPICIOUS_WORDS = ["login", "verify", "bank", "update", "secure", "account", "signin"]


def extract_features(url: str) -> dict:
    parsed_url = urlparse(url)
    query_params = parse_qs(parsed_url.query)
    
    features = {
        "url_length": len(url),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_questionmarks": url.count("?"),
        "num_ampersands": url.count("&"),
        "num_equals": url.count("="),
        "has_suspicious_word": int(any(word in url.lower() for word in SUSPICIOUS_WORDS)),
        "has_ip_address": int(bool(re.search(r'^\d{1,3}(\.\d{1,3}){3}$', parsed_url.netloc))),
        "is_shortened_url": int(parsed_url.netloc in ["bit.ly", "tinyurl.com", "is.gd"]),
        "query_params_count": len(query_params)
    }
    
    return features

if __name__ == "__main__":
    print("Link sach:", extract_features("https://google.com"))
    print("Link nghi ngo:", extract_features("http://192.168.1.1/LOGIN?id=1&ref=2"))