import os

import streamlit as st


def client_ip() -> str:
    # Chỉ tin X-Forwarded-For khi đứng sau reverse proxy của mình
    if os.getenv("TRUST_PROXY") == "1":
        fwd = st.context.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[-1].strip()
    ip = getattr(st.context, "ip_address", None)
    return ip if isinstance(ip, str) else "local"
