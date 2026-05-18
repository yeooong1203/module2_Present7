# /scanner_engine/analyzer/filter.py

import re

# WAF(Web Application Firewall) 차단 시그니처 목록
WAF_SIGNATURES = [
    r"attack detected",
    r"blocked by waf",
    r"access denied",
    r"fortigate",
    r"imperva",
    r"webknight",
    r"403 forbidden"
]

def filter_na_items(response_text, status_code, content_type):
    """의미 없는 응답(N/A)을 고속으로 제거하는 필터 함수"""
    
    # 1-1. Content-Type 기반 정적 리소스 제거
    if content_type and not any(t in content_type.lower() for t in ["text", "html", "json"]):
        return {"is_na": True, "reason": "N/A: Non-textual static resource"}

    # 1-2. WAF 시그니처 탐지
    for sig in WAF_SIGNATURES:
        if re.search(sig, response_text.lower()):
            return {"is_na": True, "reason": "N/A: WAF blocked request"}

    # 1-3. HTTP 403 Forbidden 탐지
    if status_code == 403:
        return {"is_na": True, "reason": "N/A: HTTP 403 Forbidden"}

    # 1-4. 빈 응답 제거
    if not response_text.strip():
        return {"is_na": True, "reason": "N/A: Empty HTTP response"}

    # 정상 응답
    return {"is_na": False, "reason": "Valid response"}
