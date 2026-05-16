# /scanner_engine/analyzer/optimizer.py

import re

def optimize_tokens(response_text):
    """
    OpenAI API 비용 절감을 위해 불필요한 요소를 제거하고,
    텍스트가 길 경우 앞 1500자와 뒤 1500자를 추출하여 결합한다.
    """
    
    # 2-1. JavaScript 제거
    cleaned = re.sub(
        r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>',
        '', response_text, flags=re.IGNORECASE
    )

    # 2-2. CSS 제거
    cleaned = re.sub(
        r'<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>',
        '', cleaned, flags=re.IGNORECASE
    )

    # 2-3. 공백 Normalize
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()

    # 2-4. 앞 1500자 + 뒤 1500자 결합
    if len(cleaned) > 3000:
        front_part = cleaned[:1500]
        back_part = cleaned[-1500:]
        return f"{front_part}\n\n[...중략...]\n\n{back_part}"
    
    return cleaned