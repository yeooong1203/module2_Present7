# \Present7\scanner_engine\analyzer\analyzer.py
# 생성형 AI 기반 HTTP 응답 SQL Injection 분석 엔진
#
# [보안 정책]
# 1. API Key 하드코딩 금지
# 2. JSON Key 임의 변경 금지
# 3. 함수 단위 Input / Output 명시
# 4. 복잡한 로직 주석 필수

import re
import json
import openai
from dotenv import load_dotenv
import os

# ==========================================
# .env 환경변수 로드
# ==========================================
load_dotenv()


class DiagnosisEngine:
    """
    생성형 AI 기반 웹 취약점 분석 엔진

    주요 기능:
    - HTTP 응답 N/A 필터링
    - WAF 탐지
    - Token Optimization (앞/뒤 1500자 제한)
    - OpenAI 기반 SQLi 분석
    - Streamlit 전달용 JSON 생성
    """

    def __init__(self):
        """
        Input:
            None

        Output:
            DiagnosisEngine 객체 초기화

        설명:
            .env 파일에서 OpenAI API Key를 안전하게 로드한다.
            API Key 하드코딩 금지 정책 적용.
        """

        # ==========================================
        # OpenAI API Key 로드 (.env)
        # ==========================================
        self.api_key = os.getenv("OPENAI_API_KEY")

        # ==========================================
        # OpenAI API Key 존재 여부 검증
        # ==========================================
        if not self.api_key:
            raise ValueError(
                "OPENAI_API_KEY is not set in .env"
            )

        # ==========================================
        # WAF(Web Application Firewall)
        # 차단 시그니처 목록
        # ==========================================
        self.waf_signatures = [
            r"attack detected",
            r"blocked by waf",
            r"access denied",
            r"fortigate",
            r"imperva",
            r"webknight",
            r"403 forbidden"
        ]

    # ==========================================
    # 1. N/A 필터링
    # ==========================================
    def filter_na_items(
        self,
        response_text,
        status_code,
        content_type
    ):
        """
        Input:
            response_text (str):
                HTTP Response Body

            status_code (int):
                HTTP 상태코드

            content_type (str):
                HTTP Content-Type

        Output:
            {
                "is_na": bool,
                "reason": str
            }

        설명:
            AI 분석 이전 단계에서
            의미 없는 응답(N/A)을 고속 제거한다.
        """

        # 1-1. Content-Type 기반 정적 리소스 제거
        if content_type and not any(
            t in content_type.lower()
            for t in ["text", "html", "json"]
        ):
            return {
                "is_na": True,
                "reason": (
                    "N/A: Non-textual static resource"
                )
            }

        # 1-2. WAF 시그니처 탐지
        for sig in self.waf_signatures:
            if re.search(
                sig,
                response_text.lower()
            ):
                return {
                    "is_na": True,
                    "reason": (
                        "N/A: WAF blocked request"
                    )
                }

        # 1-3. HTTP 403 Forbidden 탐지
        if status_code == 403:
            return {
                "is_na": True,
                "reason": (
                    "N/A: HTTP 403 Forbidden"
                )
            }

        # 1-4. 빈 응답 제거
        if not response_text.strip():
            return {
                "is_na": True,
                "reason": (
                    "N/A: Empty HTTP response"
                )
            }

        # 정상 응답
        return {
            "is_na": False,
            "reason": "Valid response"
        }

    # ==========================================
    # 2. Token Optimization 
    # ==========================================
    def optimize_tokens(self, response_text):
        """
        Input:
            response_text (str):
                원본 HTTP Response Body

        Output:
            optimized_text (str):
                앞 1500자 + 뒤 1500자로 최적화된 텍스트

        설명:
            OpenAI API 비용 절감을 위해 불필요한 요소를 제거하고,
            텍스트가 길 경우 앞 1500자와 뒤 1500자를 추출하여 결합한다.
        """

        # 2-1. JavaScript 제거
        cleaned = re.sub(
            r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>',
            '',
            response_text,
            flags=re.IGNORECASE
        )

        # 2-2. CSS 제거
        cleaned = re.sub(
            r'<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>',
            '',
            cleaned,
            flags=re.IGNORECASE
        )

        # 2-3. 공백 Normalize
        cleaned = re.sub(
            r'\s+',
            ' ',
            cleaned
        ).strip()

        # ==========================================
        # 2-4. 앞 1500자 + 뒤 1500자 결합 (수정 로직)
        # ==========================================
        if len(cleaned) > 3000:
            front_part = cleaned[:1500]
            back_part = cleaned[-1500:]
            return f"{front_part}\n\n[...중략...]\n\n{back_part}"
        
        return cleaned

    # ==========================================
    # 3. AI 기반 SQLi 분석
    # ==========================================
    def analyze_with_ai(
        self,
        payload,
        optimized_text
    ):
        """
        설명:
            OpenAI LLM을 사용하여
            SQL Injection 성공 여부를 분석한다.
        """

        system_prompt = """
You are a senior web application security analyst.

Analyze the HTTP response and determine whether the SQL Injection payload successfully exploited the target.

Focus on:
- Authentication bypass
- SQL error patterns
- Login success indicators
- Admin privilege indicators
- DB error evidence

Respond ONLY in valid JSON.

Required JSON format:

{
  "is_vulnerable": true,
  "severity": "High",
  "vulnerability_type": "Auth Bypass",
  "ai_reasoning": "...",
  "ai_remediation": "..."
}
"""

        user_prompt = f"""
Payload:
{payload}

HTTP Response:
{optimized_text}
"""

        client = openai.OpenAI(
            api_key=self.api_key
        )

        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "system",
                    "content": system_prompt
                },
                {
                    "role": "user",
                    "content": user_prompt
                }
            ],
            response_format={
                "type": "json_object"
            },
            temperature=0.1
        )

        return json.loads(
            response.choices[0].message.content
        )

    # ==========================================
    # 4. 메인 분석 파이프라인
    # ==========================================
    def execute_pipeline(self, scan_data):
        """
        설명:
            전체 SQL Injection 분석 파이프라인 실행.
        """

        request_info = scan_data.get(
            "request_info",
            {}
        )

        response_info = scan_data.get(
            "response_info",
            {}
        )

        target_url = request_info.get("target_url")
        injected_parameter = request_info.get("injected_parameter")
        payload_used = request_info.get("payload_used")

        status_code = response_info.get("status_code", 0)
        response_snippet = response_info.get("response_snippet", "")
        error_message = response_info.get("error_message")
        content_type = response_info.get("content_type", "text/html")

        if error_message:
            response_snippet += (
                f"\nERROR: {error_message}"
            )

        # STEP 1. N/A Filtering
        na_result = self.filter_na_items(
            response_snippet,
            status_code,
            content_type
        )

        if na_result["is_na"]:
            return {
                "target_url": target_url,
                "injected_parameter": injected_parameter,
                "payload_used": payload_used,
                "analysis_result": {
                    "is_vulnerable": False,
                    "is_na": True,
                    "severity": "Info",
                    "vulnerability_type": "N/A",
                    "ai_reasoning": na_result["reason"],
                    "ai_remediation": "No remediation required."
                }
            }

        # STEP 2. Token Optimization
        optimized_text = self.optimize_tokens(
            response_snippet
        )

        # STEP 3. AI Analysis
        try:
            ai_result = self.analyze_with_ai(
                payload_used,
                optimized_text
            )

            return {
                "target_url": target_url,
                "injected_parameter": injected_parameter,
                "payload_used": payload_used,
                "analysis_result": {
                    "is_vulnerable": ai_result.get("is_vulnerable", False),
                    "is_na": False,
                    "severity": ai_result.get("severity", "Medium"),
                    "vulnerability_type": ai_result.get("vulnerability_type", "Unknown"),
                    "ai_reasoning": ai_result.get("ai_reasoning", "No reasoning provided."),
                    "ai_remediation": ai_result.get("ai_remediation", "No remediation provided.")
                }
            }

        except Exception as e:
            return {
                "target_url": target_url,
                "injected_parameter": injected_parameter,
                "payload_used": payload_used,
                "analysis_result": {
                    "is_vulnerable": False,
                    "is_na": True,
                    "severity": "Error",
                    "vulnerability_type": "AI Engine Failure",
                    "ai_reasoning": str(e),
                    "ai_remediation": "Check OpenAI API configuration and network."
                }
            }