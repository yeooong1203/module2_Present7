# \Present7\scanner_engine\analyzer\analyzer.py
# 분리된 각 모듈에서 핵심 기능들을 가져옵니다.
from filter import filter_na_items
from optimizer import optimize_tokens
from ai_engine import analyze_with_ai

class DiagnosisEngine:
    """
    생성형 AI 기반 웹 취약점 분석 엔진 (메인 파이프라인)
    """

    def __init__(self):
        # 환경변수 로딩 및 AI 객체 생성은 ai_engine.py에서 처리하므로 
        # 메인 클래스에서는 특별히 초기화할 내용이 없습니다.
        pass

    def execute_pipeline(self, scan_data):
        """전체 SQL Injection 분석 파이프라인 실행."""
        
        request_info = scan_data.get("request_info", {})
        response_info = scan_data.get("response_info", {})

        target_url = request_info.get("target_url")
        injected_parameter = request_info.get("injected_parameter")
        payload_used = request_info.get("payload_used")

        status_code = response_info.get("status_code", 0)
        response_snippet = response_info.get("response_snippet", "")
        error_message = response_info.get("error_message")
        content_type = response_info.get("content_type", "text/html")

        if error_message:
            response_snippet += f"\nERROR: {error_message}"

        # ==========================================
        # STEP 1. N/A Filtering (filter.py 활용)
        # ==========================================
        na_result = filter_na_items(response_snippet, status_code, content_type)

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

        # ==========================================
        # STEP 2. Token Optimization (optimizer.py 활용)
        # ==========================================
        optimized_text = optimize_tokens(response_snippet)

        # ==========================================
        # STEP 3. AI Analysis (ai_engine.py 활용)
        # ==========================================
        try:
            ai_result = analyze_with_ai(payload_used, optimized_text)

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