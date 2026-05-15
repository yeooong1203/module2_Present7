# \Present7\scanner_engine\analyzer\analyzer.py
# HTTP 응답을 분석하여 SQL Injection 가능성을 생성형 AI 기반으로 판정하는 보안 자동화 파이프라인

import re       # Python 정규표현식 라이브러리.
import json     # JSON 처리 라이브러리.
import openai   # OpenAI API 호출 라이브러리.

# 보안 진단 엔진 클래스, 전체 보안 분석 로직을 객체화
class DiagnosisEngine:  
    # 객체 생성 시 자동 실행.             
    def __init__(self, api_key):      
        self.api_key = api_key        # API 키 저장.
         # 웹 방화벽(WAF) 차단 시그니처 정규식 정의
        self.waf_signatures = [       
            r"attack detected", r"blocked by waf", r"access denied", 
            r"fortigate", r"imperva", r"webknight", r"403 forbidden"
        ]
    # N/A 응답 제거
    def filter_na_items(self, response_text, status_code, content_type):
        """
        1단계: AI를 거치지 않고 소스코드 레벨에서 진단 불가(N/A) 항목을 고속 필터링
        """
        # 1-1. Content-Type 기준 필터링 (텍스트/HTML이 아니면 DB 연동이 없는 정적 파일)
        if content_type and not any(t in content_type.lower() for t in ["text", "html", "json"]):
            return {"is_na": True, "reason": "N/A: Non-textual static resource (Image, CSS, JS, etc.)"}
        
        # 1-2. 웹 방화벽(WAF) 차단 여부 필터링
        for sig in self.waf_signatures:
            if re.search(sig, response_text.lower()) or status_code == 403:
                return {"is_na": True, "reason": "N/A: Request blocked by Web Application Firewall (WAF)"}
            
        # 1-3. 빈 응답값 필터링
        if not response_text.strip():
            return {"is_na": True, "reason": "N/A: Empty HTTP response body"}
            
        return {"is_na": False, "reason": "Proceed to AI Analysis"}
   
    # 토큰 최적화.
    def optimize_tokens(self, response_text):
        """
        2단계: AI API 비용 절감을 위한 데이터 경량화 (토큰 다이어트)
        HTML 내부의 긴 자바스크립트, 스타일시트, 무의미한 공백을 제거하여 핵심 문맥만 보존
        """
        cleaned = re.sub(r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>', '', response_text)   # script 제거
        cleaned = re.sub(r'<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>', '', cleaned)            # style 제거
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()                                              # 여러 공백 → 하나로 축소.
        return cleaned[:3000] # LLM 컨텍스트 비용 제한 (최대 3000자)
   
    # LLM 기반 보안 분석.
    def analyze_with_ai(self, payload, optimized_text):
        """
        3단계: 지능형 LLM 판정
        """
        system_prompt = (
            "You are an expert web security code auditor. Analyze the provided HTTP response context "
            "to determine if the given SQL Injection payload successfully executed. "
            "Respond ONLY in the following strict JSON format: "
            '{"status": "Vulnerable" or "Safe", "confidence": "High/Medium/Low", "reason": "Brief explanation"}'
        )
        
        # 실제 AI 입력 데이터 생성.
        user_content = f"Tested Payload: {payload}\n\nHTTP Response Snippet:\n{optimized_text}"
        
        # 실제 LLM API 호출 (OpenAI 예시)
        client = openai.OpenAI(api_key=self.api_key)
        response = client.chat.completions.create(
            model="gpt-4o-mini", # 비용 효율적인 경량 모델 추천
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content}
            ],
            response_format={"type": "json_object"} # JSON 출력 강제
        )
        
        return json.loads(response.choices[0].message.content)  # AI 응답 문자열 → Python 객체 변환.

    def execute_pipeline(self, payload, response_text, status_code, content_type):
        """
        교은님 모듈의 메인 컨트롤러 (Flask가 이 함수를 호출하게 됨)
        """
        # 1. N/A 필터링 진행
        na_check = self.filter_na_items(response_text, status_code, content_type)
        if na_check["is_na"]:
            return {
                "payload": payload,
                "result": "N/A",
                "reason": na_check["reason"]
            }
        
        # 2. 토큰 최적화
        light_text = self.optimize_tokens(response_text)
        
        # 3. AI 판정
        try:
            ai_result = self.analyze_with_ai(payload, light_text)
            return {
                "payload": payload,
                "result": ai_result["status"], # Vulnerable 또는 Safe
                "reason": f"[AI 판정] {ai_result['reason']}"
            }
        except Exception as e:
            return {
                "payload": payload,
                "result": "Error",
                "reason": f"AI Engine Exception: {str(e)}"
            }

# ==========================================
# Flask 연동을 위한 사용 예시 (테스트 코드)
# ==========================================
# engine = DiagnosisEngine(api_key="YOUR_OPENAI_KEY")
# mock_response = "<html><body><h1>SQL syntax error near...</h1></body></html>"
# final_report = engine.execute_pipeline("1' OR '1'='1", mock_response, 200, "text/html")
# print(final_report)
