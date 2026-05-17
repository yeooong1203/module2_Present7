# /scanner_engine/analyzer/ai_engine.py

import os
import json
import openai
from dotenv import load_dotenv

# load_dotenv()     # load_dotenv()를 쓰면 실행 위치에 따라 .env를 못 찾을 수 있음
# [수정] 루트 디렉토리에 있는 .env 파일을 명시적으로 지정
current_dir = os.path.dirname(os.path.abspath(__file__))
env_path = os.path.join(current_dir, "..", "..", ".env")
load_dotenv(dotenv_path=env_path)

# OpenAI API Key 검증 및 클라이언트 초기화
API_KEY = os.getenv("OPENAI_API_KEY")
if not API_KEY:
    raise ValueError("OPENAI_API_KEY is not set in .env")

client = openai.OpenAI(api_key=API_KEY)

def analyze_with_ai(payload, optimized_text):
    """OpenAI LLM을 사용하여 SQL Injection 성공 여부를 분석한다."""
    
    # system_prompt 내부의 포맷 예시와 설명에 한글 지침 추가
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
CRITICAL: The values for 'ai_reasoning' and 'ai_remediation' MUST be written in Korean.

Required JSON format:
{
  "is_vulnerable": true,
  "severity": "High",
  "vulnerability_type": "Auth Bypass",
  "ai_reasoning": "여기에 취약점 판단 근거를 한글로 작성하세요.",
  "ai_remediation": "여기에 취약점 조치 방안을 한글로 작성하세요."
}
"""

    user_prompt = f"""
Payload:
{payload}

HTTP Response:
{optimized_text}
"""
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        response_format={"type": "json_object"},
        temperature=0.1
    )

    return json.loads(response.choices[0].message.content)