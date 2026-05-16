# /scanner_engine/injector/payload_generator.py

import json
import os
import re
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI

ROOT_DIR = Path(__file__).resolve().parents[2]
ENV_PATH = ROOT_DIR / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)


def get_basic_sqli_payloads():
    """
    [인젝터 모듈]
    Input: 없음
    Output: SQL Injection 테스트용 기본 payload 리스트(list[str])
    목적:
        OpenAI API 호출 실패 또는 응답 파싱 실패 시 사용할 fallback payload를 반환한다.
        파괴적 payload는 제외하고 논리 기반/에러 기반 테스트만 수행한다.
    """

    return [
        "' OR '1'='1' -- ",
        "' OR 1=1 -- ",
        "\" OR \"1\"=\"1\" -- ",
        "' OR 'a'='a' -- ",
        "' AND '1'='2' -- ",
        "'"
    ]


def build_payload_prompt(target_url, method, parameters):
    """
    [인젝터 모듈]
    Input:
        target_url(str): 공격 대상 URL
        method(str): HTTP 메서드
        parameters(list[str]): 공격 가능한 파라미터 목록

    Output:
        str: OpenAI API에 전달할 프롬프트

    목적:
        대상 URL과 파라미터 정보를 기반으로 SQL Injection 테스트 payload 생성을 요청한다.
    """

    return f"""
너는 보안 교육용 모의 Flask 웹서비스에서 SQL Injection 취약점 테스트를 돕는 도구이다.
이 요청은 localhost 또는 허가된 실습 환경에서만 사용된다.

다음 대상에 사용할 SQL Injection 테스트 payload를 생성하라.

target_url: {target_url}
method: {method}
parameters: {parameters}

조건:
- DB 삭제, 수정, 파괴, 데이터 유출 목적 payload는 생성하지 않는다.
- DROP, DELETE, UPDATE, INSERT, UNION SELECT 기반 데이터 추출 payload는 제외한다.
- 인증 우회 테스트, 논리 기반 테스트, 에러 유발 테스트 위주로 생성한다.
- payload는 최대 6개만 생성한다.
- 결과는 설명 없이 JSON 배열 형식으로만 반환한다.

예시 출력:
[
  "' OR '1'='1' -- ",
  "' OR 1=1 -- ",
  "'"
]
"""


def extract_json_array(text):
    """
    [인젝터 모듈]
    Input:
        text(str): AI 응답 텍스트

    Output:
        list[str]: JSON 배열에서 추출한 payload 리스트

    목적:
        AI 응답에서 JSON 배열만 안전하게 추출한다.
    """

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    match = re.search(r"\[.*\]", text, re.DOTALL)

    if not match:
        raise ValueError("AI 응답에서 JSON 배열을 찾을 수 없습니다.")

    return json.loads(match.group(0))


def generate_payloads_with_ai(target_url, method, parameters):
    """
    [인젝터 모듈]
    Input:
        target_url(str): 공격 대상 URL
        method(str): HTTP 메서드
        parameters(list[str]): 파라미터 목록

    Output:
        list[str]: AI가 생성한 SQL Injection 테스트 payload 리스트

    목적:
        OpenAI API를 사용해 대상 URL/파라미터에 맞는 SQLi 테스트 payload를 생성한다.
    """

    api_key = os.getenv("OPENAI_API_KEY")
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    if not api_key:
        raise ValueError("OPENAI_API_KEY가 설정되어 있지 않습니다.")

    client = OpenAI(api_key=api_key)

    prompt = build_payload_prompt(target_url, method, parameters)

    response = client.responses.create(
        model=model,
        input=prompt
    )

    payloads = extract_json_array(response.output_text)

    # 문자열 payload만 남기기
    payloads = [p for p in payloads if isinstance(p, str)]

    if not payloads:
        raise ValueError("AI가 유효한 payload를 생성하지 못했습니다.")

    return payloads[:6]


def generate_payloads(target_url, method, parameters, use_ai=True):
    """
    [인젝터 모듈]
    Input:
        target_url(str): 공격 대상 URL
        method(str): HTTP 메서드
        parameters(list[str]): 파라미터 목록
        use_ai(bool): AI payload 생성 사용 여부

    Output:
        list[str]: SQL Injection 테스트 payload 리스트

    목적:
        AI 기반 payload 생성을 우선 시도하고, 실패하면 기본 payload로 fallback한다.
    """

    if not use_ai:
        return get_basic_sqli_payloads()

    try:
        return generate_payloads_with_ai(target_url, method, parameters)
    except Exception as e:
        print(f"[WARN] AI payload generation failed. fallback 사용: {e}")
        return get_basic_sqli_payloads()