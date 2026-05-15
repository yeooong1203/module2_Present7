# /scanner_engine/injector/payload_generator.py

def get_basic_sqli_payloads():
    """
    [인젝터 모듈]
    Input: 없음
    Output: SQL Injection 테스트용 payload 리스트(list[str])
    목적: AI 연동 전, 기본 SQLi payload를 반환한다.
    """

    return [
        "' OR '1'='1",
        "' OR 1=1 --",
        "\" OR \"1\"=\"1",
        "' OR 'a'='a",
        "' AND '1'='2",
        "'"
    ]