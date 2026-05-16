# /scanner_engine/injector/injector.py# /scanner_engine/injector/injector.py
# 실제 HTTP 요청을 보내는 핵심 파일

import time
import requests
from payload_generator import generate_payloads


def send_injected_request(target_url, method, injected_parameter, payload, all_parameters):
    """
    [인젝터 모듈]
    Input:
        target_url(str): 공격 대상 URL
        method(str): HTTP 메서드(GET 또는 POST)
        injected_parameter(str): payload를 삽입할 파라미터명
        payload(str): SQL Injection payload
        all_parameters(list[str]): 해당 URL의 전체 파라미터 목록

    Output:
        dict: 판단 엔진으로 전달할 request_info + response_info

    목적:
        특정 파라미터에 SQLi payload를 삽입하여 HTTP 요청을 전송하고,
        응답 상태코드, 응답시간, 응답길이, 응답 일부를 수집한다.
    """

    method = method.upper()

    request_data = {}

    for param in all_parameters:
        if param == injected_parameter:
            request_data[param] = payload
        else:
            request_data[param] = "test"

    start_time = time.time()

    try:
        if method == "GET":
            response = requests.get(target_url, params=request_data, timeout=5)
        elif method == "POST":
            response = requests.post(target_url, data=request_data, timeout=5)
        else:
            raise ValueError(f"지원하지 않는 HTTP method입니다: {method}")

        response_time = time.time() - start_time

        return {
            "request_info": {
                "target_url": target_url,
                "method": method,
                "injected_parameter": injected_parameter,
                "payload_used": payload
            },
            "response_info": {
                "status_code": response.status_code,
                "response_time_sec": round(response_time, 4),
                "content_length": len(response.text),
                "response_snippet": response.text[:500],
                "error_message": None
            }
        }

    except Exception as e:
        response_time = time.time() - start_time

        return {
            "request_info": {
                "target_url": target_url,
                "method": method,
                "injected_parameter": injected_parameter,
                "payload_used": payload
            },
            "response_info": {
                "status_code": None,
                "response_time_sec": round(response_time, 4),
                "content_length": 0,
                "response_snippet": "",
                "error_message": str(e)
            }
        }


def run_injection(crawler_result, use_ai=True):
    """
    [인젝터 모듈]
    Input:
        crawler_result(dict): 크롤러가 전달한 attack_surfaces 정보
        use_ai(bool): AI 기반 payload 생성 사용 여부

    Output:
        list[dict]: 판단 엔진으로 넘길 인젝션 결과 리스트

    목적:
        크롤러가 찾은 모든 URL/파라미터에 대해 SQLi payload를 삽입하고,
        HTTP 응답 데이터를 수집한다.
    """

    results = []
    attack_surfaces = crawler_result.get("attack_surfaces", [])

    for surface in attack_surfaces:
        target_url = surface["target_url"]
        method = surface["method"]
        parameters = surface["parameters"]
        
        payloads = generate_payloads(
            target_url=target_url,
            method=method,
            parameters=parameters,
            use_ai=use_ai
        )

        print(f"[INFO] {target_url} payloads: {payloads}")

        for param in parameters:
            for payload in payloads:
                result = send_injected_request(
                    target_url=target_url,
                    method=method,
                    injected_parameter=param,
                    payload=payload,
                    all_parameters=parameters
                )

                results.append(result)

    return results