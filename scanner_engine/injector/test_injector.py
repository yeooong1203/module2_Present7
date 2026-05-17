# /scanner_engine/injector/test_injector.py
# ai 없이 테스트하고 싶으면: results = run_injection(crawler_result, use_ai=False)

import json
from injector import run_injection
import os # 절대 경로 추가

def main():
    """
    [인젝터 테스트]
    Input: sample_crawler_output.json
    Output: injection_result.json

    목적:
        크롤러 없이도 인젝터 단독 실행이 가능한지 확인한다.
    """

    # [수정] 파일 입출력 경로를 절대 경로로 조합
    current_dir = os.path.dirname(os.path.abspath(__file__))
    crawler_file = os.path.join(current_dir, "..", "crawler", "crawl_result.json")
    output_file = os.path.join(current_dir, "injection_result.json")
    # with open("../crawler/crawl_result.json", "r", encoding="utf-8") as f:
    with open(crawler_file, "r", encoding="utf-8") as f:    # [수정]
        crawler_result = json.load(f)

    results = run_injection(crawler_result, use_ai=True)

    # with open("injection_result.json", "w", encoding="utf-8") as f:
    with open(output_file, "w", encoding="utf-8") as f:     # [수정]
        json.dump(results, f, ensure_ascii=False, indent=2)

    print(f"[완료] 총 {len(results)}개의 인젝션 요청을 전송했습니다.")
    print("[저장] injection_result.json")


if __name__ == "__main__":
    main()