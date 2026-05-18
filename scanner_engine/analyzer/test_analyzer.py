# /scanner_engine/analyzer/test_analyzer.py

import json
import os
from concurrent.futures import ThreadPoolExecutor
from analyzer import DiagnosisEngine

def process_single_data(engine, scan_data, idx, total, payload):
    """스레드 풀에서 개별 데이터를 독립적으로 분석하고 결과를 반환하는 함수"""
    result = engine.execute_pipeline(scan_data)
    return result

def main():
    print("[*] AI 분석 엔진 연동 테스트를 시작합니다...")

    # ==========================================================
    # [수정] main 브랜치 파일 방식 적용 (경로 절대화)
    # ==========================================================
    current_dir = os.path.dirname(os.path.abspath(__file__))
    injector_result_path = os.path.join(current_dir, "..", "injector", "injection_result.json")

    if not os.path.exists(injector_result_path):
        print(f"[-] 에러: {injector_result_path} 파일을 찾을 수 없습니다.")
        print("[-] 인젝터를 먼저 실행해서 결과 파일을 만들어주세요!")
        return
    # ==========================================================

    # 파일 읽기
    with open(injector_result_path, "r", encoding="utf-8") as f:
        scan_data_list = json.load(f)

    # 엔진 초기화 (이때 .env에서 OPENAI_API_KEY를 읽어옵니다)
    engine = DiagnosisEngine()
    final_reports = []

    print(f"[*] 총 {len(scan_data_list)}개의 요청 데이터를 분석합니다.")

    total_len = len(scan_data_list)
    
    # 동시에 최대 5개의 OpenAI API 요청을 병렬 처리하여 대기 시간을 대폭 줄입니다.
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []
        for idx, scan_data in enumerate(scan_data_list):
            payload = scan_data.get("request_info", {}).get("payload_used", "Unknown")
            future = executor.submit(process_single_data, engine, scan_data, idx + 1, total_len, payload)
            futures.append((future, payload))

        # 원래 순서대로 출력 보장
        for idx, (future, payload) in enumerate(futures):
            print(f"   -> [{idx+1}/{total_len}] 분석 중... (사용된 페이로드: {payload})")
            result = future.result()
            final_reports.append(result)

    # 최종 분석 결과 저장 (이 부분도 안전하게 절대경로로 저장되도록 맞춤 적용)
    output_path = os.path.join(current_dir, "final_analysis_report.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(final_reports, f, ensure_ascii=False, indent=2)
    
    print(f"\n[+] 분석 완료! AI의 최종 진단 결과가 '{output_path}'에 저장되었습니다.")

if __name__ == "__main__":
    main()