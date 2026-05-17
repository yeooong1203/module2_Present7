# /scanner_engine/analyzer/test_analyzer.py

import json
import os
from analyzer import DiagnosisEngine

def main():
    print("[*] AI 분석 엔진 연동 테스트를 시작합니다...")

    # 1. 조원4(인젝터)가 만든 결과 파일 경로 설정
    # (디렉토리 구조에 따라 상대 경로가 다를 수 있으니 확인해주세요)

    # [수정 후] (현재 폴더에 있는 파일을 바로 읽도록 변경)
    # injector_result_path = "../injector/injection_result.json"
    # [수정] 경로 절대화
    current_dir = os.path.dirname(os.path.abspath(__file__))
    injector_result_path = os.path.join(current_dir, "..", "injector", "injection_result.json")

    if not os.path.exists(injector_result_path):
        print(f"[-] 에러: {injector_result_path} 파일을 찾을 수 없습니다.")
        print("[-] 인젝터를 먼저 실행해서 결과 파일을 만들어주세요!")
        return

    # 파일 읽기
    with open(injector_result_path, "r", encoding="utf-8") as f:
        scan_data_list = json.load(f)

    # 2. 엔진 초기화 (이때 .env에서 OPENAI_API_KEY를 읽어옵니다)
    engine = DiagnosisEngine()
    final_reports = []

    print(f"[*] 총 {len(scan_data_list)}개의 요청 데이터를 분석합니다.")
    print("[*] (OpenAI API와 통신하므로 시간이 조금 걸릴 수 있습니다...)")

    # 3. 파이프라인 반복 실행
    for idx, scan_data in enumerate(scan_data_list):
        payload = scan_data.get("request_info", {}).get("payload_used", "Unknown")
        print(f"  -> [{idx+1}/{len(scan_data_list)}] 분석 중... (사용된 페이로드: {payload})")
        
        # 메인 파이프라인 통과
        result = engine.execute_pipeline(scan_data)
        final_reports.append(result)

    # 4. 최종 분석 결과 저장
    # output_path = "final_analysis_report.json"
    # [수정] 절대 경로로 수정
    output_path = os.path.join(current_dir, "final_analysis_report.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(final_reports, f, ensure_ascii=False, indent=2)
    
    print(f"\n[+] 분석 완료! AI의 최종 진단 결과가 '{output_path}'에 저장되었습니다.")

if __name__ == "__main__":
    main()