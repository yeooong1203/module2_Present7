import subprocess
import sys
import os
import time

def run_module(script_path, step_name):
    """지정된 파이썬 스크립트를 독립된 프로세스로 실행합니다."""
    print(f"\n▶ [{step_name}] 모듈 실행을 시작합니다... ({script_path})")
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    full_path = os.path.abspath(os.path.join(current_dir, script_path))
    
    if not os.path.exists(full_path):
        print(f"❌ [에러] 파일을 찾을 수 없습니다: {full_path}")
        sys.exit(1)

    try:
        # sys.executable을 사용하여 현재 가상환경의 python(또는 python3)을 정확히 호출
        subprocess.run([sys.executable, full_path], check=True)
        print(f"✅ [{step_name}] 완료")
    except subprocess.CalledProcessError as e:
        print(f"❌ [{step_name}] 실행 중 오류가 발생하여 파이프라인을 중단합니다. (Exit code: {e.returncode})")
        sys.exit(1)

def main():
    print("=" * 60)
    print(" 🛡️ SQL Injection 자동화 진단 스캐너 파이프라인 시작 🛡️")
    print("=" * 60)

    start_time = time.time()

    # 1. 크롤러 실행 -> crawl_result.json 생성
    run_module("scanner_engine/crawler/crawler.py", "STEP 1: 웹 크롤링")

    # 2. 인젝터 실행 -> injection_result.json 생성
    run_module("scanner_engine/injector/test_injector.py", "STEP 2: 페이로드 인젝션")

    # 3. AI 판단 엔진 실행 -> final_analysis_report.json 생성
    run_module("scanner_engine/analyzer/test_analyzer.py", "STEP 3: AI 진단 분석")

    elapsed_time = time.time() - start_time

    print("\n" + "=" * 60)
    print(f"🎉 모든 스캔 파이프라인이 성공적으로 완료되었습니다! (총 소요 시간: {elapsed_time:.2f}초)")
    print("👉 대시보드 확인: 터미널에 'streamlit run dashboard/frontend111.py' 입력")
    print("=" * 60)

if __name__ == "__main__":
    main()