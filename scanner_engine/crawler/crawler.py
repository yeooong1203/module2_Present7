# scanner_engine/crawler/crawler.py

import requests
import json
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import os # 파일 절대 경로


def get_html(url):
    """
    [크롤러 모듈]
    Input : 요청할 URL 문자열 (str)
    Output: 페이지 HTML 문자열 (str) / 실패 시 None
    목적  : 주어진 URL에 GET 요청을 보내 HTML 소스를 받아옴.
            타임아웃 5초 초과 or 네트워크 오류 시 None 반환.
    """
    try:
        res = requests.get(url, timeout=5)
        print(f"  [요청] {url} → 상태코드 {res.status_code}")
        return res.text
    except Exception as e:
        print(f"  [실패] {url} → {e}")
        return None


def extract_get_targets(base_url, html):
    """
    [크롤러 모듈]
    Input : base_url (str) - 기준 도메인
            html (str)     - 파싱할 HTML 소스
    Output: attack_surfaces 리스트 (list of dict)
            예) [{"target_url": "...", "method": "GET", "parameters": ["q"]}]
    목적  : <a href="?param=value"> 형태의 링크를 파싱하여
            GET 파라미터가 있는 URL과 파라미터 이름을 추출함.
            외부 도메인 링크는 수집 대상에서 제외.
    """
    soup = BeautifulSoup(html, 'html.parser')
    results = []

    for tag in soup.find_all('a', href=True):
        # 상대경로 → 절대경로 변환
        full_url = urljoin(base_url, tag['href'])
        parsed = urlparse(full_url)

        # 같은 도메인만 수집 (외부 링크 제외)
        if parsed.netloc != urlparse(base_url).netloc:
            continue

        # 쿼리스트링에서 파라미터 이름만 추출
        params = list(parse_qs(parsed.query).keys())

        if params:
            results.append({
                "target_url": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                "method": "GET",
                "parameters": params
            })
            print(f"  [GET 발견] {parsed.path} | 파라미터: {params}")

    return results


def extract_post_targets(base_url, html):
    """
    [크롤러 모듈]
    Input : base_url (str) - 기준 도메인
            html (str)     - 파싱할 HTML 소스
    Output: attack_surfaces 리스트 (list of dict)
            예) [{"target_url": "...", "method": "POST", "parameters": ["username", "password"]}]
    목적  : <form> 태그를 파싱하여 action URL과
            input/textarea/select의 name 속성을 수집함.
            type="submit" 버튼은 파라미터에서 제외.
    """
    soup = BeautifulSoup(html, 'html.parser')
    results = []

    for form in soup.find_all('form'):
        action = form.get('action', base_url)
        method = form.get('method', 'GET').upper()
        full_url = urljoin(base_url, action)

        # 입력 필드 name 속성 수집 (submit 버튼 제외)
        params = []
        for field in form.find_all(['input', 'textarea', 'select']):
            name = field.get('name')
            input_type = field.get('type', 'text')
            if name and input_type != 'submit':
                params.append(name)

        if params:
            results.append({
                "target_url": full_url,
                "method": method,
                "parameters": params
            })
            print(f"  [FORM 발견] {action} | 방식: {method} | 파라미터: {params}")

    return results


def deduplicate(targets):
    """
    [크롤러 모듈]
    Input : targets (list of dict) - 수집된 attack_surfaces 전체 리스트
    Output: 중복 제거된 리스트 (list of dict)
    목적  : 동일한 URL + method + parameters 조합이 여러 번
            수집될 경우 하나만 남기고 제거함.
    """
    seen = set()
    unique = []
    for t in targets:
        key = (t['target_url'], t['method'], tuple(sorted(t['parameters'])))
        if key not in seen:
            seen.add(key)
            unique.append(t)
    return unique


def save_json(base_url, targets, output_path='crawl_result.json'):
    """
    [크롤러 모듈]
    Input : base_url (str)    - 크롤링 시작 URL
            targets (list)    - 수집된 attack_surfaces 리스트
            output_path (str) - 저장할 파일 경로
    Output: JSON 파일 생성 (반환값 없음)
    목적  : 팀 JSON 규격에 맞춰 크롤링 결과를 파일로 저장.
            저장된 파일은 인젝터 모듈에게 전달됨.
    """
    # ⚠️ 팀 규격 준수: key 이름 임의 변경 금지
    output = {
        "base_url": base_url,
        "attack_surfaces": targets
    }
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"\n💾 저장 완료: {output_path}")


def crawl(base_url, output_path='crawl_result.json'):
    """
    [크롤러 모듈 - 메인 실행 함수]
    Input : base_url (str)    - 크롤링 시작 URL
            output_path (str) - 결과 JSON 저장 경로
    Output: attack_surfaces 리스트 (list of dict) + JSON 파일 저장
    목적  : GET 링크 수집 → POST 폼 수집 → 중복 제거 → JSON 저장
            전체 크롤링 파이프라인을 순서대로 실행하는 진입점 함수.
    """
    print(f"\n🔍 크롤링 시작: {base_url}")
    print("=" * 50)

    # 1단계: HTML 수신
    html = get_html(base_url)
    if not html:
        print("❌ 시작 URL 접근 실패 — Flask 백엔드 서버가 켜져 있는지 확인")
        return []

    # 2단계: GET 링크 수집
    print("\n[GET 링크 분석 중...]")
    get_targets = extract_get_targets(base_url, html)

    # 3단계: POST 폼 수집
    print("\n[FORM 분석 중...]")
    post_targets = extract_post_targets(base_url, html)

    # 4단계: 합치고 중복 제거
    all_targets = deduplicate(get_targets + post_targets)

    # 5단계: 결과 출력
    print("\n" + "=" * 50)
    print(f"✅ 수집 완료: 총 {len(all_targets)}개 타겟")
    for i, t in enumerate(all_targets, 1):
        print(f"  {i}. [{t['method']}] {t['target_url']} → {t['parameters']}")

    # 6단계: JSON 저장 → 인젝터 모듈로 전달
    save_json(base_url, all_targets, output_path)
    return all_targets


# -----------------------------------------------
# 실행 진입점
# -----------------------------------------------
if __name__ == '__main__':
    # ⚠️ Flask 백엔드 서버가 켜져 있어야 동작함
    # [수정] 현재 파일(crawler.py)이 있는 위치를 절대 경로로 잡아 무조건 crawler 폴더 내에 저장
    current_dir = os.path.dirname(os.path.abspath(__file__))
    save_path = os.path.join(current_dir, "crawl_result.json")

    crawl(
        base_url="http://localhost:5000",
        output_path=save_path
    )