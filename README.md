# Present7

### 각 폴더별 역할
📦 SQLi-Auto-Scanner (Root)  
 ├── 📁 target_web/             # 👤 조원1: 모의 취약 웹서비스 (Flask & DB)  
 │   ├── app.py                 # Flask 메인 실행 파일  
 │   ├── target_db.sqlite       # 가상 데이터베이스  
 │   └── 📁 templates/          # 취약한 HTML 폼 (로그인, 검색창 등)  
 │  
 ├── 📁 scanner_engine/         # 👤 핵심 엔진 모듈  
 │   ├── 📁 crawler/            # 👤 조원3: 파라미터 수집 로직  
 │   ├── 📁 injector/           # 👤 조원4: AI 페이로드 생성 및 공격 로직  
 │   └── 📁 analyzer/           # 👤 조원5: AI 응답 분석 및 N/A 필터링 로직  
 │  
 ├── 📁 dashboard/              # 👤 조원2: Streamlit UI 컴포넌트  
 │   └── components.py          # 화면 차트, 표 등 시각화 요소  
 │  
 ├── 📁 reports/               추후 수정 예정  
 │   └── report_generator.py      
 │  
 ├── 📁 docs/                   # 👥 공통: 기획서, 수동 진단 엑셀 결과표 저장  
 │   
 ├── 📄 requirements.txt        # 공통: 필요한 파이썬 라이브러리 목록  
 ├── 📄 .gitignore  
 └── 📄 README.md  
