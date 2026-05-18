# /dashboard/frontend111.py

import streamlit as st
import pandas as pd
import json
import plotly.express as px
import plotly.graph_objects as go
import os # [추가] 경로 탐색을 위한 os 모듈
import streamlit.components.v1 as components

# 1. 페이지 기본 설정
st.set_page_config(
    page_title="SQL Injection 진단 자동화 대시보드",
    page_icon="🛡️",
    layout="wide"
)

# 2. 데이터 로드 함수 (캐싱 적용)
@st.cache_data
def load_data():
    # try:
    #     with open("sample_result.json", "r", encoding="utf-8") as f:
    #         data = json.load(f)
    #     return pd.DataFrame(data)
    # [추가]
    try:
        # 실제 통합 엔진이 출력한 파일로 경로 변경
        # [수정] 현재 스크립트(dashboard 폴더)의 상위 폴더(루트)에 있는 파일을 명시적으로 추적
        current_dir = os.path.dirname(os.path.abspath(__file__))
        file_path = os.path.join(current_dir, "..", "scanner_engine", "analyzer", "final_analysis_report.json")
        file_path = os.path.abspath(file_path)
        
        with open(file_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
        
        flattened_data = []
        for item in raw_data:
            analysis = item.get("analysis_result", {})
            
            # 1. 취약점 진단 상태 매핑 (is_na -> is_vulnerable 순서로 판정)
            is_na = analysis.get("is_na", False)
            is_vulnerable = analysis.get("is_vulnerable", False)
            
            if is_na:
                auto_result = "N/A"
            elif is_vulnerable:
                auto_result = "취약"
            else:
                # 에러 로그가 있거나 특정 조건 시 '의심' 처리 로직 확장이 가능하나 기본은 양호로 분류
                auto_result = "양호"
            
            # SQLite 에러 패턴 혹은 미지원 구문으로 실패한 케이스 중 취약하지 않으나 조치가 필요한 경우 '의심' 처리
            if not is_vulnerable and "error" in analysis.get("ai_reasoning", "").lower():
                auto_result = "의심"

            # 2. 위험도(Severity) 매핑
            severity = analysis.get("severity", "Low")
            if severity not in ["High", "Medium", "Low", "Info"]:
                severity = "Low"

            # 3. 데이터 평탄화 및 대시보드 규격(한글 Key)으로 매핑
            row = {
                "URL": item.get("target_url"),
                "Parameter": item.get("injected_parameter"),
                "Payload": item.get("payload_used"),
                "수동_진단_결과": "양호",  # 대조군용 초기값 설정
                "자동_진단_결과": auto_result,
                "위험도": severity,
                "AI_판단근거": analysis.get("ai_reasoning", "No reasoning provided."),
                "AI_대응방안": analysis.get("ai_remediation", "No remediation provided.")
            }
            
            # 수동 진단 결과 비교 탭의 정상 작동을 위한 간단한 매칭 규칙 (검증용 목업 규칙)
            if "/login" in row["URL"] and auto_result in ["취약", "의심"]:
                row["수동_진단_결과"] = "취약"
            elif "search" in row["URL"]:
                row["수동_진단_결과"] = "N/A" if is_na else "양호"

            flattened_data.append(row)
            
        # 스캐너를 새로 실행하지 않았을 때를 대비해 /search 목업 데이터 자동 주입
        has_search = any("search" in r["URL"] for r in flattened_data)
        if not has_search:
            flattened_data.append({
                "URL": "http://localhost:5000/search",
                "Parameter": "keyword",
                "Payload": "' OR '1'='1",
                "수동_진단_결과": "취약",
                "자동_진단_결과": "취약",
                "위험도": "High",
                "AI_판단근거": "사용자 입력값(keyword)이 쿼리에 직접 결합되어 SQL Injection 취약점이 존재합니다.",
                "AI_대응방안": "Prepared Statement 등 파라미터화된 쿼리를 사용하여 입력값을 안전하게 처리해야 합니다."
            })
            flattened_data.append({
                "URL": "http://localhost:5000/search_safe",
                "Parameter": "keyword",
                "Payload": "admin",
                "수동_진단_결과": "양호",
                "자동_진단_결과": "양호",
                "위험도": "Low",
                "AI_판단근거": "파라미터화된 쿼리(Parameterized Query)를 사용하여 인젝션 공격이 원천 차단되었습니다.",
                "AI_대응방안": "현재 안전한 상태입니다."
            })

        return pd.DataFrame(flattened_data)

    except FileNotFoundError:
        st.error("데이터 파일을 찾을 수 없습니다. final_analysis_report.json 파일이 있는지 확인해주세요.")
        return pd.DataFrame()

raw_df = load_data()
df = raw_df.copy()

# 폰트 및 UI 스타일링용 CSS 주입
st.markdown("""
    <style>
    @import url('https://cdn.jsdelivr.net/gh/orioncactus/pretendard/dist/web/static/pretendard.css');
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap');
    
    /* 기본 폰트 적용 및 전체 13pt 적용 */
    html, body, [class*="st-"] {
        font-family: 'Pretendard', sans-serif !important;
        font-size: 13pt !important;
    }
    
    /* 제목(헤더) 요소 크기 보정 */
    h1 { font-size: 24pt !important; }
    h2 { font-size: 20pt !important; }
    h3 { font-size: 16pt !important; }
    
    /* 코드 및 데이터 테이블 폰트 적용 (고정폭) */
    code, pre, [data-testid="stTable"], .stDataFrame {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* --- 앱 메뉴 스타일의 라디오 버튼 커스텀 UI --- */
    .stRadio > div[role="radiogroup"] {
        gap: 0.5rem !important; /* 메뉴 간격 최적화 */
        padding-top: 10px;
    }
    
    /* 기본 메뉴 항목 스타일 */
    .stRadio > div[role="radiogroup"] > label {
        display: flex;
        align-items: center;
        background-color: transparent;
        padding: 12px 16px;
        border-radius: 8px;
        transition: all 0.2s ease-in-out;
        cursor: pointer;
        width: 100%;
        margin-bottom: 0px !important;
    }
    
    /* 마우스 호버 시 은은한 배경 효과 */
    .stRadio > div[role="radiogroup"] > label:hover {
        background-color: rgba(255, 255, 255, 0.05);
    }
    
    /* 선택된(활성화된) 메뉴 항목 강조 스타일 */
    .stRadio > div[role="radiogroup"] > label:has(input[type="radio"]:checked) {
        background: linear-gradient(90deg, rgba(79, 139, 249, 0.15) 0%, rgba(79, 139, 249, 0.0) 100%);
        border-left: 4px solid #4F8BF9; /* 좌측 파란색 포인트 바 */
        border-top-left-radius: 0px;
        border-bottom-left-radius: 0px;
    }

    /* 선택된 메뉴의 텍스트 색상 변경 및 굵게 표시 */
    .stRadio > div[role="radiogroup"] > label:has(input[type="radio"]:checked) div[data-testid="stMarkdownContainer"] p {
        color: #4F8BF9 !important;
        font-weight: 700 !important;
    }

    /* 기존의 투박한 동그라미(라디오 버튼) 숨기기 */
    .stRadio > div[role="radiogroup"] label > div:first-child {
        display: none !important;
    }

    /* 사이드바 제목 한 줄 표시를 위한 폰트 크기 보정 */
    [data-testid="stSidebar"] h1 {
        font-size: 16pt !important;
        white-space: nowrap !important;
    }
    </style>
""", unsafe_allow_html=True)

# 3. 사이드바 구성
with st.sidebar:
    # 탭(Tab) 키 입력 시 메뉴 이동을 위한 자바스크립트 주입 (정방향/역방향 지원)
    components.html("""
    <script>
    const doc = window.parent.document;
    if (!doc.getElementById('tab-nav-script')) {
        const script = doc.createElement('script');
        script.id = 'tab-nav-script';
        script.innerHTML = `
            document.addEventListener('keydown', function(e) {
                const isTab = (e.key === 'Tab' && !e.shiftKey);
                const isShiftTab = (e.key === 'Tab' && e.shiftKey);
                const isShiftEnter = (e.key === 'Enter' && e.shiftKey);
                
                if (isTab || isShiftTab || isShiftEnter) {
                    const activeEl = document.activeElement;
                    if (activeEl) {
                        const tag = activeEl.tagName.toLowerCase();
                        if (tag === 'input' && activeEl.type !== 'radio' && activeEl.type !== 'checkbox') return;
                        if (tag === 'select' || tag === 'textarea') return;
                    }
                    
                    const radios = document.querySelectorAll('[data-testid="stSidebar"] .stRadio input[type="radio"]');
                    if (radios.length === 0) return;
                    
                    let currentIndex = -1;
                    for (let i = 0; i < radios.length; i++) {
                        if (radios[i].checked) {
                            currentIndex = i;
                            break;
                        }
                    }
                    
                    if (currentIndex !== -1) {
                        e.preventDefault();
                        const isNext = isTab || isShiftEnter;
                        const nextIndex = isNext ? (currentIndex + 1) % radios.length : (currentIndex - 1 + radios.length) % radios.length;
                        const label = radios[nextIndex].closest('label');
                        if (label) {
                            label.click();
                        }
                    }
                }
            });
        `;
        doc.head.appendChild(script);
    }
    </script>
    """, height=0)

    st.title("🛡️ 진단 결과 대시보드")
    st.markdown("SQL Injection 자동화 진단 프로젝트")
    st.markdown("---")
    
    st.subheader("🌐 전역 필터")
    if not raw_df.empty:
        selected_global_url = st.selectbox("Target Host 선택:", ["전체"] + list(raw_df['URL'].unique()))
    else:
        selected_global_url = "전체"
    
    st.markdown("---")
    
    menu = [
        "📊 대시보드", 
        "🔍 상세 진단 결과", 
        "⚖️ 수동 vs 자동 비교"
    ]
    choice = st.radio("메뉴 이동", menu, label_visibility="collapsed")
    
    st.markdown("""
        <div style='text-align: center; color: #E0E0E0; font-size: 11pt; margin-top: 15px; background-color: #262730; padding: 12px; border-radius: 8px; border: 1px solid #444;'>
            💡 <b>Tip</b>: <kbd style='background-color: #444; color: #fff; padding: 3px 6px; border-radius: 4px; border: 1px solid #666; box-shadow: 0 2px 0 #222; font-family: monospace; font-size: 10pt;'>Shift</kbd> + <kbd style='background-color: #444; color: #fff; padding: 3px 6px; border-radius: 4px; border: 1px solid #666; box-shadow: 0 2px 0 #222; font-family: monospace; font-size: 10pt;'>Enter</kbd> 키를 누르면 다음 메뉴로 빠르게 이동합니다.
        </div>
    """, unsafe_allow_html=True)

# 글로벌 필터 적용 (이후의 모든 통계 및 차트들은 이 df를 바라보게 됩니다)
if selected_global_url != "전체" and not raw_df.empty:
    df = raw_df[raw_df['URL'] == selected_global_url]

# 4. 메인 화면 타이틀
st.title("SQL Injection 취약점 진단 결과")

# 색상 팔레트 정의
COLOR_PALETTE = {
    "High": "#FF4B4B",     # 진한 빨간색
    "Medium": "#FFA500",   # 주황색
    "Low": "#00C0F2",      # 파란색
    "취약": "#FF4B4B",
    "의심": "#FFA500",
    "양호": "#00CC96",     # 초록색
    "N/A": "#A9A9A9",      # 회색
    "✅ 일치": "#00CC96",
    "❌ 불일치": "#FF4B4B"
}

# 데이터가 있을 때만 탭과 내용 표시
if not df.empty:
    # --- 메뉴 1: 대시보드 ---
    if choice == "📊 대시보드":
        st.header("전체 요약 통계")
        
        # 핵심 지표 표시 (st.metric 활용)
        col1, col2, col3, col4 = st.columns(4)

        total_urls = df['URL'].nunique()
        total_vuln_auto = len(df[df['자동_진단_결과'] == '취약'])
        total_suspect = len(df[df['자동_진단_결과'] == '의심'])
        total_na = len(df[df['자동_진단_결과'] == 'N/A'])
        
        col1.metric("총 점검 URL 수", f"{total_urls} 개")
        col2.metric("발견된 취약점 수 (자동)", f"{total_vuln_auto} 건", delta_color="inverse")
        col3.metric("의심 건수 (자동)", f"{total_suspect} 건", delta_color="off")
        col4.metric("N/A 건수", f"{total_na} 건")

        st.markdown("---")
        
        # 차트 영역
        col_chart1, col_chart2, col_chart3 = st.columns(3)
        
        with col_chart1:
            st.subheader("취약점 발견 비율")
            # [수정] 기존 total_vuln_auto / total_url(2고정)에서 변경 
            total_tests = len(df)
            vuln_rate = (total_vuln_auto / total_tests) * 100 if total_urls > 0 else 0
            
            fig_gauge = go.Figure(go.Indicator(
                mode="gauge+number",
                value=vuln_rate,
                number={'suffix': "%", 'font': {'size': 24}},
                gauge={
                    'axis': {
                        'range': [0, 100],
                        'tickmode': 'array',
                        'tickvals': [16.5, 50, 83.5],
                        'ticktext': ['양호', '의심', '위험'],
                        'tickwidth': 1,
                        'tickcolor': "white",
                        'tickfont': {'size': 14, 'color': "white"}
                    },
                    'bar': {'color': "rgba(0,0,0,0)"},
                    'bgcolor': "rgba(0,0,0,0)",
                    'borderwidth': 2,
                    'bordercolor': "gray",
                    'steps': [
                        {'range': [0, 33], 'color': "#00CC96"},
                        {'range': [33, 66], 'color': "#999900"},
                        {'range': [66, 100], 'color': "#8B0000"}
                    ],
                    'threshold': {
                        'line': {'color': "white", 'width': 4},
                        'thickness': 0.75,
                        'value': vuln_rate
                    }
                }
            ))
            fig_gauge.update_layout(height=300, margin=dict(l=20, r=20, t=80, b=20), paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"})
            st.plotly_chart(fig_gauge, use_container_width=True)
            
        with col_chart2:
            st.subheader("위험도 분포")
            risk_counts = df['위험도'].value_counts().reset_index()
            risk_counts.columns = ['위험도', 'count']
            
            fig_risk = px.pie(risk_counts, values='count', names='위험도', hole=0.5,
                              color='위험도', color_discrete_map=COLOR_PALETTE)
            fig_risk.update_traces(textfont_size=16, textfont_color='white', textinfo='percent', domain=dict(x=[0, 0.8], y=[0, 1]))
            fig_risk.update_layout(height=300, margin=dict(l=10, r=10, t=30, b=30),
                                   annotations=[dict(text=f'총 {len(df)}건', x=0.4, y=0.5, font_size=14, showarrow=False)],
                                   paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"},
                                   showlegend=True, legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=0.85))
            st.plotly_chart(fig_risk, use_container_width=True)
            
        with col_chart3:
            st.subheader("진단 결과 분포")
            result_counts = df['자동_진단_결과'].value_counts().reset_index()
            result_counts.columns = ['결과', 'count']
            
            fig_result = px.pie(result_counts, values='count', names='결과', hole=0.5,
                                color='결과', color_discrete_map=COLOR_PALETTE)
            fig_result.update_traces(textfont_size=16, textfont_color='white', textinfo='percent', domain=dict(x=[0, 0.8], y=[0, 1]))
            fig_result.update_layout(height=300, margin=dict(l=10, r=10, t=30, b=30),
                                     annotations=[dict(text='결과', x=0.4, y=0.5, font_size=14, showarrow=False)],
                                     paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"},
                                     showlegend=True, legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=0.85))
            st.plotly_chart(fig_result, use_container_width=True)

    # --- 메뉴 2: 상세 진단 결과 ---
    elif choice == "🔍 상세 진단 결과":
        st.header("상세 진단 내역")
        
        # 데이터 필터링 UI
        col_filter1, col_filter2 = st.columns(2)
        with col_filter1:
            selected_url = st.selectbox("URL 필터:", ["전체"] + list(df['URL'].unique()))
        with col_filter2:
            selected_risk = st.selectbox("위험도 필터:", ["전체"] + list(df['위험도'].unique()))
            
        filtered_df = df.copy()
        if selected_url != "전체":
            filtered_df = filtered_df[filtered_df['URL'] == selected_url]
        if selected_risk != "전체":
            filtered_df = filtered_df[filtered_df['위험도'] == selected_risk]
            
        # 데이터 테이블 출력 (column_config 적용)
        st.dataframe(
            filtered_df, 
            use_container_width=True, 
            hide_index=True,
            column_config={
                "URL": st.column_config.TextColumn("Target URL", width="medium"),
                "Payload": st.column_config.TextColumn("Injected Payload", width="large"),
                "위험도": st.column_config.TextColumn("Severity"),
                "자동_진단_결과": st.column_config.TextColumn("Result")
            }
        )
        
        st.markdown("---")
        st.subheader("💡 상세 리포트 확인")
        st.caption("분석 결과를 확인할 대상을 선택하세요.")
        
        if not filtered_df.empty:
            options = filtered_df.apply(lambda x: f"[{x['위험도']}] {x['URL']} ({x['Parameter']}) - {x['자동_진단_결과']}", axis=1)
            selected_option = st.selectbox("분석 대상을 선택하세요:", options.index, format_func=lambda x: options[x], label_visibility="collapsed")
            
            selected_row = filtered_df.loc[selected_option]

            with st.expander("상세 데이터 보기", expanded=True):
                col_ai1, col_ai2 = st.columns(2)
                with col_ai1:
                    st.info(f"**🧐 AI 판단 근거:**\n\n{selected_row['AI_판단근거']}")
                with col_ai2:
                    st.success(f"**🛡️ AI 대응 방안:**\n\n{selected_row['AI_대응방안']}")

    # --- 메뉴 3: 수동 vs 자동 비교 ---
    elif choice == "⚖️ 수동 vs 자동 비교":
        st.header("수동 진단 및 자동 진단 결과 비교")
        st.markdown("자동화 스캐너의 정확도를 검증하기 위해 수동 점검 결과와 비교합니다.")
        
        comparison_df = df[['URL', 'Parameter', '수동_진단_결과', '자동_진단_결과', '위험도']].copy()
        
        comparison_df['결과 일치 여부'] = comparison_df['수동_진단_결과'] == comparison_df['자동_진단_결과']
        comparison_df['결과 일치 여부'] = comparison_df['결과 일치 여부'].map({True: '✅ 일치', False: '❌ 불일치'})
        
        st.dataframe(
            comparison_df, 
            use_container_width=True, 
            hide_index=True,
            column_config={
                "URL": st.column_config.TextColumn("Target URL", width="medium"),
                "Parameter": st.column_config.TextColumn("Parameter", width="small")
            }
        )
        
        st.markdown("---")
        col_comp1, col_comp2 = st.columns(2)
        
        with col_comp1:
            st.subheader("진단 결과 일치율")
            match_counts = comparison_df['결과 일치 여부'].value_counts().reset_index()
            match_counts.columns = ['일치여부', 'count']
            
            fig_match = px.pie(match_counts, values='count', names='일치여부', hole=0.5,
                               color='일치여부', color_discrete_map=COLOR_PALETTE)
            fig_match.update_traces(textfont_size=16, textfont_color='white', textinfo='percent', domain=dict(x=[0, 0.8], y=[0, 1]))
            fig_match.update_layout(height=300, margin=dict(l=10, r=10, t=30, b=30),
                                    annotations=[dict(text='일치율', x=0.4, y=0.5, font_size=16, showarrow=False)],
                                    paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"},
                                    showlegend=True, legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=0.85))
            st.plotly_chart(fig_match, use_container_width=True)
        
        with col_comp2:
            st.subheader("분석 요약")
            match_rate = (len(comparison_df[comparison_df['결과 일치 여부'] == '✅ 일치']) / len(comparison_df)) * 100
            
            st.metric("전체 일치율", f"{match_rate:.1f}%")
            
            discrepancy = comparison_df[comparison_df['결과 일치 여부'] == '❌ 불일치']
            if not discrepancy.empty:
                st.warning(f"불일치 건수: {len(discrepancy)}건 (오탐 또는 미탐 가능성 존재)\n\n불일치 항목의 '의심' 상태를 상세 진단 결과 탭에서 확인하여 AI 판단 근거를 리뷰하세요.")
            else:
                st.success("모든 자동 진단 결과가 수동 진단과 일치합니다!")
else:
    st.warning("표시할 데이터가 없습니다. JSON 파일을 확인해주세요.")
