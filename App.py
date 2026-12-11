import streamlit as st
import re
import html
from src.detector import EmailPhishingDetector

# --- Page Configuration ---
st.set_page_config(
    page_title="PhishGuard",
    page_icon="https://img.icons8.com/fluency/48/shield.png",
    layout="wide",
    initial_sidebar_state="collapsed"
)
# Tool for detecting spam emails
# --- Tight, High-Fidelity Custom CSS ---
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');
    
    [data-testid="stSidebar"] { display: none; }
    header { display: none !important; }
    #MainMenu { visibility: hidden; }
    footer { display: none !important; }
    .stDeployButton { display: none; }
    
    .stApp {
        background-color: #030712;
        color: #f8fafc;
        font-family: 'Plus Jakarta Sans', -apple-system, sans-serif;
    }
    
    /* Remove large default Streamlit top padding and element gaps */
    * {
        box-sizing: border-box;
    }

    /* Keep reasonable outer spacing */
    .block-container {
        padding-top: 1.5rem !important;
        padding-bottom: 1.5rem !important;
    }

    /* Prevent nested layout stretching and preserve clean vertical spacing */
    div[data-testid="stVerticalBlock"] {
        gap: 0.5rem !important;
        min-width: 0;
    }

    /* Safe empty-node handling only */
    div[data-testid="stElementContainer"]:empty {
        display: none !important;
    }

    /* Prevent horizontal result boxes from colliding */
    div[data-testid="stHorizontalBlock"] {
        gap: 1rem !important;
        align-items: flex-start !important;
        width: 100% !important;
    }
    div[data-testid="stHorizontalBlock"] > div[data-testid="column"] {
        min-width: 0 !important;
        width: auto !important;
    }

    /* Prevent headings and static text from accidental selection */
    h1, h2, h3 {
        user-select: none;
        cursor: default;
    }

    /* Top Bar */
    .top-nav {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 4px 0 14px 0;
        border-bottom: 1px solid #111e33;
        margin-bottom: 16px;
    }
    .brand-logo {
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 1.15rem;
        font-weight: 700;
        color: #ffffff;
        letter-spacing: -0.3px;
    }
    .nav-actions {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 3px 10px;
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid rgba(16, 185, 129, 0.35);
        border-radius: 9999px;
        color: #34d399;
        font-size: 0.75rem;
        font-weight: 600;
    }
    .status-dot {
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background: #10b981;
        box-shadow: 0 0 6px #10b981;
    }
    
    /* Hero Section */
    .hero-container {
        display: flex;
        align-items: center;
        gap: 16px;
        margin-bottom: 16px;
    }
    .hero-icon-box {
        width: 56px;
        height: 56px;
        border-radius: 50%;
        background: radial-gradient(circle, rgba(14, 165, 233, 0.25) 0%, rgba(14, 165, 233, 0.05) 70%);
        border: 1.5px solid rgba(56, 189, 248, 0.35);
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 0 20px rgba(14, 165, 233, 0.2);
        flex-shrink: 0;
    }
    .hero-title {
        font-size: 1.65rem;
        font-weight: 800;
        letter-spacing: -0.4px;
        color: #ffffff;
        margin: 0;
        line-height: 1.2;
    }
    .hero-title .highlight-blue {
        color: #38bdf8;
    }
    .hero-title .highlight-cyan {
        color: #0ea5e9;
    }
    .hero-subtitle {
        font-size: 0.86rem;
        color: #94a3b8;
        margin-top: 4px;
        margin-bottom: 0;
    }
    
    /* Compact Cards */
    .glass-card {
        background: #081020;
        border: 1px solid #16243b;
        border-radius: 10px;
        padding: 14px 16px;
        margin-bottom: 12px;
    }
    .card-header-title {
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 0.88rem;
        font-weight: 700;
        color: #f1f5f9;
        margin-bottom: 2px;
    }
    .card-header-sub {
        font-size: 0.78rem;
        color: #64748b;
        margin-bottom: 10px;
    }
    
    /* Sample Buttons styling */
    div.stButton > button {
        min-width: 0 !important;
        overflow: hidden !important;
        white-space: nowrap !important;
        text-overflow: ellipsis !important;
        width: 100% !important;
    }
    div[data-testid="stHorizontalBlock"] button[kind="secondary"] {
        width: 100% !important;
        min-width: 0 !important;
        overflow: hidden !important;
        white-space: nowrap !important;
        text-overflow: ellipsis !important;
    }

    /* Primary Action Button (ANALYZE) */
    div.stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #1d4ed8 0%, #2563eb 50%, #3b82f6 100%) !important;
        border: none !important;
        border-radius: 6px !important;
        color: #ffffff !important;
        font-weight: 700 !important;
        font-size: 0.92rem !important;
        letter-spacing: 0.5px !important;
        padding: 11px 20px !important;
        width: 100% !important;
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35) !important;
        margin-top: 4px !important;
    }
    div.stButton > button[kind="primary"]:hover {
        box-shadow: 0 6px 18px rgba(37, 99, 235, 0.5) !important;
    }
    
    /* Text Area */
    div[data-testid="stTextArea"] {
        min-width: 0;
    }
    div[data-testid="stTextArea"] textarea {
        height: 140px !important;
        min-height: 140px !important;
        box-sizing: border-box !important;
        padding: 12px 14px 16px 14px !important;
        overflow-y: auto !important;
        resize: vertical;
    }
    
    /* Result Slide Elements */
    .result-card {
        background: #081020;
        border: 1px solid #1e293b;
        border-radius: 10px;
        padding: 16px 18px;
        margin-top: 14px;
        box-sizing: border-box;
        width: 100%;
        min-width: 0;
    }
    .verdict-tag {
        display: flex !important;
        align-items: center !important;
        justify-content: center;
        width: 100%;
        padding: 10px 14px !important;
        border-radius: 8px !important;
        height: 100% !important;
        min-height: 48px !important;
        font-weight: 700;
        font-size: 0.85rem;
        box-sizing: border-box;
        min-width: 0;
        overflow-wrap: anywhere;
        text-align: center;
    }
    .verdict-phish {
        background: rgba(239, 68, 68, 0.15);
        color: #f87171;
        border: 1px solid rgba(239, 68, 68, 0.4);
    }
    .verdict-safe {
        background: rgba(16, 185, 129, 0.15);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.4);
    }
    .verdict-warn {
        background: rgba(245, 158, 11, 0.15);
        color: #fbbf24;
        border: 1px solid rgba(245, 158, 11, 0.4);
    }
    
    .pill-badge {
        display: inline-block;
        padding: 3px 8px;
        margin: 2px;
        border-radius: 5px;
        font-size: 0.8rem;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        background: rgba(239, 68, 68, 0.12);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.3);
    }
    .pill-badge span {
        color: #94a3b8;
        font-size: 0.72rem;
        margin-left: 3px;
    }
    
    .sentence-item {
        background: #040814;
        border-left: 3px solid #ef4444;
        border-radius: 0 4px 4px 0;
        padding: 8px 10px;
        margin-bottom: 6px;
        font-size: 0.83rem;
        line-height: 1.4;
        color: #e2e8f0;
    }
    .annotated-viewer {
        background: #040814;
        border: 1px solid #16243b;
        border-radius: 6px;
        padding: 10px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.82rem;
        line-height: 1.5;
        color: #cbd5e1;
        white-space: pre-wrap;
        word-break: break-word;
        max-height: 380px;
        overflow-y: auto;
    }
    
    /* Bottom Footer */
    .app-footer {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding-top: 14px;
        margin-top: 20px;
        border-top: 1px solid #111e33;
        font-size: 0.75rem;
        color: #64748b;
    }
    .character-readout,
    .link-readout {
        display: flex;
        align-items: center;
        border: 1px solid transparent;
        border-radius: 6px;
        background: rgba(8, 16, 32, 0.72);
        padding: 4px 8px;
        color: #64748b;
        font-size: 0.78rem;
    }
    .character-readout strong,
    .link-readout strong {
        color: #94a3b8;
    }
    
    .confidence-box {
        display: flex;
        align-items: center;
        justify-content: center;
        flex-direction: column;
        padding: 8px 0;
        margin-top: 12px;
        margin-bottom: 8px;
        border-top: 1px solid #16243b;
        border-bottom: 1px solid #16243b;
        box-sizing: border-box;
        width: 100%;
        min-width: 0;
        min-height: 48px;
        height: auto;
        display: flex;
        flex-direction: row;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 8px 12px;
        margin: 0;
        border: 1px solid #16243b;
        border-radius: 8px;
        background: #040814;
        overflow-wrap: anywhere;
    }
    @media (max-width: 700px) {
        div[data-testid="stHorizontalBlock"] {
            flex-direction: column !important;
        }
        div[data-testid="stHorizontalBlock"] > div[data-testid="column"] {
            width: 100% !important;
            flex: 1 1 100% !important;
        }
    }
</style>
""", unsafe_allow_html=True)

# --- Detector Cache ---
@st.cache_resource(show_spinner=False)
def load_detector():
    try:
        return EmailPhishingDetector()
    except Exception as e:
        st.error(f"Error loading model artifacts: {e}")
        return None

detector = load_detector()
if not detector:
    st.stop()

# --- Sample Presets ---
SAMPLE_PRIZE = (
    "Subject: URGENT: Claim your $5,000,000 lottery cash prize and custom payment!\n\n"
    "Dear winner,\n"
    "Your email has won the international lottery prize. To process your direct payment wire transfer immediately, click here:\n"
    "http://international-lottery-wire.cc/claim.php\n\n"
    "Failure to claim within 24 hours will cancel your payment and rewards."
)

SAMPLE_BANK = (
    "Subject: Action Required: Your PayPal account has been temporarily restricted\n\n"
    "Dear customer,\n"
    "We detected unusual sign-in activity from an unrecognized device.\n"
    "Please verify your identity and confirm your account information immediately to restore full access:\n"
    "http://paypal-verification-alert.com/login.php\n\n"
    "If you do not verify within 12 hours, your account and payment methods will be suspended."
)

# --- Top Navigation Bar ---
st.markdown("""
<div class="top-nav">
    <div class="brand-logo">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m4.5 9 7.5 5 7.5-5"></path>
        </svg>
        <span>PhishGuard</span>
    </div>
    <div class="nav-actions">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="cursor: pointer;">
            <circle cx="12" cy="12" r="5"></circle>
            <line x1="12" y1="1" x2="12" y2="3"></line>
            <line x1="12" y1="21" x2="12" y2="23"></line>
            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
            <line x1="1" y1="12" x2="3" y2="12"></line>
            <line x1="21" y1="12" x2="23" y2="12"></line>
            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
        </svg>
        <div class="status-badge">
            <span class="status-dot"></span> Ready
        </div>
    </div>
</div>
""", unsafe_allow_html=True)

# --- Hero Header ---
st.markdown("""
<div class="hero-container">
    <div class="hero-icon-box">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m4.5 9 7.5 5 7.5-5"></path>
        </svg>
    </div>
    <div>
        <h1 class="hero-title">Email <span class="highlight-blue">Phishing</span> and <span class="highlight-cyan">Spam</span> Detector</h1>
        <p class="hero-subtitle">Analyze copied emails in real-time and inspect contributing words and sentences.</p>
    </div>
</div>
""", unsafe_allow_html=True)

if "email_text_val" not in st.session_state:
    st.session_state["email_text_val"] = ""

# --- Quick Test Samples ---
st.markdown("""
<div class="glass-card" style="padding-bottom: 12px;">
    <div class="card-header-title">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"></path>
        </svg>
        <span>Quick Test Samples</span>
    </div>
</div>
""", unsafe_allow_html=True)

col_samp1, col_samp2 = st.columns(2)
with col_samp1:
    if st.button("🚨 Urgent Prize Scam  |  You've won a prize! Claim now.. ›", key="btn_prize", use_container_width=True):
        st.session_state["email_text_val"] = SAMPLE_PRIZE

with col_samp2:
    if st.button("🛡️ Banking Security Alert  |  Your account has been limited.. ›", key="btn_bank", use_container_width=True):
        st.session_state["email_text_val"] = SAMPLE_BANK

# --- Email Input Area ---
cur_text = st.session_state["email_text_val"]
text_length = len(cur_text)

st.markdown(f"""
<div style="display: flex; justify-content: space-between; align-items: center; margin-top: 10px; margin-bottom: 4px;">
    <div style="display: flex; align-items: center; gap: 6px; font-weight: 600; font-size: 0.88rem; color: #f1f5f9;">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="2" y="4" width="20" height="16" rx="2"></rect>
            <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"></path>
        </svg>
        <span>Paste the email you copied from anywhere:</span>
    </div>
    <div class="character-readout"><strong>{text_length}</strong>&nbsp;/&nbsp;5000</div>
</div>
""", unsafe_allow_html=True)

email_input = st.text_area(
    label="Email input",
    value=st.session_state["email_text_val"],
    height=140,
    placeholder="Paste copied email here (including headers, subject, body, or links)...",
    label_visibility="collapsed"
)
st.session_state["email_text_val"] = email_input

# Detected URLs indicator
urls_found = detector.extract_urls(email_input) if email_input else []
st.markdown(f"""
<div class="link-readout">
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
        <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
    </svg>
    <span>&nbsp;Detected Links / URLs: <strong>{len(urls_found)}</strong></span>
</div>
""", unsafe_allow_html=True)

# Full-width ANALYZE Button
analyze_clicked = st.button("🔍  ANALYZE", type="primary", use_container_width=True)

# --- Result Slide ---
if analyze_clicked or ("analysis_result" in st.session_state and email_input.strip()):
    if not email_input.strip():
        st.warning("Please paste an email text above to analyze.")
    else:
        with st.spinner("Analyzing email..."):
            res = detector.analyze(email_input)
            st.session_state["analysis_result"] = res

        st.markdown('<div class="result-card">', unsafe_allow_html=True)
        
        # Status Banner
        if res["verdict"] == "PHISHING DETECTED":
            tag_class = "verdict-phish"
            verdict_label = "PHISHING DETECTED"
        elif res["verdict"] == "SUSPICIOUS / REVIEW ADVISED":
            tag_class = "verdict-warn"
            verdict_label = "SUSPICIOUS CONTENT"
        else:
            tag_class = "verdict-safe"
            verdict_label = "LEGITIMATE EMAIL"

        col_res_l, col_res_r = st.columns([3, 2])
        with col_res_l:
            st.markdown(f'<div class="verdict-tag {tag_class}">{verdict_label} — {res["risk_tier"]}</div>', unsafe_allow_html=True)

        with col_res_r:
            st.markdown(f"""
            <div class="confidence-box">
                <span style="font-size: 0.75rem; color: #64748b; text-transform: uppercase; font-weight: 600;">Phishing Confidence:</span>
                <strong style="font-size: 1.1rem; color: #38bdf8;">{res['phishing_confidence']}%</strong>
            </div>
            """, unsafe_allow_html=True)

        st.progress(res['phishing_confidence'] / 100.0)

        # Inspector Columns
        col_findings, col_preview = st.columns([1, 1], gap="small")

        # Left Pane: Words and Sentences
        with col_findings:
            st.markdown('<div style="font-weight: 700; font-size: 0.86rem; color: #f1f5f9; margin-top: 8px; margin-bottom: 4px;">Words That Make It Phishy</div>', unsafe_allow_html=True)
            if res["suspicious_words"]:
                pills = ""
                for w in res["suspicious_words"]:
                    pills += f'<div class="pill-badge">{w["word"]}<span>+{w["contribution"]:.2f}</span></div>'
                st.markdown(pills, unsafe_allow_html=True)
            else:
                st.caption("No positive phishing tokens detected.")

            st.markdown('<div style="font-weight: 700; font-size: 0.86rem; color: #f1f5f9; margin-top: 10px; margin-bottom: 4px;">Suspicious Sentences</div>', unsafe_allow_html=True)
            if res["suspicious_sentences"]:
                for s in res["suspicious_sentences"][:3]:
                    st.markdown(f"""
                    <div class="sentence-item">
                        <div style="font-size: 0.72rem; color: #f87171; font-weight: 700;">{s['status'].upper()} (+{s['score']:.2f})</div>
                        "{s['sentence']}"
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.caption("No sentences scored above risk threshold.")

        # Right Pane: Annotated Email Text
        with col_preview:
            st.markdown('<div style="font-weight: 700; font-size: 0.86rem; color: #f1f5f9; margin-top: 8px; margin-bottom: 4px;">Annotated Email Preview</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="annotated-viewer">{res["highlighted_html"]}</div>', unsafe_allow_html=True)

        st.markdown('</div>', unsafe_allow_html=True)

# --- Footer ---
st.markdown("""
<div class="app-footer">
    <div>PhishGuard &nbsp;|&nbsp; Machine Learning Email Security Pipeline &nbsp;|&nbsp; Powered by Scikit-Learn and Streamlit</div>
    <div style="display: flex; align-items: center; gap: 6px;">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
        </svg>
        <span>Stay Safe. Think Before You Click.</span>
    </div>
</div>
""", unsafe_allow_html=True)



