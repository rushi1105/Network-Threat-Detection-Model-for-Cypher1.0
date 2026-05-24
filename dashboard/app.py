import streamlit as st
import pandas as pd
import numpy as np
import time
import random
import os
import joblib
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

# ---------------------------------------------------------------------------
# Page Config
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Cypher  --  Threat Operations",
    page_icon="CY",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Apple Health Design System  (light, clean, SF-style)
# ---------------------------------------------------------------------------
st.markdown("""
<style>
/* ----- SF Pro system font stack ----- */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display',
                 'SF Pro Text', 'Helvetica Neue', sans-serif;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
}

/* ----- light background like Health app ----- */
[data-testid="stAppViewContainer"] {
    background-color: #F2F2F7 !important;
}
[data-testid="stHeader"] {
    background-color: transparent !important;
}
[data-testid="stHeader"] * {
    color: #1C1C1E !important;
}
[data-testid="collapsedControl"] {
    color: #1C1C1E !important;
}
[data-testid="collapsedControl"] svg {
    fill: #1C1C1E !important;
}
section[data-testid="stSidebar"] {
    background-color: #FFFFFF !important;
    border-right: 1px solid #E5E5EA !important;
}
section[data-testid="stSidebar"] * {
    color: #1C1C1E !important;
}
section[data-testid="stSidebar"] .stSlider label,
section[data-testid="stSidebar"] .stCaption {
    color: #8E8E93 !important;
}

/* ----- white card  ----- */
.health-card {
    background: #FFFFFF;
    border-radius: 16px;
    padding: 20px 22px;
    margin-bottom: 12px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.06), 0 1px 2px rgba(0,0,0,0.04);
    transition: box-shadow 0.2s ease;
}
.health-card:hover {
    box-shadow: 0 4px 12px rgba(0,0,0,0.08);
}
.health-label {
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #8E8E93;
    margin-bottom: 4px;
}
.health-value {
    font-size: 1.85rem;
    font-weight: 700;
    letter-spacing: -0.03em;
    line-height: 1.15;
}

/* Apple system colours */
.cl-red    { color: #FF3B30; }
.cl-orange { color: #FF9500; }
.cl-yellow { color: #FFCC00; }
.cl-green  { color: #34C759; }
.cl-teal   { color: #5AC8FA; }
.cl-blue   { color: #007AFF; }
.cl-indigo { color: #5856D6; }
.cl-purple { color: #AF52DE; }
.cl-pink   { color: #FF2D55; }
.cl-gray   { color: #8E8E93; }
.cl-dark   { color: #1C1C1E; }

/* ----- status strip ----- */
.status-strip {
    border-radius: 14px;
    padding: 16px 20px;
    text-align: center;
    margin-bottom: 14px;
}
.strip-ok {
    background: rgba(52,199,89,0.08);
    border: 1px solid rgba(52,199,89,0.2);
}
.strip-alert {
    background: rgba(255,59,48,0.08);
    border: 1px solid rgba(255,59,48,0.2);
}
.strip-idle {
    background: rgba(142,142,147,0.06);
    border: 1px solid rgba(142,142,147,0.15);
}
.strip-title {
    font-size: 0.95rem;
    font-weight: 700;
    margin: 0;
}
.strip-sub {
    font-size: 0.75rem;
    color: #8E8E93;
    margin: 3px 0 0 0;
    font-weight: 400;
}

/* pulsing dot */
.pdot {
    width: 8px; height: 8px;
    border-radius: 50%;
    display: inline-block;
    margin-right: 7px;
    vertical-align: middle;
}
.pdot-g { background:#34C759; animation: pdp 2s infinite; }
.pdot-r { background:#FF3B30; animation: pdp 2s infinite; }
@keyframes pdp {
    0%   { box-shadow: 0 0 0 0 rgba(52,199,89,0.5); }
    70%  { box-shadow: 0 0 0 5px rgba(52,199,89,0); }
    100% { box-shadow: 0 0 0 0 rgba(52,199,89,0); }
}

/* ----- console ----- */
.console {
    background: #1C1C1E;
    border-radius: 12px;
    font-family: 'SF Mono', 'Menlo', 'Fira Code', monospace;
    font-size: 0.74rem;
    padding: 14px 16px;
    height: 230px;
    overflow-y: auto;
    color: rgba(255,255,255,0.7);
    line-height: 1.5;
}
.lg-t { color: rgba(255,255,255,0.3); margin-right:6px; }
.lg-g { color: #34C759; }
.lg-r { color: #FF3B30; font-weight:600; }

/* ----- section labels ----- */
.sec {
    font-size: 0.65rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #8E8E93;
    margin: 18px 0 8px 0;
}

/* ----- title bar ----- */
.tbar {
    display: flex; align-items: flex-end; justify-content: space-between;
    padding-bottom: 12px; margin-bottom: 16px;
    border-bottom: 1px solid #E5E5EA;
}
.tbar h1 {
    margin:0; font-size:1.65rem; font-weight:800;
    letter-spacing:-0.03em; color:#1C1C1E;
}
.tbar p {
    margin:3px 0 0 0; font-size:0.8rem; color:#8E8E93; font-weight:400;
}
.tnode-label {
    font-size:0.6rem; text-transform:uppercase; letter-spacing:0.1em; color:#8E8E93;
}
.tnode-id {
    font-size:0.85rem; font-weight:600; color:#007AFF;
    font-family:'SF Mono','Menlo',monospace;
}

/* Override Streamlit tab bar to match Apple aesthetic */
[data-testid="stTabs"] button {
    color: #8E8E93 !important;
    font-weight: 600 !important;
    font-size: 0.85rem !important;
}
[data-testid="stTabs"] button[aria-selected="true"] {
    color: #007AFF !important;
    border-bottom-color: #007AFF !important;
}

/* Make dataframes and inputs blend */
[data-testid="stDataFrame"] {
    border-radius: 12px;
    overflow: hidden;
}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def card(label, value, accent="cl-blue"):
    st.markdown(f"""
    <div class="health-card">
        <div class="health-label">{label}</div>
        <div class="health-value {accent}">{value}</div>
    </div>
    """, unsafe_allow_html=True)


def apple_fig(fig, height=300, **kw):
    """Apply Apple Health chart styling — light background, thin gray grids."""
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#FFFFFF",
        font=dict(family="Inter, -apple-system, sans-serif", color="#1C1C1E", size=11),
        margin=dict(l=14, r=14, t=44, b=14),
        height=height,
        xaxis=dict(showgrid=False, zeroline=False,
                   tickfont=dict(size=10, color="#8E8E93")),
        yaxis=dict(showgrid=True, gridcolor="#F2F2F7", zeroline=False,
                   tickfont=dict(size=10, color="#8E8E93")),
        legend=dict(font=dict(size=10, color="#8E8E93"), bgcolor="rgba(0,0,0,0)")
    )
    if kw:
        fig.update_layout(**kw)
    return fig


# ---------------------------------------------------------------------------
# Load models + data
# ---------------------------------------------------------------------------
@st.cache_resource
def load_models():
    clf, anom = None, None
    for p, setter in [("ml/threat_classifier.pkl", "clf"), ("ml/anomaly_detector.pkl", "anom")]:
        if os.path.exists(p):
            try:
                if setter == "clf": clf = joblib.load(p)
                else: anom = joblib.load(p)
            except Exception:
                pass
    return clf, anom

@st.cache_data
def load_ds():
    p = "data/final_dataset.csv"
    return pd.read_csv(p) if os.path.exists(p) else pd.DataFrame()

classifier, anomaly_detector = load_models()
dataset = load_ds()


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
st.sidebar.markdown("""
<div style="text-align:center; padding:20px 0 12px 0;">
    <div style="font-size:1.4rem; font-weight:800; letter-spacing:-0.03em; color:#1C1C1E;">Cypher</div>
    <div style="font-size:0.6rem; font-weight:600; letter-spacing:0.12em; color:#8E8E93; margin-top:1px;">THREAT OPERATIONS</div>
</div>
""", unsafe_allow_html=True)

st.sidebar.markdown('<div class="sec">System Health</div>', unsafe_allow_html=True)
st.sidebar.success("Classifier: Online" if classifier else "Classifier: Offline")
st.sidebar.success("Anomaly Engine: Online" if anomaly_detector else "Anomaly Engine: Offline")

st.sidebar.markdown('<div class="sec">Simulation</div>', unsafe_allow_html=True)
sim_speed = st.sidebar.slider("Refresh interval (s)", 0.3, 3.0, 1.0, 0.1)
sensitivity = st.sidebar.slider("Detection threshold", 0.0, 1.0, 0.5, 0.05)

st.sidebar.markdown("---")
st.sidebar.caption("Cypher Network Security  --  Secure endpoint active")


# ---------------------------------------------------------------------------
# Title
# ---------------------------------------------------------------------------
st.markdown("""
<div class="tbar">
    <div>
        <h1>Threat Operations</h1>
        <p>Real-time ML network monitoring and intrusion analysis</p>
    </div>
    <div style="text-align:right">
        <div class="tnode-label">Endpoint</div>
        <div class="tnode-id">CYPHER_PROD_01</div>
    </div>
</div>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------
tabs = st.tabs(["Operations", "PCAP Analyzer", "Model Diagnostics", "Dataset"])

# session state
if "pkts" not in st.session_state:   st.session_state.pkts = 24590
if "threats" not in st.session_state: st.session_state.threats = 3
if "hist" not in st.session_state:
    st.session_state.hist = pd.DataFrame({
        "ts": [datetime.now().strftime("%H:%M:%S")]*20,
        "pkt":[25]*20, "avg_sz":[random.randint(200,1000) for _ in range(20)],
        "tcp":[random.randint(5,20) for _ in range(20)],
        "udp":[random.randint(1,10) for _ in range(20)],
        "ips":[random.randint(2,8) for _ in range(20)],
        "syn":[random.randint(0,4) for _ in range(20)],
        "prob":[random.uniform(0.01,0.15) for _ in range(20)],
    })
if "logs" not in st.session_state:
    n = datetime.now().strftime("%H:%M:%S")
    st.session_state.logs = [
        f"<span class='lg-t'>{n}</span><span class='lg-g'>[INIT]</span> Pipeline ready.",
        f"<span class='lg-t'>{n}</span><span class='lg-g'>[ML]</span> RandomForest loaded.",
    ]


# ===========================  TAB 1  =======================================
with tabs[0]:
    cL, cR = st.columns([1, 2], gap="medium")

    with cL:
        live = st.toggle("Start live feed", value=False)
        sp = st.empty()  # status placeholder

        st.markdown('<div class="sec">Key Metrics</div>', unsafe_allow_html=True)
        k1, k2 = st.columns(2); k3, k4 = st.columns(2)
        p1,p2,p3,p4 = k1.empty(), k2.empty(), k3.empty(), k4.empty()

        st.markdown('<div class="sec">Event Log</div>', unsafe_allow_html=True)
        lp = st.empty()

    with cR:
        st.markdown('<div class="sec">Threat Probability</div>', unsafe_allow_html=True)
        ch1 = st.empty()
        cx1, cx2 = st.columns(2)
        with cx1: st.markdown('<div class="sec">Protocol Mix</div>', unsafe_allow_html=True)
        with cx2: st.markdown('<div class="sec">Packet Size</div>', unsafe_allow_html=True)
        ch2, ch3 = cx1.empty(), cx2.empty()

    def draw(h, anom=False, ip=0, syn=0):
        # status strip
        if live and anom:
            sp.markdown("""<div class="status-strip strip-alert">
                <p class="strip-title" style="color:#FF3B30;"><span class="pdot pdot-r"></span>Intrusion Detected</p>
                <p class="strip-sub">Blocking malicious connections</p></div>""", unsafe_allow_html=True)
        elif live:
            sp.markdown("""<div class="status-strip strip-ok">
                <p class="strip-title" style="color:#34C759;"><span class="pdot pdot-g"></span>All Systems Nominal</p>
                <p class="strip-sub">AI engine scanning normally</p></div>""", unsafe_allow_html=True)
        else:
            sp.markdown("""<div class="status-strip strip-idle">
                <p class="strip-title" style="color:#8E8E93;">Standby</p>
                <p class="strip-sub">Toggle live feed to begin monitoring</p></div>""", unsafe_allow_html=True)

        with p1: card("Packets Scanned", f"{st.session_state.pkts:,}", "cl-blue")
        with p2: card("Threats", str(st.session_state.threats), "cl-red" if st.session_state.threats else "cl-green")
        with p3: card("Unique IPs", str(ip or int(h["ips"].iloc[-1])), "cl-indigo")
        with p4:
            r = "Critical" if syn>10 else ("Elevated" if syn>3 else "Low")
            card("SYN Risk", r, "cl-red" if r=="Critical" else ("cl-orange" if r=="Elevated" else "cl-green"))

        html = "".join(f"<div style='margin-bottom:4px'>{l}</div>" for l in reversed(st.session_state.logs))
        lp.markdown(f"<div class='console'>{html}</div>", unsafe_allow_html=True)

        # charts
        f1 = go.Figure()
        f1.add_trace(go.Scatter(x=h["ts"], y=h["prob"], mode="lines",
            line=dict(color="#FF3B30", width=2.5, shape="spline"),
            fill="tozeroy", fillcolor="rgba(255,59,48,0.06)", name="Threat Prob"))
        apple_fig(f1, 290, yaxis=dict(range=[0,1.05], showgrid=True, gridcolor="#F2F2F7"))
        ch1.plotly_chart(f1, use_container_width=True)

        f2 = go.Figure()
        f2.add_trace(go.Bar(x=h["ts"], y=h["tcp"], name="TCP", marker_color="#007AFF", marker_cornerradius=5))
        f2.add_trace(go.Bar(x=h["ts"], y=h["udp"], name="UDP", marker_color="#AF52DE", marker_cornerradius=5))
        apple_fig(f2, 230, barmode="stack",
                  legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1))
        ch2.plotly_chart(f2, use_container_width=True)

        f3 = go.Figure()
        f3.add_trace(go.Scatter(x=h["ts"], y=h["avg_sz"], mode="lines",
            line=dict(color="#34C759", width=2, shape="spline"),
            fill="tozeroy", fillcolor="rgba(52,199,89,0.05)", name="Avg Bytes"))
        apple_fig(f3, 230)
        ch3.plotly_chart(f3, use_container_width=True)

    if live:
        while True:
            if not dataset.empty:
                lb = "attack" if random.random()<0.12 else "normal"
                pool = dataset[dataset["label"]==lb]
                if not pool.empty:
                    r = pool.sample(1).iloc[0]
                    pkt,sz,tc,uc,ip,syn = int(r["packet_count"]),float(r["avg_packet_size"]),int(r["tcp_count"]),int(r["udp_count"]),int(r["unique_ips"]),int(r["syn_count"])
                else:
                    pkt,sz,tc,uc,ip,syn = 25,random.randint(100,1400),random.randint(5,20),random.randint(0,10),random.randint(2,12),random.randint(0,5)
            else:
                pkt,sz,tc = 25,random.randint(100,1400),random.randint(5,20)
                uc,ip,syn = max(0,25-tc),random.randint(2,12),random.randint(0,5)

            if classifier:
                fdf = pd.DataFrame([{"packet_count":pkt,"avg_packet_size":sz,"tcp_count":tc,"udp_count":uc,"unique_ips":ip,"syn_count":syn}])
                prob = float(classifier.predict_proba(fdf)[0][1])
            else:
                prob = random.uniform(0.7,0.99) if (syn>10 or (tc>22 and ip>15)) else random.uniform(0.01,0.15)

            st.session_state.pkts += pkt
            an = prob > sensitivity
            if an: st.session_state.threats += 1

            now = datetime.now().strftime("%H:%M:%S")
            if an:
                st.session_state.logs.append(f"<span class='lg-t'>{now}</span><span class='lg-r'>[ALERT]</span> Avg {sz:.0f}B  TCP {tc}  SYN {syn}  Prob {prob*100:.1f}%")
            else:
                st.session_state.logs.append(f"<span class='lg-t'>{now}</span><span class='lg-g'>[OK]</span> TCP={tc} UDP={uc} SYN={syn}")
            if len(st.session_state.logs)>30: st.session_state.logs.pop(0)

            row = {"ts":now,"pkt":pkt,"avg_sz":sz,"tcp":tc,"udp":uc,"ips":ip,"syn":syn,"prob":prob}
            h = pd.concat([st.session_state.hist, pd.DataFrame([row])], ignore_index=True)
            if len(h)>25: h = h.iloc[1:].reset_index(drop=True)
            st.session_state.hist = h
            draw(h, an, ip, syn)
            time.sleep(sim_speed)
    else:
        draw(st.session_state.hist)


# ===========================  TAB 2  =======================================
with tabs[1]:
    st.markdown('<div class="sec">PCAP Traffic Analysis</div>', unsafe_allow_html=True)
    st.caption("Extract features from packet captures and score them against the trained classifier.")

    pcaps = [f for f in os.listdir("data") if f.endswith(".pcap")] if os.path.exists("data") else []
    if not pcaps:
        st.warning("No `.pcap` files found in `data/`.")
    else:
        lc, rc = st.columns([1,2], gap="medium")
        with lc:
            sel = st.selectbox("Capture file", pcaps)
            mx = st.number_input("Max packets", 100, 20000, 2000, 100)
            path = os.path.join("data", sel)
            sz_mb = os.path.getsize(path)/(1024*1024)
            st.caption(f"{sel}  --  {sz_mb:.2f} MB")
            go_btn = st.button("Run analysis", use_container_width=True, type="primary")
        with rc:
            rp = st.empty()

        if go_btn:
            with st.spinner("Extracting features..."):
                from scapy.all import PcapReader
                from scapy.layers.inet import IP, TCP, UDP
                wins, cur, cnt = [], [], 0
                bar = st.progress(0.0)
                try:
                    with PcapReader(path) as rdr:
                        for p in rdr:
                            cnt += 1
                            if cnt > mx: break
                            cur.append(p)
                            if len(cur)>=25: wins.append(cur); cur=[]
                    if cur: wins.append(cur)
                    rows = []
                    for i,w in enumerate(wins):
                        bar.progress(min((i+1)/len(wins),1.0))
                        szs,tc,uc,ips_s,sc = [],0,0,set(),0
                        for pk in w:
                            szs.append(len(pk))
                            if pk.haslayer(IP):
                                ips_s.add(pk[IP].src); ips_s.add(pk[IP].dst)
                                if pk.haslayer(TCP):
                                    tc+=1
                                    if "S" in str(pk[TCP].flags): sc+=1
                                elif pk.haslayer(UDP): uc+=1
                        rows.append({"block":i+1,"packet_count":len(w),
                            "avg_packet_size":sum(szs)/len(szs) if szs else 0,
                            "tcp_count":tc,"udp_count":uc,"unique_ips":len(ips_s),"syn_count":sc})
                    bar.empty()
                    pdf = pd.DataFrame(rows)
                    if not pdf.empty:
                        xcols = ["packet_count","avg_packet_size","tcp_count","udp_count","unique_ips","syn_count"]
                        if classifier:
                            pdf["prob"] = classifier.predict_proba(pdf[xcols])[:,1]
                            pdf["pred"] = classifier.predict(pdf[xcols])
                        else:
                            pdf["prob"] = [0.95 if r["syn_count"]>5 else random.uniform(0.01,0.18) for _,r in pdf.iterrows()]
                            pdf["pred"] = ["attack" if p>0.5 else "normal" for p in pdf["prob"]]
                        if anomaly_detector:
                            pdf["anom"] = anomaly_detector.predict(pdf[xcols])
                        else:
                            pdf["anom"] = 1
                        with rp.container():
                            st.success(f"Processed {cnt} packets across {len(pdf)} blocks.")
                            mc1,mc2,mc3 = st.columns(3)
                            with mc1: card("Blocks", str(len(pdf)), "cl-blue")
                            with mc2: card("Attack Blocks", str(sum(pdf["pred"]=="attack")), "cl-red")
                            with mc3: card("Outliers", str(sum(pdf["anom"]==-1)), "cl-purple")
                            fig = go.Figure()
                            fig.add_trace(go.Scatter(x=pdf["block"]*25, y=pdf["prob"], mode="lines",
                                line=dict(color="#FF3B30", width=2.5, shape="spline"),
                                fill="tozeroy", fillcolor="rgba(255,59,48,0.06)", name="Threat Prob"))
                            apple_fig(fig, 340,
                                title=dict(text=f"Threat timeline  --  {sel}", font=dict(size=13, color="#8E8E93")),
                                xaxis_title="Packet #", yaxis=dict(range=[0,1.05], showgrid=True, gridcolor="#F2F2F7"))
                            st.plotly_chart(fig, use_container_width=True)
                            atk = pdf[pdf["pred"]=="attack"]
                            if not atk.empty:
                                st.markdown('<div class="sec">Flagged Blocks</div>', unsafe_allow_html=True)
                                st.dataframe(atk[["block","packet_count","avg_packet_size","tcp_count","udp_count","unique_ips","syn_count","prob"]], use_container_width=True)
                            else:
                                st.success("No threats detected in this capture.")
                except Exception as e:
                    st.error(f"Parse error: {e}")


# ===========================  TAB 3  =======================================
with tabs[2]:
    dl, dr = st.columns(2, gap="medium")

    with dl:
        st.markdown('<div class="sec">Feature Importance</div>', unsafe_allow_html=True)
        if classifier:
            imp = classifier.feature_importances_
            feats = ["packet_count","avg_packet_size","tcp_count","udp_count","unique_ips","syn_count"]
            dfi = pd.DataFrame({"Feature":feats,"Importance":imp}).sort_values("Importance", ascending=True)
            fig = go.Figure(go.Bar(x=dfi["Importance"], y=dfi["Feature"], orientation="h",
                marker=dict(color=dfi["Importance"],
                            colorscale=[[0,"#5856D6"],[0.5,"#007AFF"],[1,"#34C759"]],
                            cornerradius=6)))
            apple_fig(fig, 310)
            fig.update_layout(showlegend=False)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Train the classifier to view feature importances.")

        st.markdown('<div class="sec">Anomaly Engine</div>', unsafe_allow_html=True)
        st.markdown("""
        The Isolation Forest model operates as an unsupervised anomaly sentinel,
        isolating outlier packets by feature distribution rather than labeled examples.

        - **Dataset**: `data/aggregated_features_2.csv`
        - **Contamination**: 5 %
        """)

    with dr:
        st.markdown('<div class="sec">What-If Sandbox</div>', unsafe_allow_html=True)
        st.caption("Adjust features and observe the classifier response in real time.")
        in_pkt = st.slider("Packets in window", 1, 100, 25)
        in_sz  = st.slider("Avg packet size (B)", 40.0, 1500.0, 450.0, 10.0)
        in_tcp = st.slider("TCP count", 0, in_pkt, int(in_pkt*0.6))
        in_udp = st.slider("UDP count", 0, in_pkt-in_tcp, int(in_pkt*0.3))
        in_ips = st.slider("Unique IPs", 1, 50, 4)
        in_syn = st.slider("SYN flags", 0, max(in_tcp,1), 0)

        inp = pd.DataFrame([{"packet_count":in_pkt,"avg_packet_size":in_sz,"tcp_count":in_tcp,
                             "udp_count":in_udp,"unique_ips":in_ips,"syn_count":in_syn}])
        if classifier:
            pr = float(classifier.predict_proba(inp)[0][1]); lb = classifier.predict(inp)[0]
        else:
            pr = 0.92 if (in_syn>8 or (in_tcp>20 and in_ips>15)) else random.uniform(0.01,0.18)
            lb = "attack" if pr>0.5 else "normal"
        ap = anomaly_detector.predict(inp)[0] if anomaly_detector else (-1 if in_syn>15 else 1)

        st.markdown("---")
        r1, r2 = st.columns(2)
        with r1: card("Classifier", f"{'THREAT' if lb=='attack' else 'NORMAL'}  ({pr*100:.1f}%)",
                       "cl-red" if lb=="attack" else "cl-green")
        with r2: card("Anomaly", "Outlier" if ap==-1 else "Inlier",
                       "cl-purple" if ap==-1 else "cl-teal")

        fig = go.Figure(go.Indicator(
            mode="gauge+number", value=pr*100,
            title=dict(text="Severity Index", font=dict(size=12, color="#8E8E93")),
            number=dict(suffix="%", font=dict(size=26, color="#1C1C1E")),
            gauge=dict(
                axis=dict(range=[0,100], tickwidth=0, tickcolor="rgba(0,0,0,0)"),
                bar=dict(color="#FF3B30" if lb=="attack" else "#34C759", thickness=0.22),
                bgcolor="#F2F2F7", borderwidth=0,
                steps=[
                    dict(range=[0,35],  color="rgba(52,199,89,0.08)"),
                    dict(range=[35,70], color="rgba(255,149,0,0.08)"),
                    dict(range=[70,100],color="rgba(255,59,48,0.08)"),
                ],
            ),
        ))
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          height=185, margin=dict(l=24,r=24,t=38,b=12))
        st.plotly_chart(fig, use_container_width=True)


# ===========================  TAB 4  =======================================
with tabs[3]:
    if dataset.empty:
        st.warning("`data/final_dataset.csv` not found.")
    else:
        lc, rc = st.columns([1,2], gap="medium")
        with lc:
            st.markdown('<div class="sec">Summary</div>', unsafe_allow_html=True)
            total = len(dataset); atk = sum(dataset["label"]=="attack"); nrm = total-atk
            card("Total records", f"{total:,}", "cl-blue")
            card("Normal", f"{nrm:,}  ({nrm/total*100:.0f}%)", "cl-green")
            card("Attack", f"{atk:,}  ({atk/total*100:.0f}%)", "cl-red")
            fig = go.Figure(go.Pie(
                labels=["Normal","Attack"], values=[nrm,atk],
                marker=dict(colors=["#34C759","#FF3B30"]),
                hole=0.55, textinfo="percent",
                textfont=dict(size=12, color="#1C1C1E"),
                hoverinfo="label+value"))
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                              margin=dict(l=10,r=10,t=10,b=10), height=210, showlegend=False)
            st.plotly_chart(fig, use_container_width=True)

        with rc:
            st.markdown('<div class="sec">Feature Scatter</div>', unsafe_allow_html=True)
            cols = [c for c in dataset.columns if c!="label"]
            fx = st.selectbox("X axis", cols, index=1)
            fy = st.selectbox("Y axis", cols, index=4)
            fig = px.scatter(dataset, x=fx, y=fy, color="label",
                             color_discrete_map={"normal":"#34C759","attack":"#FF3B30"}, opacity=0.5)
            apple_fig(fig, 330, title=dict(text=f"{fx}  vs  {fy}", font=dict(size=13, color="#8E8E93")))
            st.plotly_chart(fig, use_container_width=True)

        st.markdown('<div class="sec">Records</div>', unsafe_allow_html=True)
        filt = st.radio("Show", ["All","Attack only","Normal only"], horizontal=True)
        df = dataset
        if filt=="Attack only": df = dataset[dataset["label"]=="attack"]
        elif filt=="Normal only": df = dataset[dataset["label"]=="normal"]
        st.dataframe(df, use_container_width=True, height=280)