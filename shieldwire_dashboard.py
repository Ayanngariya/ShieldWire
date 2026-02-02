import streamlit as st
import pandas as pd
from shieldwire_sniffer import ShieldWire
import time

st.set_page_config(page_title="ShieldWire - AI Traffic Guardian", layout="wide", page_icon="🛡️")

# Custom CSS for professional look
st.markdown("""
<style>
    .big-alert {
        background: linear-gradient(135deg, #ff4444 0%, #cc0000 100%);
        color: white;
        padding: 20px;
        border-radius: 10px;
        text-align: center;
        font-size: 24px;
        font-weight: bold;
        margin: 20px 0;
        animation: pulse 2s infinite;
        box-shadow: 0 4px 15px rgba(255, 68, 68, 0.4);
    }
    @keyframes pulse {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.85; transform: scale(1.02); }
    }
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 20px;
        border-radius: 10px;
        color: white;
        text-align: center;
        box-shadow: 0 4px 15px rgba(102, 126, 234, 0.3);
    }
    .developer-card {
        background: linear-gradient(135deg, #2d3748 0%, #1a202c 100%);
        padding: 25px;
        border-radius: 15px;
        color: white;
        margin: 20px 0;
        box-shadow: 0 8px 20px rgba(0, 0, 0, 0.3);
    }
    .developer-card h3 {
        color: #4fd1c5;
        margin-bottom: 10px;
    }
    .developer-card a {
        color: #4fd1c5;
        text-decoration: none;
        font-weight: bold;
    }
    .developer-card a:hover {
        color: #81e6d9;
    }
    .stButton>button {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border: none;
        border-radius: 8px;
        padding: 10px 24px;
        font-weight: bold;
        transition: all 0.3s;
    }
    .stButton>button:hover {
        transform: translateY(-2px);
        box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
    }
    .threat-badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 12px;
        font-size: 12px;
        font-weight: bold;
        margin: 2px;
    }
    .threat-high {
        background-color: #ff4444;
        color: white;
    }
    .threat-medium {
        background-color: #ffaa00;
        color: white;
    }
    .threat-low {
        background-color: #44ff44;
        color: black;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'shield' not in st.session_state:
    st.session_state.shield = None
    st.session_state.running = False
    st.session_state.vt_api_key = ""

# Header with gradient
st.markdown("""
    <div style='background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); 
                padding: 30px; 
                border-radius: 15px; 
                margin-bottom: 30px;
                box-shadow: 0 8px 20px rgba(102, 126, 234, 0.3);'>
        <h1 style='color: white; margin: 0; text-align: center;'>
            🛡️ ShieldWire - AI Traffic Guardian
        </h1>
        <p style='color: #e0e0e0; text-align: center; margin-top: 10px; font-size: 18px;'>
            Real-time Network Threat Detection Using Behavioral AI
        </p>
    </div>
""", unsafe_allow_html=True)

# Developer Section
st.markdown("""
    <div class='developer-card'>
        <h3>👨‍💻 Developer</h3>
        <p style='font-size: 18px; margin: 10px 0;'><strong>Ayan Ngariya</strong></p>
        <p style='color: #a0aec0; margin: 5px 0;'>Sophomore | Computer Science Major | Cybersecurity Minor</p>
        <p style='color: #a0aec0; margin: 5px 0;'>Clemson University</p>
        <p style='margin-top: 15px;'>
            <a href='https://www.linkedin.com/in/ayan-ngariya-32b324271' target='_blank'>
                🔗 LinkedIn Profile
            </a>
        </p>
    </div>
""", unsafe_allow_html=True)

# Sidebar Configuration
with st.sidebar:
    st.header("⚙️ Control Panel")
    
    # VirusTotal API Configuration
    st.subheader("🔐 VirusTotal API")
    vt_key = st.text_input(
        "API Key (Optional)", 
        type="password",
        value=st.session_state.vt_api_key,
        help="Get free API key from virustotal.com"
    )
    if vt_key != st.session_state.vt_api_key:
        st.session_state.vt_api_key = vt_key
        st.session_state.shield = None  # Reset shield with new API key
    
    st.divider()
    
    # Capture Settings
    packet_count = st.slider("Packets to Capture", 10, 500, 100, 10)
    
    # Network Interface (optional)
    interface = st.text_input("Network Interface (Optional)", "", 
                             help="Leave empty for default. e.g., 'eth0', 'wlan0', 'Wi-Fi'")
    
    st.divider()
    
    # Start/Stop Controls
    if st.button("🚀 Start Monitoring", type="primary", use_container_width=True):
        st.session_state.running = True
        
        # Initialize ShieldWire with API key
        if st.session_state.shield is None or st.session_state.vt_api_key:
            api_key = st.session_state.vt_api_key if st.session_state.vt_api_key else None
            st.session_state.shield = ShieldWire(virustotal_api_key=api_key)
        
        with st.spinner("🔍 Capturing network traffic..."):
            st.session_state.shield.start_sniffing(
                packet_count=packet_count,
                interface=interface if interface else None
            )
        st.session_state.running = False
        st.success("✅ Capture complete!")
        st.rerun()
    
    if st.button("🗑️ Clear Data", use_container_width=True):
        if st.session_state.shield:
            st.session_state.shield.packets = []
            st.session_state.shield.alerts = []
            st.session_state.shield.port_scan_tracker.clear()
            st.session_state.shield.connection_tracker.clear()
        st.success("Data cleared!")
        st.rerun()
    
    st.divider()
    
    # Real-time Metrics
    if st.session_state.shield:
        total_packets = len(st.session_state.shield.packets)
        total_alerts = len(st.session_state.shield.alerts)
        
        st.metric("📦 Total Packets", total_packets)
        st.metric("🚨 Threats Detected", total_alerts, 
                 delta=f"{total_alerts} critical" if total_alerts > 0 else None,
                 delta_color="inverse")
        
        if total_packets > 0:
            threat_rate = (total_alerts / total_packets) * 100
            st.metric("⚠️ Threat Rate", f"{threat_rate:.1f}%",
                     delta="High" if threat_rate > 10 else "Normal",
                     delta_color="inverse" if threat_rate > 10 else "normal")
            
            # Protocol breakdown
            st.subheader("📊 Protocol Mix")
            df = pd.DataFrame(st.session_state.shield.packets)
            protocol_counts = df['protocol'].value_counts()
            for protocol, count in protocol_counts.items():
                st.text(f"{protocol}: {count}")

# Main Content Area
if st.session_state.shield and st.session_state.shield.alerts:
    alert_count = len(st.session_state.shield.alerts)
    st.markdown(
        f'<div class="big-alert">⚠️ {alert_count} CRITICAL THREAT{"S" if alert_count > 1 else ""} DETECTED</div>', 
        unsafe_allow_html=True
    )

# Tabs for different views
tab1, tab2, tab3, tab4 = st.tabs(["📊 Live Feed", "🚨 Alerts", "📈 Analytics", "ℹ️ About"])

with tab1:
    st.subheader("🌐 Recent Network Activity")
    
    if st.session_state.shield and st.session_state.shield.packets:
        df = pd.DataFrame(st.session_state.shield.packets)
        
        # Display settings
        col1, col2 = st.columns([3, 1])
        with col1:
            show_count = st.slider("Show last N packets", 10, 100, 50)
        with col2:
            auto_refresh = st.checkbox("Auto-refresh", value=False)
        
        # Color-coding function
        def highlight_risk(row):
            risk = row['risk_score']
            if risk > 60:
                return ['background-color: #ff4444; color: white'] * len(row)
            elif risk > 30:
                return ['background-color: #ffaa00; color: white'] * len(row)
            else:
                return ['background-color: #44ff44; color: black'] * len(row)
        
        # Display dataframe
        display_df = df.tail(show_count)[['timestamp', 'src_ip', 'dst_ip', 'protocol', 'risk_score', 'threats', 'vt_malicious']]
        st.dataframe(
            display_df.style.apply(highlight_risk, axis=1),
            use_container_width=True,
            height=400
        )
        
        # Auto-refresh
        if auto_refresh:
            time.sleep(2)
            st.rerun()
    else:
        st.info("👆 Click 'Start Monitoring' in the sidebar to begin capturing packets")
        st.markdown("""
        **Getting Started:**
        1. Optional: Add your VirusTotal API key for IP reputation checking
        2. Set the number of packets to capture
        3. Click 'Start Monitoring'
        4. Watch real-time threat detection!
        
        **Note:** You may need to run with administrator/sudo privileges for packet capture.
        """)

with tab2:
    st.subheader("🚨 Critical Security Alerts")
    
    if st.session_state.shield and st.session_state.shield.alerts:
        alert_df = pd.DataFrame(st.session_state.shield.alerts)
        
        # Summary stats
        col1, col2, col3 = st.columns(3)
        with col1:
            avg_risk = alert_df['risk_score'].mean()
            st.metric("Avg Risk Score", f"{avg_risk:.1f}")
        with col2:
            max_risk = alert_df['risk_score'].max()
            st.metric("Highest Risk", f"{max_risk}")
        with col3:
            unique_ips = alert_df['src_ip'].nunique()
            st.metric("Unique Threat IPs", unique_ips)
        
        st.divider()
        
        # Full alert table
        st.dataframe(
            alert_df[['timestamp', 'src_ip', 'dst_ip', 'risk_score', 'threats', 'vt_malicious']],
            use_container_width=True,
            height=400
        )
        
        # Export options
        col1, col2 = st.columns(2)
        with col1:
            csv = alert_df.to_csv(index=False)
            st.download_button(
                "📥 Export Alerts (CSV)",
                csv,
                "shieldwire_alerts.csv",
                "text/csv",
                use_container_width=True
            )
        with col2:
            json_data = alert_df.to_json(orient='records', indent=2)
            st.download_button(
                "📥 Export Alerts (JSON)",
                json_data,
                "shieldwire_alerts.json",
                "application/json",
                use_container_width=True
            )
    else:
        st.success("✅ No threats detected - your network is clean!")

with tab3:
    st.subheader("📈 Threat Intelligence & Analytics")
    
    if st.session_state.shield and st.session_state.shield.packets:
        df = pd.DataFrame(st.session_state.shield.packets)
        
        # Risk distribution
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**🎯 Risk Score Distribution**")
            risk_bins = pd.cut(
                df['risk_score'], 
                bins=[0, 30, 60, 100], 
                labels=['Low (0-30)', 'Medium (30-60)', 'High (60-100)']
            )
            risk_counts = risk_bins.value_counts().sort_index()
            st.bar_chart(risk_counts)
        
        with col2:
            st.write("**📡 Protocol Distribution**")
            protocol_counts = df['protocol'].value_counts()
            st.bar_chart(protocol_counts)
        
        st.divider()
        
        # Top threat sources
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**🎯 Top Threat Sources**")
            threat_df = df[df['risk_score'] > 30]
            if not threat_df.empty:
                top_sources = threat_df['src_ip'].value_counts().head(10)
                st.dataframe(top_sources, use_container_width=True)
            else:
                st.info("No significant threats detected")
        
        with col2:
            st.write("**⚠️ Most Common Threats**")
            all_threats = []
            for threats_str in df['threats']:
                if threats_str != 'Clean':
                    all_threats.extend(threats_str.split(', '))
            if all_threats:
                threat_counts = pd.Series(all_threats).value_counts().head(10)
                st.dataframe(threat_counts, use_container_width=True)
            else:
                st.info("No threats detected")
        
        # VirusTotal Summary
        if st.session_state.vt_api_key:
            st.divider()
            st.write("**🦠 VirusTotal Malicious IPs**")
            vt_df = df[df['vt_malicious'] > 0]
            if not vt_df.empty:
                st.dataframe(
                    vt_df[['src_ip', 'vt_malicious', 'threats']].drop_duplicates(),
                    use_container_width=True
                )
            else:
                st.success("No malicious IPs detected by VirusTotal")
    else:
        st.info("Start monitoring to see analytics")

with tab4:
    st.subheader("ℹ️ About ShieldWire")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("""
        ### 🎯 Features
        
        **Real-Time Detection:**
        - Port scanning
        - Connection flooding
        - ARP spoofing
        - SQL injection attempts
        - Plaintext credentials
        - High-entropy payloads (encrypted malware)
        - Suspicious DNS queries
        
        **AI-Powered Analysis:**
        - Shannon entropy calculation
        - Behavioral anomaly detection
        - Risk scoring algorithm
        - VirusTotal IP reputation
        
        **Visual Dashboard:**
        - Live packet feed
        - Critical alerts
        - Threat analytics
        - Export capabilities
        """)
    
    with col2:
        st.markdown("""
        ### 🛠️ Technology Stack
        
        **Core Libraries:**
        - `Scapy` - Packet manipulation
        - `Streamlit` - Web dashboard
        - `Pandas` - Data analysis
        - `Requests` - API integration
        
        **Security APIs:**
        - VirusTotal API v3
        
        **Algorithms:**
        - Shannon Entropy
        - Heuristic Risk Scoring
        - Behavioral Pattern Matching
        
        ### 📚 Use Cases
        - Network security monitoring
        - Penetration testing
        - SOC operations
        - Educational demonstrations
        - Research projects
        """)
    
    st.divider()
    
    st.markdown("""
    ### ⚠️ Important Notes
    
    - **Permissions**: Requires administrator/sudo privileges for packet capture
    - **Privacy**: Only monitors your own network traffic
    - **Educational**: Designed for learning and legitimate security testing
    - **API Limits**: VirusTotal free tier has rate limits (500 requests/day)
    
    ### 🚀 Getting Started
    
    1. Get a free VirusTotal API key: https://www.virustotal.com/gui/join-us
    2. Run with admin privileges: `sudo streamlit run shieldwire_dashboard.py`
    3. Test with: `nmap -F localhost` in another terminal
    """)
    
    

# Footer
st.markdown("---")
st.markdown("""
<div style='text-align: center; color: #888;'>
    <p>ShieldWire v1.0 | Developed by Ayan Ngariya | Clemson University</p>
    <p>⚡ Built with Python, Scapy, and Streamlit</p>
</div>
""", unsafe_allow_html=True)