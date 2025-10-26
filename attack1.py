import streamlit as st
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import os
import json
import sqlite3
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go
import requests
import time
import re
from typing import List, Dict, Tuple

# Set page config
st.set_page_config(
    page_title="Network Attack Detection & Threat Modeling System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Constants
RANDOM_SEED = 42
np.random.seed(RANDOM_SEED)

OUTPUT_DIR = Path('./output')
MODEL_DIR = OUTPUT_DIR / 'model_artifacts'
DATASET_PATH = OUTPUT_DIR / 'simulated_attacks.csv'
MODEL_PATH = MODEL_DIR / 'detector.joblib'
PREDICTIONS_PATH = OUTPUT_DIR / 'predictions.csv'
SCENARIOS_DB = OUTPUT_DIR / 'scenarios.db'
THREAT_SCENARIOS_DB = OUTPUT_DIR / 'threat_scenarios.db'
KNOWLEDGE_BASE_DIR = OUTPUT_DIR / 'knowledge_base'

SPOOFING_THRESHOLD = 0.3
FUZZING_THRESHOLD = 0.3
MIN_API_KEY_LENGTH = 20

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(parents=True, exist_ok=True)
KNOWLEDGE_BASE_DIR.mkdir(parents=True, exist_ok=True)

# Session State
if 'dataset_generated' not in st.session_state:
    st.session_state.dataset_generated = False
if 'model_trained' not in st.session_state:
    st.session_state.model_trained = False
if 'scenarios_stored' not in st.session_state:
    st.session_state.scenarios_stored = False
if 'threat_scenarios_generated' not in st.session_state:
    st.session_state.threat_scenarios_generated = False
if 'threat_scenarios_data' not in st.session_state:
    st.session_state.threat_scenarios_data = []

# ============= ORIGINAL PIPELINE: DATA GENERATION =============

def ensure_directories():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

def validate_ip(ip):
    try:
        parts = ip.split('.')
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except (ValueError, IndexError):
        return False

def generate_private_ip():
    subnet_choice = np.random.choice(['10', '172', '192'])
    if subnet_choice == '10':
        return f"10.{np.random.randint(0,256)}.{np.random.randint(0,256)}.{np.random.randint(1,255)}"
    elif subnet_choice == '172':
        return f"172.{np.random.randint(16,32)}.{np.random.randint(0,256)}.{np.random.randint(1,255)}"
    else:
        return f"192.168.{np.random.randint(0,256)}.{np.random.randint(1,255)}"

def generate_public_ip():
    return f"{np.random.randint(1,224)}.{np.random.randint(0,256)}.{np.random.randint(0,256)}.{np.random.randint(1,255)}"

def generate_mac_address(unusual=False):
    if unusual:
        return "ff:ff:ff:ff:ff:ff"
    return ":".join([f"{np.random.randint(0,256):02x}" for _ in range(6)])

def generate_benign_row(index, base_time):
    protocols = ['tcp', 'http', 'udp', 'icmp', 'dns']
    protocol_weights = [0.5, 0.2, 0.2, 0.05, 0.05]
    protocol = np.random.choice(protocols, p=protocol_weights)
    payload_len = max(0, int(np.random.normal(300, 100)))
    flags_options = ['PSH,ACK', 'ACK', 'SYN,ACK', '']
    flags = np.random.choice(flags_options)
    
    return {
        'row_index': index,
        'timestamp': (base_time + timedelta(seconds=index)).isoformat() + 'Z',
        'src_ip': generate_private_ip(),
        'dst_ip': generate_private_ip(),
        'src_port': np.random.randint(1024, 65535),
        'dst_port': np.random.choice([80, 443, 22, 53, 8080]),
        'protocol': protocol,
        'payload_len': payload_len,
        'payload_preview': 'GET /index.html' if protocol == 'http' else 'data',
        'flags': flags,
        'src_mac': generate_mac_address(),
        'observed_interface': np.random.choice(['eth0', 'eth1']),
        'err_msg': '',
        'geolocation': np.random.choice(['IN', 'US', 'GB', 'DE']),
        'asn': np.random.choice([64512, 64513, 64514]),
        'Signal_1_name': 'Accel_Pedal_Pos',
        'Signal_1_raw': np.random.randint(0, 100),
        'Signal_1_phys': np.random.uniform(0, 315),
        'Signal_1_unit': '%',
        'Signal_2_name': 'Brake_Switch',
        'Signal_2_raw': np.random.randint(0, 2),
        'Signal_2_phys': np.random.choice([0.0, 1.0]),
        'Signal_2_unit': 'bool',
        '_label': 'benign'
    }

def generate_spoofing_row(index, base_time):
    return {
        'row_index': index,
        'timestamp': (base_time + timedelta(seconds=index)).isoformat() + 'Z',
        'src_ip': generate_public_ip(),
        'dst_ip': generate_private_ip(),
        'src_port': np.random.randint(1, 1024),
        'dst_port': np.random.choice([22, 80, 443]),
        'protocol': 'tcp',
        'payload_len': np.random.randint(0, 50),
        'payload_preview': '',
        'flags': 'SYN',
        'src_mac': generate_mac_address(unusual=True),
        'observed_interface': 'eth0',
        'err_msg': '',
        'geolocation': np.random.choice(['CN', 'RU', 'KP']),
        'asn': np.random.randint(1, 65535),
        'Signal_1_name': 'Accel_Pedal_Pos',
        'Signal_1_raw': np.random.randint(80, 100),
        'Signal_1_phys': np.random.uniform(250, 315),
        'Signal_1_unit': '%',
        'Signal_2_name': 'Brake_Switch',
        'Signal_2_raw': 1,
        'Signal_2_phys': 1.0,
        'Signal_2_unit': 'bool',
        '_label': 'spoofing'
    }

def generate_fuzzing_row(index, base_time):
    fuzzing_payloads = ['\\x00\\x01\\xff\\xfe', '\\x00\\x00\\x00\\x00', '\\xff\\xff\\xff\\xff', '\\x90\\x90\\x90\\x90']
    error_messages = ['parser error: unexpected token', 'parser error: buffer overflow', 'parser error: invalid format', 'parser error: malformed packet']
    
    return {
        'row_index': index,
        'timestamp': (base_time + timedelta(seconds=index)).isoformat() + 'Z',
        'src_ip': generate_private_ip(),
        'dst_ip': generate_private_ip(),
        'src_port': np.random.randint(1024, 65535),
        'dst_port': np.random.choice([80, 8080, 443]),
        'protocol': np.random.choice(['http', 'tcp']),
        'payload_len': np.random.choice([0, np.random.randint(5000, 10000)]),
        'payload_preview': np.random.choice(fuzzing_payloads),
        'flags': '',
        'src_mac': generate_mac_address(),
        'observed_interface': 'eth0',
        'err_msg': np.random.choice(error_messages),
        'geolocation': 'IN',
        'asn': 64512,
        'Signal_1_name': 'Accel_Pedal_Pos',
        'Signal_1_raw': np.random.randint(50, 80),
        'Signal_1_phys': np.random.uniform(150, 250),
        'Signal_1_unit': '%',
        'Signal_2_name': 'Brake_Switch',
        'Signal_2_raw': 1,
        'Signal_2_phys': 1.0,
        'Signal_2_unit': 'bool',
        '_label': 'fuzzing'
    }

def validate_dataset(df):
    required_cols = ['src_ip', 'dst_ip', 'protocol', '_label', 'row_index']
    if not all(col in df.columns for col in required_cols):
        raise ValueError("Dataset missing required columns")
    valid_labels = {'benign', 'spoofing', 'fuzzing'}
    if not set(df['_label'].unique()).issubset(valid_labels):
        raise ValueError("Invalid labels in dataset")
    sample_ips = df['src_ip'].head(10).tolist() + df['dst_ip'].head(10).tolist()
    if not all(validate_ip(ip) for ip in sample_ips):
        raise ValueError("Invalid IP addresses detected")
    return True

def generate_dataset(total_rows=10000, spoofing_count=150, fuzzing_count=150):
    benign_count = total_rows - spoofing_count - fuzzing_count
    if benign_count < 0:
        raise ValueError("Attack counts exceed total rows")
    
    base_time = datetime(2025, 10, 3, 12, 0, 0)
    rows = []
    
    for i in range(benign_count):
        rows.append(generate_benign_row(i, base_time))
    for i in range(benign_count, benign_count + spoofing_count):
        rows.append(generate_spoofing_row(i, base_time))
    for i in range(benign_count + spoofing_count, total_rows):
        rows.append(generate_fuzzing_row(i, base_time))
    
    df = pd.DataFrame(rows)
    df = df.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    df['row_index'] = range(len(df))
    validate_dataset(df)
    return df

# ============= ORIGINAL PIPELINE: FEATURE ENGINEERING =============

def engineer_features(df):
    features_df = df.copy()
    features_df['src_ip_is_private'] = features_df['src_ip'].apply(
        lambda x: x.startswith('10.') or x.startswith('192.168.') or x.startswith('172.')
    ).astype(int)
    features_df['src_ip_last_octet'] = features_df['src_ip'].apply(lambda x: int(x.split('.')[-1]))
    protocol_dummies = pd.get_dummies(features_df['protocol'], prefix='protocol')
    features_df = pd.concat([features_df, protocol_dummies], axis=1)
    features_df['err_msg_flag'] = (features_df['err_msg'] != '').astype(int)
    features_df['payload_nonprintable_ratio'] = features_df['payload_preview'].apply(
        lambda x: 1.0 if '\\x' in str(x) else 0.0
    )
    interface_dummies = pd.get_dummies(features_df['observed_interface'], prefix='interface')
    features_df = pd.concat([features_df, interface_dummies], axis=1)
    features_df['src_mac_unusual'] = (features_df['src_mac'] == 'ff:ff:ff:ff:ff:ff').astype(int)
    features_df['dst_port_common'] = features_df['dst_port'].isin([80, 443, 22, 53]).astype(int)
    return features_df

# ============= ORIGINAL PIPELINE: MODEL TRAINING =============

def train_model(df):
    features_df = engineer_features(df)
    feature_cols = ['src_ip_is_private', 'src_ip_last_octet', 'dst_port', 'payload_len', 'err_msg_flag', 'payload_nonprintable_ratio', 'src_mac_unusual', 'dst_port_common']
    protocol_cols = [col for col in features_df.columns if col.startswith('protocol_')]
    feature_cols.extend(protocol_cols)
    interface_cols = [col for col in features_df.columns if col.startswith('interface_')]
    feature_cols.extend(interface_cols)
    
    X = features_df[feature_cols]
    y = features_df['_label']
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=RANDOM_SEED, stratify=y)
    
    model = RandomForestClassifier(n_estimators=200, class_weight='balanced', random_state=RANDOM_SEED, n_jobs=-1)
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    report = classification_report(y_test, y_pred, output_dict=True)
    cm = confusion_matrix(y_test, y_pred)
    
    ensure_directories()
    joblib.dump(model, MODEL_PATH)
    with open(MODEL_DIR / 'feature_cols.json', 'w') as f:
        json.dump(feature_cols, f)
    
    return model, report, feature_cols, cm, y_test, y_pred

# ============= ORIGINAL PIPELINE: PREDICTIONS =============

def predict_and_save(df, model, feature_cols):
    try:
        features_df = engineer_features(df)
        X = features_df[feature_cols]
        missing_cols = set(feature_cols) - set(X.columns)
        for col in missing_cols:
            X[col] = 0
        X = X[feature_cols]
        probabilities = model.predict_proba(X)
        predictions = model.predict(X)
        result_df = df.copy()
        result_df['_predicted_label'] = predictions
        for class_name in model.classes_:
            result_df[f'_prob_{class_name}'] = 0.0
        for idx, class_name in enumerate(model.classes_):
            result_df[f'_prob_{class_name}'] = probabilities[:, idx]
        result_df.to_csv(PREDICTIONS_PATH, index=False)
        return result_df
    except Exception as e:
        st.error(f"Error in prediction: {str(e)}")
        return None

# ============= ORIGINAL PIPELINE: GEMINI ENRICHMENT =============

def create_scenarios_db():
    conn = sqlite3.connect(SCENARIOS_DB)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS scenarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        row_index INTEGER,
        attack_type TEXT,
        prob REAL,
        scenario_text TEXT,
        extracted_fields TEXT,
        gemini_output_json TEXT,
        created_at TEXT,
        gemini_ts TEXT
    )''')
    conn.commit()
    conn.close()

def validate_api_key(api_key):
    if not api_key or len(api_key) < MIN_API_KEY_LENGTH or not api_key.strip():
        raise ValueError(f"API key must be at least {MIN_API_KEY_LENGTH} characters")
    return True

def analyze_with_gemini_api(api_key, scenario_data, attack_type):
    url = f"https://generativelanguage.googleapis.com/v1/models/gemini-pro:generateContent?key={api_key}"
    headers = {"Content-Type": "application/json"}
    prompt = {
        "contents": [{
            "parts": [{
                "text": f"""Analyze this network attack:
                Type: {attack_type}
                Source IP: {scenario_data['src_ip']}
                Destination IP: {scenario_data['dst_ip']}
                Protocol: {scenario_data['protocol']}
                Payload Length: {scenario_data['payload_len']}
                Flags: {scenario_data['flags']}
                Error Message: {scenario_data['err_msg']}
                
                Provide analysis in this exact format:
                DESCRIPTION: [brief explanation]
                CAUSES:
                - [cause 1]
                - [cause 2]
                ACTIONS:
                - [action 1]
                - [action 2]"""
            }]
        }]
    }
    try:
        response = requests.post(url, headers=headers, json=prompt, timeout=30)
        if response.status_code != 200:
            st.error(f"API Error: {response.status_code}")
            return None, None
        data = response.json()
        if 'candidates' not in data or not data['candidates']:
            return None, None
        text = data['candidates'][0]['content']['parts'][0]['text']
        description = text.split('DESCRIPTION:')[1].split('CAUSES:')[0].strip()
        causes = [c.strip('- ').strip() for c in text.split('CAUSES:')[1].split('ACTIONS:')[0].strip().split('\n') if c.strip()]
        actions = [a.strip('- ').strip() for a in text.split('ACTIONS:')[1].strip().split('\n') if a.strip()]
        analysis = {"scenario_description": description, "likely_causes": causes, "recommended_actions": actions}
        return analysis, datetime.now().isoformat()
    except (requests.exceptions.RequestException, json.JSONDecodeError, KeyError):
        return None, None

def store_scenarios(predictions_df, api_key):
    try:
        validate_api_key(api_key)
        create_scenarios_db()
        flagged = predictions_df[(predictions_df['_prob_spoofing'] > SPOOFING_THRESHOLD) | (predictions_df['_prob_fuzzing'] > FUZZING_THRESHOLD)].copy()
        if flagged.empty:
            st.info("No scenarios flagged above threshold")
            return 0
        progress_bar = st.progress(0)
        status_text = st.empty()
        successful_count = 0
        with sqlite3.connect(SCENARIOS_DB) as conn:
            cursor = conn.cursor()
            for idx, (_, row) in enumerate(flagged.iterrows()):
                try:
                    status_text.text(f"Processing scenario {idx + 1}/{len(flagged)}...")
                    attack_type = row['_predicted_label']
                    prob = row[f'_prob_{attack_type}']
                    extracted_fields = {
                        'src_ip': str(row['src_ip']), 'dst_ip': str(row['dst_ip']), 'protocol': str(row['protocol']),
                        'payload_len': int(row['payload_len']), 'flags': str(row.get('flags', '')), 'err_msg': str(row.get('err_msg', ''))
                    }
                    gemini_output, gemini_ts = analyze_with_gemini_api(api_key, extracted_fields, attack_type)
                    if gemini_output is None:
                        continue
                    cursor.execute('''INSERT INTO scenarios (row_index, attack_type, prob, scenario_text, extracted_fields, gemini_output_json, created_at, gemini_ts)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)''', (int(row['row_index']), attack_type, float(prob),
                        f"Detected {attack_type} attack from {row['src_ip']} to {row['dst_ip']}", json.dumps(extracted_fields),
                        json.dumps(gemini_output) if gemini_output else None, datetime.now().isoformat(), gemini_ts))
                    successful_count += 1
                except (sqlite3.Error, json.JSONDecodeError, ValueError) as e:
                    st.warning(f"Skipping scenario {idx + 1} due to error: {str(e)}")
                    continue
                finally:
                    progress_bar.progress((idx + 1) / len(flagged))
            conn.commit()
        status_text.empty()
        progress_bar.empty()
        return successful_count
    except (ValueError, sqlite3.Error, requests.exceptions.RequestException) as e:
        st.error(f"Error in store_scenarios: {str(e)}")
        return 0

def plot_confusion_matrix(cm, labels):
    fig = px.imshow(cm, labels=dict(x="Predicted", y="Actual", color="Count"), x=labels, y=labels, text_auto=True, color_continuous_scale='Blues')
    fig.update_layout(title="Confusion Matrix", height=400)
    return fig

# ============= NEW PIPELINE: THREAT MODELING =============

def load_knowledge_base() -> str:
    kb_content = ""
    kb_files = list(KNOWLEDGE_BASE_DIR.glob('*.txt'))
    for file in kb_files:
        with open(file, 'r', encoding='utf-8') as f:
            kb_content += f"\n--- {file.name} ---\n"
            kb_content += f.read()[:500]
    return kb_content

def init_threat_scenarios_db():
    conn = sqlite3.connect(THREAT_SCENARIOS_DB)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS threat_scenarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scenario_id INTEGER,
        scenario_name TEXT,
        attack_type TEXT,
        target_asset TEXT,
        target_component TEXT,
        interface TEXT,
        description TEXT,
        attack_vector TEXT,
        severity TEXT,
        probability REAL,
        mitigation TEXT,
        indicators TEXT,
        signals TEXT,
        created_at TEXT
    )''')
    conn.commit()
    conn.close()

def generate_threat_scenarios_with_gemini(api_key, assets, components, interfaces, attack_types, count, knowledge_base):
    url = f"https://generativelanguage.googleapis.com/v1/models/gemini-pro:generateContent?key={api_key}"
    kb_section = f"\n\nKNOWLEDGE BASE:\n{knowledge_base}" if knowledge_base else ""
    prompt = f"""Generate exactly {count} unique threat scenarios. Return ONLY valid JSON with no markdown:
{{
  "scenarios": [
    {{
      "id": 1,
      "name": "attack name",
      "type": "spoofing|fuzzing|dos|replay",
      "targetAsset": "from input",
      "targetComponent": "from input",
      "interface": "from input",
      "description": "technical description",
      "attackVector": "step-by-step execution",
      "severity": "Critical|High|Medium|Low",
      "probability": 0.5,
      "mitigation": ["step1", "step2"],
      "indicators": ["ioc1", "ioc2"],
      "signals": {{"Signal_1_name": "desc", "Signal_2_name": "desc"}}
    }}
  ]
}}

Assets: {', '.join(assets)}
Components: {', '.join(components)}
Interfaces: {', '.join(interfaces)}
Attack Types: {', '.join(attack_types)}
{kb_section}

RESPOND WITH ONLY JSON:"""
    
    headers = {"Content-Type": "application/json"}
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    
    try:
        st.info("Generating threat scenarios with Gemini...")
        response = requests.post(url, headers=headers, json=payload, timeout=60)
        if response.status_code != 200:
            st.error(f"API Error {response.status_code}")
            return [], response.text
        data = response.json()
        response_text = data['candidates'][0]['content']['parts'][0]['text']
        json_match = re.search(r'\{[\s\S]*\}', response_text)
        if not json_match:
            st.error("No JSON in response")
            return [], response_text
        parsed = json.loads(json_match.group())
        scenarios = parsed.get('scenarios', [])
        st.success(f"Generated {len(scenarios)} threat scenarios")
        return scenarios, response_text
    except Exception as e:
        st.error(f"Error: {str(e)}")
        return [], str(e)

def store_threat_scenarios_db(scenarios):
    init_threat_scenarios_db()
    conn = sqlite3.connect(THREAT_SCENARIOS_DB)
    cursor = conn.cursor()
    for scenario in scenarios:
        cursor.execute('''INSERT INTO threat_scenarios 
            (scenario_id, scenario_name, attack_type, target_asset, target_component, interface, description, attack_vector, severity, probability, mitigation, indicators, signals, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''', (
            scenario.get('id'), scenario.get('name'), scenario.get('type'), scenario.get('targetAsset'), scenario.get('targetComponent'),
            scenario.get('interface'), scenario.get('description'), scenario.get('attackVector'), scenario.get('severity'),
            scenario.get('probability'), json.dumps(scenario.get('mitigation', [])), json.dumps(scenario.get('indicators', [])),
            json.dumps(scenario.get('signals', {})), datetime.now().isoformat()))
    conn.commit()
    conn.close()

# ============= UI MAIN =============

def main():
    st.title("🛡️ Network Attack Detection & Threat Modeling System")
    st.markdown("### Detect attacks from telemetry + Generate threat scenarios from LLM")
    
    with st.sidebar:
        st.header("Configuration")
        st.markdown("---")
        st.subheader("Dataset Parameters")
        total_rows = st.number_input("Total Rows", value=10000, min_value=1000, step=1000)
        spoofing_pct = st.slider("Spoofing %", 0.5, 5.0, 1.5, 0.5)
        fuzzing_pct = st.slider("Fuzzing %", 0.5, 5.0, 1.5, 0.5)
        spoofing_count = int(total_rows * spoofing_pct / 100)
        fuzzing_count = int(total_rows * fuzzing_pct / 100)
        benign_count = total_rows - spoofing_count - fuzzing_count
        st.info(f"Benign: {benign_count} | Spoofing: {spoofing_count} | Fuzzing: {fuzzing_count}")
        
        st.markdown("---")
        st.subheader("Threat Modeling")
        assets_input = st.text_area("Assets (comma-separated)", value="Server,Firewall,Router", height=60)
        assets = [a.strip() for a in assets_input.split(',') if a.strip()]
        components_input = st.text_area("Components (comma-separated)", value="TCP/IP,DNS,HTTP", height=60)
        components = [c.strip() for c in components_input.split(',') if c.strip()]
        interfaces_input = st.text_area("Interfaces (comma-separated)", value="eth0,eth1,eth2", height=60)
        interfaces = [i.strip() for i in interfaces_input.split(',') if i.strip()]
        attack_types = st.multiselect("Attack Types", ['spoofing', 'fuzzing', 'dos', 'replay'], default=['spoofing', 'fuzzing', 'dos', 'replay'])
        scenario_count = st.slider("Threat Scenarios", 5, 50, 20, 5)
        
        st.markdown("---")
        api_key = st.text_input("Gemini API Key", type="password", help="https://ai.google.dev/")
    
    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(["📚 KB", "📊 Generate Data", "🤖 Train Model", "💾 Store Scenarios", "⚔️ Threat Models", "📈 Analytics"])
    
    # TAB 1: Knowledge Base
    with tab1:
        st.header("Knowledge Base")
        uploaded = st.file_uploader("Upload documents", type=['txt'], accept_multiple_files=True)
        if uploaded:
            for file in uploaded:
                file_path = KNOWLEDGE_BASE_DIR / file.name
                with open(file_path, 'w') as f:
                    f.write(file.getvalue().decode('utf-8'))
                st.success(f"Stored: {file.name}")
        st.metric("Docs", len(list(KNOWLEDGE_BASE_DIR.glob('*'))))
    
    # TAB 2: Generate Data (ORIGINAL)
    with tab2:
        st.header("Generate Synthetic Dataset")
        if st.button("Generate Dataset", type="primary", use_container_width=True):
            with st.spinner("Generating..."):
                try:
                    ensure_directories()
                    df = generate_dataset(total_rows, spoofing_count, fuzzing_count)
                    df.to_csv(DATASET_PATH, index=False)
                    st.session_state.dataset_generated = True
                    st.success(f"Generated {len(df)} rows")
                except Exception as e:
                    st.error(f"Error: {e}")
        
        if st.session_state.dataset_generated and DATASET_PATH.exists():
            df = pd.read_csv(DATASET_PATH)
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total", len(df))
            with col2:
                st.metric("Benign", len(df[df['_label'] == 'benign']))
            with col3:
                st.metric("Spoofing", len(df[df['_label'] == 'spoofing']))
            with col4:
                st.metric("Fuzzing", len(df[df['_label'] == 'fuzzing']))

            # Distribution chart
            label_counts = df['_label'].value_counts()
            fig = px.pie(values=label_counts.values, names=label_counts.index, title="Attack Distribution",
                         color_discrete_sequence=['#10b981', '#ef4444', '#f59e0b'])
            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Sample Data")
            st.dataframe(df.head(10), use_container_width=True)

            csv_data = df.to_csv(index=False).encode('utf-8')
            st.download_button(label="💾 Download Dataset", data=csv_data, file_name="simulated_attacks.csv", mime="text/csv")

    # TAB 3: Train Model
    with tab3:
        st.header("Train Detection Model")
        if not (DATASET_PATH.exists() or st.session_state.get('dataset_generated')):
            st.warning("Please generate a dataset first.")
        else:
            if st.button("🧠 Train Model", use_container_width=True):
                with st.spinner("Training model..."):
                    try:
                        if 'df' in st.session_state:
                            df = st.session_state.df
                        else:
                            df = pd.read_csv(DATASET_PATH)
                        model, report, feature_cols, cm, y_test, y_pred = train_model(df)
                        st.session_state.model = model
                        st.session_state.report = report
                        st.session_state.feature_cols = feature_cols
                        st.session_state.cm = cm
                        st.session_state.labels = list(sorted(set(y_test)))
                        st.session_state.model_trained = True

                        # Save feature cols
                        ensure_directories()
                        with open(MODEL_DIR / 'feature_cols.json', 'w') as f:
                            json.dump(feature_cols, f)

                        st.success("Model trained and saved.")
                    except Exception as e:
                        st.error(f"Training failed: {e}")

        if st.session_state.get('model_trained'):
            st.markdown("---")
            if st.button("🔮 Run Predictions on Dataset", use_container_width=True):
                with st.spinner("Running predictions..."):
                    try:
                        if 'df' in st.session_state:
                            df = st.session_state.df
                        else:
                            df = pd.read_csv(DATASET_PATH)
                        model = st.session_state.get('model')
                        feature_cols = st.session_state.get('feature_cols')
                        preds = predict_and_save(df, model, feature_cols)
                        if preds is not None:
                            st.session_state.preds = preds
                            preds_csv = preds.to_csv(index=False).encode('utf-8')
                            st.download_button("Download Predictions", data=preds_csv, file_name='predictions.csv')
                            st.success("Predictions generated and saved.")
                    except Exception as e:
                        st.error(f"Prediction error: {e}")

    # TAB 4: Store Scenarios
    with tab4:
        st.header("Store & Enrich Scenarios")
        st.markdown("Store flagged scenarios and enrich using Gemini LLM.")
        api_key_input = st.text_input("Gemini API Key", type='password')

        if st.button("💾 Enrich & Store Scenarios", use_container_width=True):
            try:
                if 'preds' not in st.session_state:
                    if PREDICTIONS_PATH.exists():
                        preds = pd.read_csv(PREDICTIONS_PATH)
                    else:
                        st.error("No predictions available. Run predictions first.")
                        preds = None
                else:
                    preds = st.session_state.preds

                if preds is not None:
                    count = store_scenarios(preds, api_key_input)
                    st.success(f"Stored {count} scenarios")
            except Exception as e:
                st.error(f"Error storing scenarios: {e}")

        if SCENARIOS_DB.exists():
            try:
                with sqlite3.connect(SCENARIOS_DB) as conn:
                    df_sc = pd.read_sql_query("SELECT * FROM scenarios ORDER BY id DESC LIMIT 50", conn)
                if not df_sc.empty:
                    st.subheader("Recent Stored Scenarios")
                    for _, r in df_sc.iterrows():
                        with st.expander(f"{r['attack_type'].upper()} - row {r['row_index']} (prob {r['prob']:.2f})"):
                            st.write(r['scenario_text'])
                            if r['gemini_output_json']:
                                try:
                                    gi = json.loads(r['gemini_output_json'])
                                    st.write("Description:", gi.get('scenario_description'))
                                    st.write("Causes:")
                                    for c in gi.get('likely_causes', []): st.write(f"- {c}")
                                    st.write("Actions:")
                                    for a in gi.get('recommended_actions', []): st.write(f"- {a}")
                                except Exception:
                                    st.write(r['gemini_output_json'])
                else:
                    st.info("No stored scenarios found.")
            except Exception as e:
                st.error(f"Could not read scenarios DB: {e}")

    # TAB 5: Threat Models
    with tab5:
        st.header("Generate Threat Models via Gemini")
        st.markdown("Generate threat scenarios using LLM and optionally store them in the threat DB.")
        kb_snippet = load_knowledge_base()
        if kb_snippet:
            st.info("Loaded knowledge base documents.")

        if st.button("Generate Threat Scenarios with Gemini", use_container_width=True):
            if not api_key or not api_key.strip():
                st.error("Enter Gemini API key in the sidebar to generate threat scenarios.")
            else:
                with st.spinner("Generating threat scenarios..."):
                    try:
                        scenarios, raw = generate_threat_scenarios_with_gemini(api_key, assets, components, interfaces, attack_types, int(scenario_count), kb_snippet)
                        if scenarios:
                            store_threat_scenarios_db(scenarios)
                            st.success(f"Stored {len(scenarios)} threat scenarios to DB.")
                            st.json(scenarios[:5])
                        else:
                            st.error("No scenarios generated. See raw response below.")
                            st.text(raw)
                    except Exception as e:
                        st.error(f"Threat generation failed: {e}")

    # TAB 6: Analytics
    with tab6:
        st.header("Analytics")
        if 'preds' not in st.session_state and PREDICTIONS_PATH.exists():
            st.session_state.preds = pd.read_csv(PREDICTIONS_PATH)

        if 'preds' in st.session_state:
            preds = st.session_state.preds
            st.subheader('Prediction Distribution')
            counts = preds['_predicted_label'].value_counts()
            fig = px.bar(x=counts.index, y=counts.values, labels={'x':'Attack', 'y':'Count'})
            st.plotly_chart(fig, use_container_width=True)

            st.subheader('Top flagged scenarios')
            flagged = preds[(preds.get('_prob_spoofing', 0) > SPOOFING_THRESHOLD) | (preds.get('_prob_fuzzing', 0) > FUZZING_THRESHOLD)]
            if not flagged.empty:
                st.dataframe(flagged.sort_values(by=[c for c in flagged.columns if c.startswith('_prob_')], ascending=False).head(20))
            else:
                st.info('No flagged scenarios at configured thresholds')
        else:
            st.info('No predictions available. Run model and predictions first.')

    # Footer info
    st.markdown('---')
    st.write('Built on Streamlit — use sidebar to run pipeline steps in order: Generate → Train → Predict → Enrich')

# Entry point
if __name__ == '__main__':
    main()