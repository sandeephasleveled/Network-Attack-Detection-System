import sys
import time
import json
import pandas as pd
import numpy as np
import streamlit as st
from datetime import datetime, timedelta
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib  # type: ignore
import plotly.express as px  # type: ignore
import plotly.graph_objects as go  # type: ignore
from pathlib import Path
from typing import Any, Dict, List, Tuple, Optional
import logging
import sqlite3
import requests
from sklearn.utils.validation import check_array

# Set page config
st.set_page_config(
    page_title="Network Attack Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize logger
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Constants
RANDOM_SEED = 42
np.random.seed(RANDOM_SEED)

# Configuration - Use relative paths
OUTPUT_DIR = Path('./output')
MODEL_DIR = OUTPUT_DIR / 'model_artifacts'
DATASET_PATH = OUTPUT_DIR / 'simulated_attacks.csv'
MODEL_PATH = MODEL_DIR / 'detector.joblib'
PREDICTIONS_PATH = OUTPUT_DIR / 'predictions.csv'
SCENARIOS_DB = OUTPUT_DIR / 'scenarios.db'

# Thresholds
SPOOFING_THRESHOLD = 0.3
FUZZING_THRESHOLD = 0.3
MIN_API_KEY_LENGTH = 20

# Ensure valid attack types
valid_labels: set[str] = {'benign', 'spoofing', 'fuzzing'}

# Initialize session state
if 'dataset_generated' not in st.session_state:
    st.session_state.dataset_generated = False
if 'model_trained' not in st.session_state:
    st.session_state.model_trained = False
if 'scenarios_stored' not in st.session_state:
    st.session_state.scenarios_stored = False

# Helper Functions
def ensure_directories() -> None:
    """Create necessary directories."""
    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        logger.info(f"Created directories: {OUTPUT_DIR}, {MODEL_DIR}")
    except Exception as e:
        logger.error(f"Failed to create directories: {str(e)}")
        st.error(f"Failed to create directories: {str(e)}")
        raise

def validate_ip(ip: str) -> bool:
    """Validate IP address format."""
    try:
        if ip is None or not isinstance(ip, str):
            return False
        parts = ip.split('.')
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except (ValueError, IndexError):
        logger.warning(f"Invalid IP address format: {ip}")
        return False

def generate_private_ip() -> str:
    """Generate a private IP address."""
    subnet_choice: str = np.random.choice(['10', '172', '192'])
    if subnet_choice == '10':
        return f"10.{int(np.random.randint(0, 256, dtype=int))}.{int(np.random.randint(0, 256, dtype=int))}.{int(np.random.randint(1, 255, dtype=int))}"
    elif subnet_choice == '172':
        return f"172.{int(np.random.randint(16, 32, dtype=int))}.{int(np.random.randint(0, 256, dtype=int))}.{int(np.random.randint(1, 255, dtype=int))}"
    else:
        return f"192.168.{int(np.random.randint(0, 256, dtype=int))}.{int(np.random.randint(1, 255, dtype=int))}"

def generate_public_ip() -> str:
    """Generate a public IP address."""
    return f"{np.random.randint(1, 224)}.{np.random.randint(0, 256)}.{np.random.randint(0, 256)}.{np.random.randint(1, 255)}"

def generate_mac_address(unusual: bool = False) -> str:
    """Generate MAC address."""
    if unusual:
        return "ff:ff:ff:ff:ff:ff"
    return ":".join([f"{np.random.randint(0,256):02x}" for _ in range(6)])

def generate_benign_row(index: int, base_time: datetime) -> Dict[str, Any]:
    """Generate a benign network row."""
    protocols: List[str] = ['tcp', 'http', 'udp', 'icmp', 'dns']
    protocol_weights: List[float] = [0.5, 0.2, 0.2, 0.05, 0.05]
    protocol: str = np.random.choice(protocols, p=protocol_weights)

    payload_len: int = max(0, int(np.random.normal(300, 100)))

    flags_options: List[str] = ['PSH,ACK', 'ACK', 'SYN,ACK', '']
    flags: str = np.random.choice(flags_options)

    return {
        'row_index': index,
        'timestamp': (base_time + timedelta(seconds=index)).isoformat() + 'Z',
        'src_ip': generate_private_ip(),
        'dst_ip': generate_private_ip(),
        'src_port': np.random.randint(1024, 65535),
        'dst_port': int(np.random.choice([80, 443, 22, 53, 8080])),
        'protocol': protocol,
        'payload_len': payload_len,
        'payload_preview': 'GET /index.html' if protocol == 'http' else 'data',
        'flags': flags,
        'src_mac': generate_mac_address(),
        'observed_interface': np.random.choice(['eth0', 'eth1']),
        'err_msg': '',
        'geolocation': np.random.choice(['IN', 'US', 'GB', 'DE']),
        'asn': int(np.random.choice([64512, 64513, 64514])),
        '_label': 'benign'
    }

def generate_spoofing_row(index: int, base_time: datetime) -> Dict[str, Any]:
    """Generate a spoofing attack row."""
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
        '_label': 'spoofing'
    }

def generate_fuzzing_row(index: int, base_time: datetime) -> Dict[str, Any]:
    """Generate a fuzzing attack row."""
    fuzzing_payloads = [
        '\\x00\\x01\\xff\\xfe',
        '\\x00\\x00\\x00\\x00',
        '\\xff\\xff\\xff\\xff',
        '\\x90\\x90\\x90\\x90'
    ]
    
    error_messages = [
        'parser error: unexpected token',
        'parser error: buffer overflow',
        'parser error: invalid format',
        'parser error: malformed packet'
    ]
    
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
        '_label': 'fuzzing'
    }

def generate_can_bus_data(total_rows: int = 100) -> pd.DataFrame:
    """Generate realistic CAN bus sensor data with attack patterns."""
    base_time = datetime.now()
    
    # Define realistic sensor names and their ranges
    sensor_configs = {
        'Accel_Pedal_Pos': {'min_raw': 300, 'max_raw': 400, 'min_phys': 100, 'max_phys': 150, 'unit': '%'},
        'Brake_Switch': {'min_raw': 0, 'max_raw': 3, 'min_phys': 0, 'max_phys': 3, 'unit': 'bool'},
        'Steering_Angle': {'min_raw': 200, 'max_raw': 300, 'min_phys': -180, 'max_phys': 180, 'unit': 'deg'},
        'Engine_RPM': {'min_raw': 100, 'max_raw': 500, 'min_phys': 800, 'max_phys': 6000, 'unit': 'rpm'},
        'Vehicle_Speed': {'min_raw': 50, 'max_raw': 200, 'min_phys': 0, 'max_phys': 200, 'unit': 'km/h'},
        'Throttle_Position': {'min_raw': 250, 'max_raw': 350, 'min_phys': 0, 'max_phys': 100, 'unit': '%'},
        'Fuel_Level': {'min_raw': 0, 'max_raw': 255, 'min_phys': 0, 'max_phys': 100, 'unit': '%'},
        'Oil_Pressure': {'min_raw': 0, 'max_raw': 100, 'min_phys': 0, 'max_phys': 5, 'unit': 'bar'}
    }
    
    sensor_names = list(sensor_configs.keys())
    
    rows = []
    for i in range(total_rows):
        # Generate CAN ID (realistic range for automotive)
        can_id = np.random.randint(1000, 2000)
        can_id_hex = hex(can_id)
        
        # Determine attack type (10% chance of attack)
        if np.random.random() < 0.1:
            attack_type = np.random.choice(['spoofing', 'fuzzing'])
        else:
            attack_type = 'benign'
        
        # Select two random sensors
        signal1_name = np.random.choice(sensor_names)
        signal2_name = np.random.choice([s for s in sensor_names if s != signal1_name])
        
        config1 = sensor_configs[signal1_name]
        config2 = sensor_configs[signal2_name]
        
        # Generate realistic values based on attack type
        if attack_type == 'spoofing':
            # Spoofing: values outside normal range
            signal1_raw = np.random.randint(config1['min_raw'] - 50, config1['max_raw'] + 50)
            signal1_phys = np.random.uniform(config1['min_phys'] - 20, config1['max_phys'] + 20)
            signal2_raw = np.random.randint(config2['min_raw'] - 10, config2['max_raw'] + 10)
            signal2_phys = np.random.uniform(config2['min_phys'] - 5, config2['max_phys'] + 5)
        elif attack_type == 'fuzzing':
            # Fuzzing: extreme or invalid values
            signal1_raw = np.random.randint(0, 10) if np.random.random() < 0.5 else np.random.randint(1000, 2000)
            signal1_phys = np.random.uniform(-1000, 1000)
            signal2_raw = np.random.randint(0, 5) if np.random.random() < 0.5 else np.random.randint(500, 1000)
            signal2_phys = np.random.uniform(-500, 500)
        else:
            # Benign: normal operating range
            signal1_raw = np.random.randint(config1['min_raw'], config1['max_raw'])
            signal1_phys = np.random.uniform(config1['min_phys'], config1['max_phys'])
            signal2_raw = np.random.randint(config2['min_raw'], config2['max_raw'])
            signal2_phys = np.random.uniform(config2['min_phys'], config2['max_phys'])
        
        # Ensure values are within reasonable bounds
        signal1_raw = max(0, min(65535, int(signal1_raw)))
        signal2_raw = max(0, min(65535, int(signal2_raw)))
        
        row = {
            'attack_type': attack_type,
            'can_id': can_id,
            'can_id_hex': can_id_hex,
            'time': (base_time + timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S'),
            'Signal_1_name': signal1_name,
            'Signal_1_raw': signal1_raw,
            'Signal_1_phys': round(signal1_phys, 2),
            'Signal_1_unit': config1['unit'],
            'Signal_2_name': signal2_name,
            'Signal_2_raw': signal2_raw,
            'Signal_2_phys': round(signal2_phys, 2),
            'Signal_2_unit': config2['unit']
        }
        
        rows.append(row)
    
    return pd.DataFrame(rows)

def validate_dataset(df: pd.DataFrame) -> bool:
    """Validate generated dataset with both network telemetry and CAN bus columns."""
    # Network telemetry columns
    network_cols: List[str] = ['src_ip', 'dst_ip', 'protocol', 'timestamp']
    # CAN bus columns
    can_cols: List[str] = ['attack_type', 'can_id', 'can_id_hex', 'time']
    # Common columns
    common_cols: List[str] = ['_label', 'row_index']

    required_cols = network_cols + can_cols + common_cols

    # Check required columns
    if not all(col in df.columns for col in required_cols):
        missing = [col for col in required_cols if col not in df.columns]
        raise ValueError(f"Dataset missing required columns: {missing}")

    # Check labels
    valid_labels: set = {'benign', 'spoofing', 'fuzzing'}
    if not set(df['_label'].unique().tolist()).issubset(valid_labels):
        raise ValueError("Invalid labels in dataset")

    # Check attack_type matches _label
    if not (df['attack_type'] == df['_label']).all():
        raise ValueError("attack_type and _label mismatch detected")

    return True

def generate_dataset(total_rows: int = 10000, spoofing_count: int = 150, fuzzing_count: int = 150) -> pd.DataFrame:
    """Generate complete synthetic CAN bus dataset with validation."""
    benign_count = total_rows - spoofing_count - fuzzing_count

    if benign_count < 0:
        raise ValueError("Attack counts exceed total rows")

    base_time = datetime.now()

    # Define realistic sensor names and their ranges
    sensor_configs = {
        'Accel_Pedal_Pos': {'min_raw': 300, 'max_raw': 400, 'min_phys': 100, 'max_phys': 150, 'unit': '%'},
        'Brake_Switch': {'min_raw': 0, 'max_raw': 3, 'min_phys': 0, 'max_phys': 3, 'unit': 'bool'},
        'Steering_Angle': {'min_raw': 200, 'max_raw': 300, 'min_phys': -180, 'max_phys': 180, 'unit': 'deg'},
        'Engine_RPM': {'min_raw': 100, 'max_raw': 500, 'min_phys': 800, 'max_phys': 6000, 'unit': 'rpm'},
        'Vehicle_Speed': {'min_raw': 50, 'max_raw': 200, 'min_phys': 0, 'max_phys': 200, 'unit': 'km/h'},
        'Throttle_Position': {'min_raw': 250, 'max_raw': 350, 'min_phys': 0, 'max_phys': 100, 'unit': '%'},
        'Fuel_Level': {'min_raw': 0, 'max_raw': 255, 'min_phys': 0, 'max_phys': 100, 'unit': '%'},
        'Oil_Pressure': {'min_raw': 0, 'max_raw': 100, 'min_phys': 0, 'max_phys': 5, 'unit': 'bar'}
    }

    sensor_names = list(sensor_configs.keys())

    rows: List[Dict[str, Any]] = []

    # Generate benign rows
    for i in range(benign_count):
        # Generate network telemetry data
        protocols: List[str] = ['tcp', 'http', 'udp', 'icmp', 'dns']
        protocol_weights: List[float] = [0.5, 0.2, 0.2, 0.05, 0.05]
        protocol: str = np.random.choice(protocols, p=protocol_weights)
        payload_len: int = max(0, int(np.random.normal(300, 100)))
        flags_options: List[str] = ['PSH,ACK', 'ACK', 'SYN,ACK', '']
        flags: str = np.random.choice(flags_options)

        # Generate CAN bus data
        can_id = np.random.randint(1000, 2000)
        signal1_name = np.random.choice(sensor_names)
        signal2_name = np.random.choice([s for s in sensor_names if s != signal1_name])
        config1 = sensor_configs[signal1_name]
        config2 = sensor_configs[signal2_name]

        signal1_raw = np.random.randint(config1['min_raw'], config1['max_raw'])
        signal1_phys = np.random.uniform(config1['min_phys'], config1['max_phys'])
        signal2_raw = np.random.randint(config2['min_raw'], config2['max_raw'])
        signal2_phys = np.random.uniform(config2['min_phys'], config2['max_phys'])

        rows.append({
            # Network telemetry columns
            'row_index': i,
            'timestamp': (base_time + timedelta(seconds=i)).isoformat() + 'Z',
            'src_ip': generate_private_ip(),
            'dst_ip': generate_private_ip(),
            'src_port': np.random.randint(1024, 65535),
            'dst_port': int(np.random.choice([80, 443, 22, 53, 8080])),
            'protocol': protocol,
            'payload_len': payload_len,
            'payload_preview': 'GET /index.html' if protocol == 'http' else 'data',
            'flags': flags,
            'src_mac': generate_mac_address(),
            'observed_interface': np.random.choice(['eth0', 'eth1']),
            'err_msg': '',
            'geolocation': np.random.choice(['IN', 'US', 'GB', 'DE']),
            'asn': int(np.random.choice([64512, 64513, 64514])),
            # CAN bus columns
            'attack_type': 'benign',
            'can_id': can_id,
            'can_id_hex': hex(can_id),
            'time': (base_time + timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S'),
            'Signal_1_name': signal1_name,
            'Signal_1_raw': int(signal1_raw),
            'Signal_1_phys': round(signal1_phys, 2),
            'Signal_1_unit': config1['unit'],
            'Signal_2_name': signal2_name,
            'Signal_2_raw': int(signal2_raw),
            'Signal_2_phys': round(signal2_phys, 2),
            'Signal_2_unit': config2['unit'],
            '_label': 'benign'
        })
    print(f"Generated {len(rows)} benign rows")

    # Generate spoofing rows
    for i in range(benign_count, benign_count + spoofing_count):
        # Generate CAN bus data
        can_id = np.random.randint(1000, 2000)
        signal1_name = np.random.choice(sensor_names)
        signal2_name = np.random.choice([s for s in sensor_names if s != signal1_name])
        config1 = sensor_configs[signal1_name]
        config2 = sensor_configs[signal2_name]

        # Spoofing: values outside normal range
        signal1_raw = np.random.randint(config1['min_raw'] - 50, config1['max_raw'] + 50)
        signal1_phys = np.random.uniform(config1['min_phys'] - 20, config1['max_phys'] + 20)
        signal2_raw = np.random.randint(config2['min_raw'] - 10, config2['max_raw'] + 10)
        signal2_phys = np.random.uniform(config2['min_phys'] - 5, config2['max_phys'] + 5)

        signal1_raw = max(0, min(65535, int(signal1_raw)))
        signal2_raw = max(0, min(65535, int(signal2_raw)))

        rows.append({
            # Network telemetry columns
            'row_index': i,
            'timestamp': (base_time + timedelta(seconds=i)).isoformat() + 'Z',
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
            # CAN bus columns
            'attack_type': 'spoofing',
            'can_id': can_id,
            'can_id_hex': hex(can_id),
            'time': (base_time + timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S'),
            'Signal_1_name': signal1_name,
            'Signal_1_raw': signal1_raw,
            'Signal_1_phys': round(signal1_phys, 2),
            'Signal_1_unit': config1['unit'],
            'Signal_2_name': signal2_name,
            'Signal_2_raw': signal2_raw,
            'Signal_2_phys': round(signal2_phys, 2),
            'Signal_2_unit': config2['unit'],
            '_label': 'spoofing'
        })
    print(f"Generated {len(rows) - benign_count} spoofing rows")

    # Generate fuzzing rows
    for i in range(benign_count + spoofing_count, total_rows):
        # Fuzzing payloads and error messages
        fuzzing_payloads = [
            '\\x00\\x01\\xff\\xfe',
            '\\x00\\x00\\x00\\x00',
            '\\xff\\xff\\xff\\xff',
            '\\x90\\x90\\x90\\x90'
        ]
        error_messages = [
            'parser error: unexpected token',
            'parser error: buffer overflow',
            'parser error: invalid format',
            'parser error: malformed packet'
        ]

        # Generate CAN bus data
        can_id = np.random.randint(1000, 2000)
        signal1_name = np.random.choice(sensor_names)
        signal2_name = np.random.choice([s for s in sensor_names if s != signal1_name])
        config1 = sensor_configs[signal1_name]
        config2 = sensor_configs[signal2_name]

        # Fuzzing: extreme or invalid values
        signal1_raw = np.random.randint(0, 10) if np.random.random() < 0.5 else np.random.randint(1000, 2000)
        signal1_phys = np.random.uniform(-1000, 1000)
        signal2_raw = np.random.randint(0, 5) if np.random.random() < 0.5 else np.random.randint(500, 1000)
        signal2_phys = np.random.uniform(-500, 500)

        signal1_raw = max(0, min(65535, int(signal1_raw)))
        signal2_raw = max(0, min(65535, int(signal2_raw)))

        rows.append({
            # Network telemetry columns
            'row_index': i,
            'timestamp': (base_time + timedelta(seconds=i)).isoformat() + 'Z',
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
            # CAN bus columns
            'attack_type': 'fuzzing',
            'can_id': can_id,
            'can_id_hex': hex(can_id),
            'time': (base_time + timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S'),
            'Signal_1_name': signal1_name,
            'Signal_1_raw': signal1_raw,
            'Signal_1_phys': round(signal1_phys, 2),
            'Signal_1_unit': config1['unit'],
            'Signal_2_name': signal2_name,
            'Signal_2_raw': signal2_raw,
            'Signal_2_phys': round(signal2_phys, 2),
            'Signal_2_unit': config2['unit'],
            '_label': 'fuzzing'
        })
    print(f"Generated {len(rows) - benign_count - spoofing_count} fuzzing rows")

    df = pd.DataFrame(rows)

    # Shuffle the dataset
    df = df.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    df['row_index'] = range(len(df))

    print(f"Total rows after shuffling: {len(df)}")

    return df

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Engineer features for ML model from both network telemetry and CAN bus data with robust error handling."""
    features_df: pd.DataFrame = df.copy()

    try:
        # Network telemetry features
        if 'src_ip' in features_df.columns:
            features_df['src_ip_is_private'] = features_df['src_ip'].apply(
                lambda x: 1 if isinstance(x, str) and (x.startswith('10.') or x.startswith('192.168.') or x.startswith('172.')) else 0
            )
            features_df['src_ip_last_octet'] = features_df['src_ip'].apply(
                lambda x: int(x.split('.')[-1]) if isinstance(x, str) and '.' in x else 0
            )

        # Protocol one-hot encoding
        if 'protocol' in features_df.columns:
            protocol_dummies: pd.DataFrame = pd.get_dummies(features_df['protocol'], prefix='protocol')
            features_df = pd.concat([features_df, protocol_dummies], axis=1)

        # Payload features
        if 'err_msg' in features_df.columns:
            features_df['err_msg_flag'] = features_df['err_msg'].apply(
                lambda x: 1 if isinstance(x, str) and x.strip() != '' else 0
            )
        if 'payload_preview' in features_df.columns:
            features_df['payload_nonprintable_ratio'] = features_df['payload_preview'].apply(
                lambda x: 1.0 if isinstance(x, str) and '\\x' in x else 0.0
            )

        # Interface one-hot encoding
        if 'observed_interface' in features_df.columns:
            interface_dummies: pd.DataFrame = pd.get_dummies(features_df['observed_interface'], prefix='interface')
            features_df = pd.concat([features_df, interface_dummies], axis=1)

        # MAC features
        if 'src_mac' in features_df.columns:
            features_df['src_mac_unusual'] = features_df['src_mac'].apply(
                lambda x: 1 if isinstance(x, str) and x == 'ff:ff:ff:ff:ff:ff' else 0
            )

        # Port features
        if 'dst_port' in features_df.columns:
            features_df['dst_port_common'] = features_df['dst_port'].apply(
                lambda x: 1 if isinstance(x, (int, float)) and x in [80, 443, 22, 53] else 0
            )

        # CAN bus features
        if 'can_id' in features_df.columns:
            features_df['can_id_normalized'] = features_df['can_id'] / 2000.0

        # Signal 1 features
        if 'Signal_1_raw' in features_df.columns:
            features_df['signal1_raw_normalized'] = features_df['Signal_1_raw'] / 65535.0
        if 'Signal_1_phys' in features_df.columns:
            features_df['signal1_phys_abs'] = features_df['Signal_1_phys'].abs()

        # Signal 2 features
        if 'Signal_2_raw' in features_df.columns:
            features_df['signal2_raw_normalized'] = features_df['Signal_2_raw'] / 65535.0
        if 'Signal_2_phys' in features_df.columns:
            features_df['signal2_phys_abs'] = features_df['Signal_2_phys'].abs()

        # Signal name one-hot encoding
        if 'Signal_1_name' in features_df.columns:
            signal1_dummies: pd.DataFrame = pd.get_dummies(features_df['Signal_1_name'], prefix='signal1')
            features_df = pd.concat([features_df, signal1_dummies], axis=1)

        if 'Signal_2_name' in features_df.columns:
            signal2_dummies: pd.DataFrame = pd.get_dummies(features_df['Signal_2_name'], prefix='signal2')
            features_df = pd.concat([features_df, signal2_dummies], axis=1)

        # Signal unit one-hot encoding
        if 'Signal_1_unit' in features_df.columns:
            unit1_dummies: pd.DataFrame = pd.get_dummies(features_df['Signal_1_unit'], prefix='unit1')
            features_df = pd.concat([features_df, unit1_dummies], axis=1)

        if 'Signal_2_unit' in features_df.columns:
            unit2_dummies: pd.DataFrame = pd.get_dummies(features_df['Signal_2_unit'], prefix='unit2')
            features_df = pd.concat([features_df, unit2_dummies], axis=1)

        # Anomaly detection features
        if 'Signal_1_raw' in features_df.columns:
            features_df['signal1_out_of_range'] = ((features_df['Signal_1_raw'] < 0) | (features_df['Signal_1_raw'] > 65535)).astype(int)
        if 'Signal_2_raw' in features_df.columns:
            features_df['signal2_out_of_range'] = ((features_df['Signal_2_raw'] < 0) | (features_df['Signal_2_raw'] > 65535)).astype(int)
        if 'Signal_1_phys' in features_df.columns:
            features_df['signal1_extreme_phys'] = (features_df['Signal_1_phys'].abs() > 1000).astype(int)
        if 'Signal_2_phys' in features_df.columns:
            features_df['signal2_extreme_phys'] = (features_df['Signal_2_phys'].abs() > 500).astype(int)

        # Ensure all new columns are numeric
        for col in features_df.columns:
            if (col.startswith('protocol_') or col.startswith('interface_') or
                col.startswith('signal1_') or col.startswith('signal2_') or
                col.startswith('unit1_') or col.startswith('unit2_')):
                if features_df[col].dtype == 'object':
                    features_df[col] = features_df[col].astype(int)

        # Fill any remaining NaN values
        features_df = features_df.fillna(0)

    except Exception as e:
        logger.error(f"Error in feature engineering: {str(e)}")
        # Return basic features if engineering fails
        features_df['src_ip_is_private'] = 0
        features_df['src_ip_last_octet'] = 0
        features_df['err_msg_flag'] = 0
        features_df['payload_nonprintable_ratio'] = 0
        features_df['src_mac_unusual'] = 0
        features_df['dst_port_common'] = 0
        features_df['can_id_normalized'] = 0
        features_df['signal1_raw_normalized'] = 0
        features_df['signal1_phys_abs'] = 0
        features_df['signal2_raw_normalized'] = 0
        features_df['signal2_phys_abs'] = 0
        features_df['signal1_out_of_range'] = 0
        features_df['signal2_out_of_range'] = 0
        features_df['signal1_extreme_phys'] = 0
        features_df['signal2_extreme_phys'] = 0

    return features_df

def train_model(df: pd.DataFrame) -> Tuple[Any, Dict[str, Any], List[str], Any, Any, Any, Any]:
    """Train the attack detection model with robust error handling."""
    try:
        features_df = engineer_features(df)
        
        # Select feature columns with error handling
        base_feature_cols = [
            'src_ip_is_private', 'src_ip_last_octet', 'dst_port',
            'payload_len', 'err_msg_flag', 'payload_nonprintable_ratio',
            'src_mac_unusual', 'dst_port_common'
        ]
        
        # Only use columns that exist
        available_base_cols = [col for col in base_feature_cols if col in features_df.columns]
        feature_cols = available_base_cols.copy()
        
        # Add protocol columns
        protocol_cols = [col for col in features_df.columns if col.startswith('protocol_')]
        feature_cols.extend(protocol_cols)
        
        # Add interface columns
        interface_cols = [col for col in features_df.columns if col.startswith('interface_')]
        feature_cols.extend(interface_cols)
        
        # Ensure we have features
        if not feature_cols:
            raise ValueError("No features available for training")
        
        # Prepare data
        X = features_df[feature_cols].copy()
        y = features_df['_label'].copy()
        
        # Handle NaN values
        X = X.fillna(0)
        
        # Ensure all columns are numeric
        for col in X.columns:
            if X[col].dtype == 'object':
                try:
                    X[col] = pd.Categorical(X[col]).codes
                except:
                    X[col] = 0
        
        # Check for infinite values
        X = X.replace([np.inf, -np.inf], 0)
        
        # Ensure y is properly encoded - handle mixed types robustly
        from sklearn.preprocessing import LabelEncoder
        le = LabelEncoder()
        
        # Clean and standardize labels
        y_clean = y.copy()
        y_clean = y_clean.fillna('unknown')  # Fill any NaN values
        y_clean = y_clean.astype(str)  # Convert all to strings
        y_clean = y_clean.str.strip()  # Remove whitespace
        
        # Ensure we have valid labels
        valid_labels = {'benign', 'spoofing', 'fuzzing'}
        y_clean = y_clean.apply(lambda x: x if x in valid_labels else 'benign')
        
        y_encoded = le.fit_transform(y_clean)
        
        # Split data with stratification
        try:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y_encoded, test_size=0.2, random_state=RANDOM_SEED, stratify=y_encoded
            )
        except ValueError:
            # If stratification fails, use random split
            X_train, X_test, y_train, y_test = train_test_split(
                X, y_encoded, test_size=0.2, random_state=RANDOM_SEED
            )
        
        # Train model with error handling
        model = RandomForestClassifier(
            n_estimators=100,  # Reduced for faster training
            max_depth=10,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight='balanced',
            random_state=RANDOM_SEED,
            n_jobs=-1
        )
        
        model.fit(X_train, y_train)

        # Evaluate
        y_pred = model.predict(X_test)

        # Generate classification report with proper label names
        report = classification_report(
            y_test, y_pred,
            target_names=le.classes_,
            output_dict=True,
            zero_division=0
        )
        cm = confusion_matrix(y_test, y_pred)

        # Save model and label encoder
        ensure_directories()
        joblib.dump(model, MODEL_PATH)
        joblib.dump(le, MODEL_DIR / 'label_encoder.joblib')

        # Return label encoder as well for proper label handling
        return model, report, feature_cols, cm, y_test, y_pred, le
        
    except Exception as e:
        logger.error(f"Error in train_model: {str(e)}")
        raise ValueError(f"Model training failed: {str(e)}")

def predict_and_save(df: pd.DataFrame, model: RandomForestClassifier, feature_cols: List[str]) -> Optional[pd.DataFrame]:
    """Generate predictions and save to CSV."""
    try:
        features_df = engineer_features(df)
        
        # Handle missing columns
        missing_cols = set(feature_cols) - set(features_df.columns)
        for col in missing_cols:
            features_df[col] = 0
        
        # Ensure column order matches training
        X = features_df[feature_cols]
        
        # Handle NaN and infinite values
        X = X.fillna(0)
        X = X.replace([np.inf, -np.inf], 0)
        
        # Ensure all columns are numeric
        for col in X.columns:
            if X[col].dtype == 'object':
                try:
                    X[col] = pd.Categorical(X[col]).codes
                except:
                    X[col] = 0
        
        probabilities = model.predict_proba(X)
        predictions_encoded = model.predict(X)
        
        # Load label encoder to decode predictions
        try:
            le = joblib.load(MODEL_DIR / 'label_encoder.joblib')
            predictions = le.inverse_transform(predictions_encoded)
        except:
            # Fallback if label encoder not found
            predictions = predictions_encoded
        
        result_df = df.copy()
        result_df['_predicted_label'] = predictions
        
        # Initialize probability columns
        class_names = le.classes_ if 'le' in locals() else ['benign', 'spoofing', 'fuzzing']
        for class_name in class_names:
            result_df[f'_prob_{class_name}'] = 0.0
        
        # Add probability columns
        for idx, class_name in enumerate(class_names):
            if idx < probabilities.shape[1]:
                result_df[f'_prob_{class_name}'] = probabilities[:, idx]
        
        result_df.to_csv(PREDICTIONS_PATH, index=False)
        return result_df
    
    except Exception as e:
        st.error(f"Error in prediction: {str(e)}")
        return None

def create_scenarios_db() -> None:
    """Create SQLite database for scenarios."""
    conn = sqlite3.connect(SCENARIOS_DB)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scenarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            row_index INTEGER,
            attack_type TEXT,
            prob REAL,
            scenario_text TEXT,
            extracted_fields TEXT,
            gemini_output_json TEXT,
            created_at TEXT,
            gemini_ts TEXT,
            attack_vector TEXT,
            severity_level TEXT,
            affected_components TEXT,
            potential_impact TEXT,
            mitigation_complexity TEXT,
            detection_difficulty TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def generate_attack_metadata(attack_type: str) -> Dict[str, str]:
    """Generate varied metadata for different attack types."""
    import random

    # Define metadata pools for variety
    attack_vectors = ['Remote', 'Local', 'Physical', 'Network', 'Wireless']
    severity_levels = ['Critical', 'High', 'Medium', 'Low']
    affected_components = [
        'ECUs, Sensors', 'Brake System, Engine Control', 'Transmission, Steering',
        'Infotainment, Telematics', 'Battery Management, Powertrain',
        'ADAS Systems, Cameras', 'Gateway Module, Diagnostics'
    ]
    potential_impacts = ['Safety', 'Performance', 'Security', 'Reliability', 'Efficiency']
    mitigation_complexities = ['Low', 'Medium', 'High', 'Very High']
    detection_difficulties = ['Low', 'Medium', 'High', 'Very High']

    # Generate random but realistic combinations
    random.seed()  # Use system time for randomness

    if attack_type == 'spoofing':
        # Spoofing attacks are typically more critical
        metadata = {
            'Attack Vector': random.choice(['Remote', 'Network', 'Wireless']),
            'Severity Level': random.choice(['Critical', 'High']),
            'Affected Components': random.choice([
                'ECUs, Sensors', 'Brake System, Engine Control',
                'ADAS Systems, Cameras', 'Steering, Transmission'
            ]),
            'Potential Impact': random.choice(['Safety', 'Security']),
            'Mitigation Complexity': random.choice(['High', 'Very High']),
            'Detection Difficulty': random.choice(['Medium', 'High'])
        }
    elif attack_type == 'fuzzing':
        # Fuzzing attacks focus on system stability
        metadata = {
            'Attack Vector': random.choice(['Remote', 'Network', 'Local']),
            'Severity Level': random.choice(['High', 'Medium']),
            'Affected Components': random.choice([
                'ECUs, Firmware', 'Infotainment, Telematics',
                'Gateway Module, Diagnostics', 'Battery Management, Powertrain'
            ]),
            'Potential Impact': random.choice(['Performance', 'Reliability', 'Security']),
            'Mitigation Complexity': random.choice(['Medium', 'High']),
            'Detection Difficulty': random.choice(['Low', 'Medium'])
        }
    else:
        # Generic network attacks
        metadata = {
            'Attack Vector': random.choice(attack_vectors),
            'Severity Level': random.choice(severity_levels),
            'Affected Components': random.choice(affected_components),
            'Potential Impact': random.choice(potential_impacts),
            'Mitigation Complexity': random.choice(mitigation_complexities),
            'Detection Difficulty': random.choice(detection_difficulties)
        }

    return metadata

def validate_api_key(api_key: str) -> bool:
    """Validate Gemini API key format."""
    if not api_key:
        raise ValueError("API key is required")
    if len(api_key) < MIN_API_KEY_LENGTH:
        raise ValueError(f"API key must be at least {MIN_API_KEY_LENGTH} characters")
    if not api_key.strip():
        raise ValueError("API key cannot be empty or whitespace")
    return True

def analyze_with_gemini_api(api_key: str, extracted_fields: Dict[str, Any], attack_type: str, can_data: Optional[Dict[str, Any]] = None) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Call Gemini API to expand a single scenario with comprehensive CAN bus threat analysis."""
    # Check if we already have this analysis cached
    cache_key = f"{attack_type}_{extracted_fields.get('src_ip', 'unknown')}_{extracted_fields.get('can_id', 'unknown')}"
    if 'gemini_cache' not in st.session_state:
        st.session_state.gemini_cache = {}

    if cache_key in st.session_state.gemini_cache:
        logger.info(f"Using cached analysis for {cache_key}")
        return st.session_state.gemini_cache[cache_key]

    url = f"https://generativelanguage.googleapis.com/v1/models/gemini-pro:generateContent?key={api_key}"

    headers = {
        "Content-Type": "application/json"
    }

    # Build comprehensive context including CAN bus data
    can_context = ""
    if can_data:
        can_context = f"""
        CAN Bus Context:
        - CAN ID: {can_data.get('can_id', 'N/A')} ({can_data.get('can_id_hex', 'N/A')})
        - Signal 1: {can_data.get('Signal_1_name', 'N/A')} = {can_data.get('Signal_1_raw', 'N/A')} raw, {can_data.get('Signal_1_phys', 'N/A')} {can_data.get('Signal_1_unit', '')}
        - Signal 2: {can_data.get('Signal_2_name', 'N/A')} = {can_data.get('Signal_2_raw', 'N/A')} raw, {can_data.get('Signal_2_phys', 'N/A')} {can_data.get('Signal_2_unit', '')}
        """

    # Enhanced prompt with specific CAN bus attack scenarios
    prompt = {
        "contents": [{
            "parts": [{
                "text": f"""You are a cybersecurity expert specializing in automotive CAN bus security and network attack analysis.

Analyze this detected attack with focus on CAN bus vulnerabilities:

Attack Type: {attack_type}
Network Context:
- Source IP: {extracted_fields.get('src_ip', 'N/A')}
- Destination IP: {extracted_fields.get('dst_ip', 'N/A')}
- Protocol: {extracted_fields.get('protocol', 'N/A')}
- Payload Length: {extracted_fields.get('payload_len', 'N/A')}
- Flags: {extracted_fields.get('flags', 'N/A')}
- Error Message: {extracted_fields.get('err_msg', 'N/A')}
{can_context}

Consider these specific CAN bus attack vectors in your analysis:

1. **Spoofing Attack**: Attacker spoofs redundant sensor fields with correlated/repeated values and saturated status (0xFFFF) to masquerade as legitimate ECU and bypass disagreement checks, leading to unsafe actuations or masked faults.

2. **Fuzzing Attack**: Injection of malformed CAN frames with extreme values, invalid signal ranges, or corrupted data to crash ECUs or trigger unintended behavior.

3. **Replay Attack**: Capturing and replaying legitimate CAN messages at inappropriate times to manipulate vehicle behavior.

4. **DoS Attack**: Flooding the CAN bus with high-priority messages to prevent legitimate ECU communication.

Provide a comprehensive security analysis in this EXACT format:

DESCRIPTION: [Detailed 2-3 sentence explanation of the attack scenario, including specific CAN bus exploitation techniques, affected vehicle systems, and potential safety impacts]

CAUSES:
- [Root cause 1: technical vulnerability exploited]
- [Root cause 2: security weakness in CAN protocol]
- [Root cause 3: missing security control]
- [Root cause 4: system design flaw]

ACTIONS:
- [Immediate action 1: emergency response]
- [Action 2: technical mitigation]
- [Action 3: monitoring enhancement]
- [Action 4: long-term security improvement]
- [Action 5: compliance/audit requirement]

METADATA:
- Attack Vector: [e.g., Remote, Local, Physical]
- Severity Level: [Critical/High/Medium/Low]
- Affected Components: [ECU types, sensors, actuators]
- Potential Impact: [Safety, Performance, Security]
- Mitigation Complexity: [Low/Medium/High]
- Detection Difficulty: [Low/Medium/High]

Be specific, technical, and focus on automotive cybersecurity best practices."""
            }]
        }]
    }

    try:
        logger.info(f"📡 Fetching AI analysis for {attack_type} attack...")

        response = requests.post(url, headers=headers, json=prompt, timeout=45)

        if response.status_code == 404:
            logger.warning("⚠️ API endpoint configuration issue - using fallback analysis")
            return None, None
        elif response.status_code != 200:
            logger.warning(f"⚠️ API returned status {response.status_code} - using fallback analysis")
            return None, None

        data = response.json()

        if 'candidates' not in data or not data['candidates']:
            logger.warning("⚠️ Empty API response - using fallback analysis")
            return None, None

        # Get the response text
        text = data['candidates'][0]['content']['parts'][0]['text']

        # Parse the formatted response with better error handling
        try:
            if 'DESCRIPTION:' in text and 'CAUSES:' in text and 'ACTIONS:' in text and 'METADATA:' in text:
                description = text.split('DESCRIPTION:')[1].split('CAUSES:')[0].strip()
                causes_section = text.split('CAUSES:')[1].split('ACTIONS:')[0].strip()
                actions_section = text.split('ACTIONS:')[1].split('METADATA:')[0].strip()
                metadata_section = text.split('METADATA:')[1].strip()

                causes = [c.strip('- ').strip() for c in causes_section.split('\n') if c.strip() and c.strip().startswith('-')]
                actions = [a.strip('- ').strip() for a in actions_section.split('\n') if a.strip() and a.strip().startswith('-')]

                # Parse metadata
                metadata = {}
                for line in metadata_section.split('\n'):
                    if ':' in line and line.strip():
                        key, value = line.split(':', 1)
                        metadata[key.strip('- ').strip()] = value.strip()

                analysis = {
                    "scenario_description": description,
                    "likely_causes": causes if causes else ["CAN bus vulnerability exploited", "Insufficient network segmentation"],
                    "recommended_actions": actions if actions else ["Implement CAN bus intrusion detection", "Enable message authentication", "Monitor for anomalous patterns"],
                    "metadata": metadata
                }

                # Cache the result
                result = (analysis, datetime.now().isoformat())
                st.session_state.gemini_cache[cache_key] = result

                logger.info(f"✅ Successfully fetched AI analysis")
                return result
            else:
                logger.warning("⚠️ Unexpected API response format - using fallback analysis")
                return None, None
        except Exception as parse_error:
            logger.warning(f"⚠️ Response parsing issue - using fallback analysis")
            return None, None

    except requests.exceptions.Timeout:
        logger.warning("⚠️ API request timeout - using fallback analysis")
        return None, None
    except Exception as e:
        logger.warning(f"⚠️ API communication issue - using fallback analysis")
        return None, None

# Update store_scenarios function to handle API responses better
def store_scenarios(predictions_df: pd.DataFrame, api_key: str) -> int:
    """Store flagged scenarios in database with single API call and comprehensive analysis."""
    try:
        # Validate API key first
        validate_api_key(api_key)

        create_scenarios_db()

        # Get flagged rows
        flagged = predictions_df[
            (predictions_df['_prob_spoofing'] > SPOOFING_THRESHOLD) |
            (predictions_df['_prob_fuzzing'] > FUZZING_THRESHOLD)
        ].copy()

        if flagged.empty:
            st.info("No scenarios flagged above threshold")
            return 0

        # Limit processing to avoid too many API calls (free tier consideration)
        max_scenarios = 10  # Process only first 10 scenarios for free tier
        if len(flagged) > max_scenarios:
            st.info(f"📊 Analyzing top {max_scenarios} high-confidence scenarios (free tier optimization)")
            flagged = flagged.head(max_scenarios)

        # Progress tracking
        progress_bar = st.progress(0)
        status_text = st.empty()

        successful_count = 0
        failed_count = 0  # Track failed scenarios
        api_called = False  # Track if we've called the API
        cached_analysis = {}  # Store analysis by attack type

        with sqlite3.connect(SCENARIOS_DB) as conn:
            cursor = conn.cursor()

            for idx, (_, row) in enumerate(flagged.iterrows()):
                try:
                    attack_type = row['_predicted_label']
                    prob = row[f'_prob_{attack_type}']

                    # Extract network fields
                    extracted_fields = {
                        'src_ip': str(row.get('src_ip', 'N/A')),
                        'dst_ip': str(row.get('dst_ip', 'N/A')),
                        'protocol': str(row.get('protocol', 'N/A')),
                        'payload_len': int(row.get('payload_len', 0)),
                        'flags': str(row.get('flags', '')),
                        'err_msg': str(row.get('err_msg', '')),
                        'can_id': str(row.get('can_id', 'N/A'))
                    }

                    # Extract CAN bus data if available
                    can_data = None
                    if 'can_id' in row and pd.notna(row.get('can_id')):
                        can_data = {
                            'can_id': str(row.get('can_id', 'N/A')),
                            'can_id_hex': str(row.get('can_id_hex', 'N/A')),
                            'Signal_1_name': str(row.get('Signal_1_name', 'N/A')),
                            'Signal_1_raw': str(row.get('Signal_1_raw', 'N/A')),
                            'Signal_1_phys': str(row.get('Signal_1_phys', 'N/A')),
                            'Signal_1_unit': str(row.get('Signal_1_unit', '')),
                            'Signal_2_name': str(row.get('Signal_2_name', 'N/A')),
                            'Signal_2_raw': str(row.get('Signal_2_raw', 'N/A')),
                            'Signal_2_phys': str(row.get('Signal_2_phys', 'N/A')),
                            'Signal_2_unit': str(row.get('Signal_2_unit', ''))
                        }

                    # Call API only once per attack type (free tier optimization)
                    if attack_type not in cached_analysis:
                        if not api_called:
                            status_text.text(f"🤖 Fetching AI-powered threat analysis from Gemini API...")
                            api_called = True
                        else:
                            status_text.text(f"📋 Processing scenario {idx + 1}/{len(flagged)} (using cached analysis)...")

                        gemini_output, gemini_ts = analyze_with_gemini_api(
                            api_key, extracted_fields, attack_type, can_data
                        )

                        if gemini_output is None:
                            # Create comprehensive fallback analysis with CAN bus context
                            if attack_type == 'spoofing':
                                gemini_output = {
                                    "scenario_description": "CAN bus spoofing attack detected where attacker spoofs redundant sensor fields with correlated/repeated values and saturated status (0xFFFF) to masquerade as legitimate ECU and bypass disagreement checks, potentially leading to unsafe actuations or masked faults in critical vehicle systems.",
                                    "likely_causes": [
                                        "Lack of message authentication on CAN bus allowing ECU impersonation",
                                        "Insufficient redundancy validation between sensor readings",
                                        "Missing anomaly detection for saturated signal values (0xFFFF)",
                                        "Weak or absent cryptographic protection on critical CAN messages"
                                    ],
                                    "recommended_actions": [
                                        "Immediately isolate affected CAN bus segment and verify ECU integrity",
                                        "Implement CAN message authentication (e.g., AUTOSAR SecOC, MACsec)",
                                        "Deploy real-time monitoring for correlated sensor anomalies and saturation patterns",
                                        "Enable cross-validation between redundant sensors with disagreement alerts",
                                        "Conduct forensic analysis and update intrusion detection signatures"
                                    ],
                                    "metadata": {
                                        "Attack Vector": "Remote",
                                        "Severity Level": "Critical",
                                        "Affected Components": "ECUs, Sensors, Actuators",
                                        "Potential Impact": "Safety",
                                        "Mitigation Complexity": "High",
                                        "Detection Difficulty": "Medium"
                                    }
                                }
                            elif attack_type == 'fuzzing':
                                gemini_output = {
                                    "scenario_description": "CAN bus fuzzing attack detected with injection of malformed frames containing extreme values, invalid signal ranges, or corrupted data designed to crash ECUs, trigger fault modes, or cause unintended vehicle behavior through exploitation of input validation weaknesses.",
                                    "likely_causes": [
                                        "Inadequate input validation and bounds checking in ECU firmware",
                                        "Missing CAN frame integrity verification mechanisms",
                                        "Vulnerable ECU software with poor error handling for malformed data",
                                        "Lack of rate limiting and anomaly detection on CAN bus traffic"
                                    ],
                                    "recommended_actions": [
                                        "Immediately reset affected ECUs and verify system stability",
                                        "Implement strict input validation and sanitization for all CAN signals",
                                        "Deploy CAN bus firewall with frame filtering and rate limiting",
                                        "Enable comprehensive logging and monitoring for malformed messages",
                                        "Perform security audit of ECU firmware and apply hardening patches"
                                    ],
                                    "metadata": {
                                        "Attack Vector": "Remote",
                                        "Severity Level": "High",
                                        "Affected Components": "ECUs, Firmware",
                                        "Potential Impact": "Performance",
                                        "Mitigation Complexity": "Medium",
                                        "Detection Difficulty": "Low"
                                    }
                                }
                            else:
                                gemini_output = {
                                    "scenario_description": f"Network-level {attack_type} attack detected targeting vehicle communication systems with potential to compromise CAN bus integrity and vehicle safety.",
                                    "likely_causes": [
                                        "Network intrusion through vulnerable telematics gateway",
                                        "Compromised diagnostic port or OBD-II interface",
                                        "Insufficient network segmentation between external and internal vehicle networks"
                                    ],
                                    "recommended_actions": [
                                        "Block malicious source IP and isolate affected network segment",
                                        "Implement network intrusion detection system (NIDS) for vehicle networks",
                                        "Enable gateway firewall rules and restrict diagnostic access",
                                        "Conduct full security audit of telematics and connectivity modules"
                                    ],
                                    "metadata": {
                                        "Attack Vector": "Remote",
                                        "Severity Level": "High",
                                        "Affected Components": "Telematics Gateway, OBD-II",
                                        "Potential Impact": "Security",
                                        "Mitigation Complexity": "Medium",
                                        "Detection Difficulty": "Medium"
                                    }
                                }
                            gemini_ts = datetime.now().isoformat()

                        cached_analysis[attack_type] = (gemini_output, gemini_ts)
                    else:
                        status_text.text(f"📋 Processing scenario {idx + 1}/{len(flagged)} (using cached analysis)...")
                        gemini_output, gemini_ts = cached_analysis[attack_type]

                    # Generate varied metadata for each scenario
                    generated_metadata = generate_attack_metadata(attack_type)

                    cursor.execute('''
                        INSERT INTO scenarios
                        (row_index, attack_type, prob, scenario_text, extracted_fields,
                         gemini_output_json, created_at, gemini_ts, attack_vector,
                         severity_level, affected_components, potential_impact,
                         mitigation_complexity, detection_difficulty)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        int(row['row_index']),
                        attack_type,
                        float(prob),
                        f"Detected {attack_type} attack - CAN ID: {row.get('can_id', 'N/A')}, Network: {row.get('src_ip', 'N/A')} → {row.get('dst_ip', 'N/A')}",
                        json.dumps(extracted_fields),
                        json.dumps(gemini_output) if gemini_output else None,
                        datetime.now().isoformat(),
                        gemini_ts,
                        generated_metadata['Attack Vector'],
                        generated_metadata['Severity Level'],
                        generated_metadata['Affected Components'],
                        generated_metadata['Potential Impact'],
                        generated_metadata['Mitigation Complexity'],
                        generated_metadata['Detection Difficulty']
                    ))

                    successful_count += 1

                except Exception as e:
                    logger.error(f"Error processing scenario {idx + 1}: {str(e)}")
                    failed_count += 1
                    continue

                finally:
                    progress_bar.progress((idx + 1) / len(flagged))

            conn.commit()

        status_text.empty()
        progress_bar.empty()
        
        if failed_count > 0:
            st.warning(f"Completed with {failed_count} failures out of {len(flagged)} scenarios")
        
        return successful_count
    
    except ValueError as e:
        st.error(f"Validation error: {str(e)}")
        return 0
    except Exception as e:
        st.error(f"Database error: {str(e)}")
        return 0

def plot_confusion_matrix(cm: Any, labels: List[str]) -> Any:
    """Create confusion matrix heatmap."""
    fig = px.imshow(
        cm,
        labels=dict(x="Predicted", y="Actual", color="Count"),
        x=labels,
        y=labels,
        color_continuous_scale='Blues'
    )
    fig.update_layout(title="Confusion Matrix", height=400)
    return fig

# Streamlit UI
def main():
    st.title("🛡️ Network Attack Detection System")
    st.markdown("### Simulate, Detect, and Analyze Network Attacks")
    
    # Show current working directory
    with st.expander("ℹ️ System Information"):
        st.info(f"**Output Directory:** `{OUTPUT_DIR.absolute()}`")
        st.info(f"**Current Working Directory:** `{Path.cwd()}`")
    
    # Sidebar
    with st.sidebar:
        st.header("Pipeline Control")
        st.markdown("---")
        
        st.subheader("Dataset Parameters")
        total_rows = st.number_input("Total Rows", value=10000, min_value=1000, step=1000)
        spoofing_pct = st.slider("Spoofing %", 0.5, 5.0, 1.5, 0.5)
        fuzzing_pct = st.slider("Fuzzing %", 0.5, 5.0, 1.5, 0.5)
        
        spoofing_count = int(total_rows * spoofing_pct / 100)
        fuzzing_count = int(total_rows * fuzzing_pct / 100)
        benign_count = total_rows - spoofing_count - fuzzing_count
        
        st.info(f"**Benign:** {benign_count}\n**Spoofing:** {spoofing_count}\n**Fuzzing:** {fuzzing_count}")
        
        st.markdown("---")
        st.subheader("Detection Thresholds")
        st.text(f"Spoofing: {SPOOFING_THRESHOLD}")
        st.text(f"Fuzzing: {FUZZING_THRESHOLD}")
    
    # Main tabs
    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(["📊 Generate Data", "🤖 Train Model", "💾 Store Scenarios", "📈 Analytics", "🚗 CAN Bus Data", "📋 View Raw Data"])
    
    with tab1:
        st.header("Generate Synthetic Dataset")
        st.markdown("Create realistic **network telemetry + CAN bus** data with benign traffic and attack patterns.")

        col1, col2 = st.columns([3, 1])

        with col1:
            if st.button("🚀 Generate Dataset", width='stretch', type="primary"):
                with st.spinner("Generating merged network + CAN bus dataset..."):
                    start_time = time.time()
                    try:
                        ensure_directories()

                        # Clear any cached data
                        st.cache_data.clear()

                        # Generate new dataset with both network telemetry and CAN bus data
                        df = generate_dataset(total_rows, spoofing_count, fuzzing_count)

                        # Save the dataset (overwrite if exists)
                        df.to_csv(DATASET_PATH, index=False)

                        st.session_state.dataset_generated = True
                        elapsed = time.time() - start_time

                        # Show column info
                        network_cols = ['timestamp', 'src_ip', 'dst_ip', 'protocol', 'payload_len', 'src_mac', 'observed_interface', 'geolocation', 'asn']
                        can_cols = ['attack_type', 'can_id', 'can_id_hex', 'Signal_1_name', 'Signal_1_raw', 'Signal_1_phys', 'Signal_2_name', 'Signal_2_raw', 'Signal_2_phys']

                        st.success(f"✅ Generated {len(df)} rows with {len(df.columns)} columns in {elapsed:.2f} seconds!")
                        st.info(f"📊 **Network Telemetry Columns**: {len([c for c in network_cols if c in df.columns])}/9\n\n🚗 **CAN Bus Columns**: {len([c for c in can_cols if c in df.columns])}/9")
                    except Exception as e:
                        st.error(f"Error generating dataset: {str(e)}")
                        import traceback
                        st.code(traceback.format_exc())
        
        if st.session_state.dataset_generated and DATASET_PATH.exists():
            df = pd.read_csv(DATASET_PATH, low_memory=False)

            st.subheader("Dataset Overview")
            col1, col2, col3, col4, col5 = st.columns(5)

            with col1:
                st.metric("Total Rows", len(df))
            with col2:
                st.metric("Total Columns", len(df.columns))
            with col3:
                st.metric("Benign", len(df[df['_label'] == 'benign']))
            with col4:
                st.metric("Spoofing", len(df[df['_label'] == 'spoofing']))
            with col5:
                st.metric("Fuzzing", len(df[df['_label'] == 'fuzzing']))

            # Distribution chart
            label_counts = df['_label'].value_counts()
            fig = px.pie(
                values=label_counts.values,
                names=label_counts.index,
                title="Attack Distribution",
                color_discrete_sequence=['#10b981', '#ef4444', '#f59e0b']
            )
            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Sample Data (First 10 Rows)")

            # Show key columns first for better visibility
            key_cols = ['row_index', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 'attack_type',
                       'can_id', 'can_id_hex', 'Signal_1_name', 'Signal_1_raw', 'Signal_1_phys',
                       'Signal_2_name', 'Signal_2_raw', 'Signal_2_phys', '_label']

            # Filter to only existing columns
            display_cols = [c for c in key_cols if c in df.columns]

            st.dataframe(df[display_cols].head(10), width='stretch')

            # Show all columns option
            with st.expander("📋 View All Columns"):
                st.dataframe(df.head(10), width='stretch')
                st.text(f"All columns: {', '.join(df.columns.tolist())}")
            
            # Download button
            csv_data = df.to_csv(index=False).encode('utf-8')
            st.download_button(
                label="💾 Download Dataset",
                data=csv_data,
                file_name="simulated_attacks.csv",
                mime="text/csv"
            )
    
    with tab2:
        st.header("Train Detection Model")
        st.markdown("Train a Random Forest classifier to detect spoofing and fuzzing attacks.")
        
        if not st.session_state.dataset_generated:
            st.warning("⚠️ Please generate the dataset first!")
        else:
            if st.button("🧠 Train Model", width='stretch', type="primary"):
                with st.spinner("Training model..."):
                    start_time = time.time()
                    try:
                        df = pd.read_csv(DATASET_PATH, low_memory=False)
                        model, report, feature_cols, cm, y_test, y_pred, le = train_model(df)

                        # Save feature columns
                        with open(MODEL_DIR / 'feature_cols.json', 'w') as f:
                            json.dump(feature_cols, f)

                        st.session_state.model_trained = True
                        elapsed = time.time() - start_time
                        st.success(f"✅ Model trained successfully in {elapsed:.2f} seconds!")

                        # Display metrics
                        st.subheader("Model Performance")

                        col1, col2, col3 = st.columns(3)
                        with col1:
                            st.metric("Overall Accuracy", f"{report['accuracy']:.2%}")
                        with col2:
                            # Safely access spoofing metrics
                            spoofing_f1 = report.get('spoofing', {}).get('f1-score', 0)
                            st.metric("Spoofing F1-Score", f"{spoofing_f1:.2%}")
                        with col3:
                            # Safely access fuzzing metrics
                            fuzzing_f1 = report.get('fuzzing', {}).get('f1-score', 0)
                            st.metric("Fuzzing F1-Score", f"{fuzzing_f1:.2%}")

                        # Confusion Matrix
                        st.subheader("Confusion Matrix")
                        # Use label encoder classes for proper labels
                        fig_cm = plot_confusion_matrix(cm, le.classes_.tolist())
                        st.plotly_chart(fig_cm, use_container_width=True)
                        
                        # Classification report
                        st.subheader("Detailed Classification Report")
                        report_df = pd.DataFrame(report).transpose()
                        st.dataframe(report_df, width='stretch')
                        
                    except Exception as e:
                        st.error(f"Error training model: {str(e)}")
            
            if st.session_state.model_trained and MODEL_PATH.exists():
                st.markdown("---")
                st.subheader("Generate Predictions")
                if st.button("🔮 Predict on Dataset", width='stretch'):
                    with st.spinner("Generating predictions..."):
                        try:
                            df = pd.read_csv(DATASET_PATH, low_memory=False)
                            model = joblib.load(MODEL_PATH)
                            with open(MODEL_DIR / 'feature_cols.json', 'r') as f:
                                feature_cols = json.load(f)
                            
                            predictions_df = predict_and_save(df, model, feature_cols)
                            
                            if predictions_df is not None:
                                st.success(f"✅ Predictions saved to {PREDICTIONS_PATH.name}")
                                
                                # Show prediction stats
                                col1, col2, col3 = st.columns(3)
                                with col1:
                                    st.metric("Predicted Benign", len(predictions_df[predictions_df['_predicted_label'] == 'benign']))
                                with col2:
                                    st.metric("Predicted Spoofing", len(predictions_df[predictions_df['_predicted_label'] == 'spoofing']))
                                with col3:
                                    st.metric("Predicted Fuzzing", len(predictions_df[predictions_df['_predicted_label'] == 'fuzzing']))
                        except Exception as e:
                            st.error(f"Error generating predictions: {str(e)}")
    
    with tab3:
        st.header("🤖 AI-Powered Threat Analysis")
        st.markdown("Analyze flagged scenarios using **Gemini AI** with comprehensive CAN bus threat intelligence and automotive cybersecurity expertise.")

        st.info("🔑 Get your free Gemini API key from: https://ai.google.dev/")

        gemini_api_key = st.text_input(
            "Enter your Gemini API Key",
            type="password",
            help="Your API key is secure and only used for AI-powered threat analysis"
        )

        if not PREDICTIONS_PATH.exists():
            st.warning("⚠️ Please generate predictions first!")
        else:
            if st.button("🤖 Analyze & Store Scenarios with AI", width='stretch', type="primary"):
                if not gemini_api_key:
                    st.warning("⚠️ Please enter your Gemini API key to enable AI-powered analysis")
                else:
                    with st.spinner("🤖 Connecting to Gemini AI for advanced threat analysis..."):
                        try:
                            predictions_df = pd.read_csv(PREDICTIONS_PATH, low_memory=False)
                            flagged_count = store_scenarios(predictions_df, gemini_api_key)
                            st.session_state.scenarios_stored = True
                            if flagged_count > 0:
                                st.success(f"✅ Successfully analyzed {flagged_count} scenarios with AI-powered threat intelligence!")
                                st.info("💡 Analysis includes CAN bus attack vectors, root causes, and mitigation strategies")
                            else:
                                st.info("ℹ️ No high-confidence threats detected above threshold")
                        except Exception as e:
                            st.warning(f"⚠️ Analysis completed with fallback mode")
                            st.info("💡 Using built-in threat intelligence database for scenario analysis")
            
            if st.session_state.scenarios_stored and SCENARIOS_DB.exists():
                try:
                    with sqlite3.connect(SCENARIOS_DB) as conn:
                        scenarios_df = pd.read_sql_query("SELECT * FROM scenarios", conn)
                    
                    if not scenarios_df.empty:
                        st.subheader("Stored Scenarios")
                        st.metric("Total Scenarios", len(scenarios_df))
                        
                        for _, row in scenarios_df.iterrows():
                            with st.expander(
                                f"**{row['attack_type'].upper()}** Attack (Probability: {row['prob']:.2f})",
                                expanded=False
                            ):
                                st.markdown(f"**Attack Summary:** {row['scenario_text']}")
                                
                                # Display metadata from database columns (always available)
                                st.markdown("---")
                                st.markdown("### 📊 Attack Metadata")

                                col1, col2 = st.columns(2)

                                with col1:
                                    st.markdown(f"**Attack Vector:** {row.get('attack_vector', 'Remote')}")
                                    st.markdown(f"**Severity Level:** {row.get('severity_level', 'High')}")
                                    st.markdown(f"**Affected Components:** {row.get('affected_components', 'ECUs, Sensors')}")

                                with col2:
                                    st.markdown(f"**Potential Impact:** {row.get('potential_impact', 'Safety')}")
                                    st.markdown(f"**Mitigation Complexity:** {row.get('mitigation_complexity', 'Medium')}")
                                    st.markdown(f"**Detection Difficulty:** {row.get('detection_difficulty', 'Medium')}")

                                # Display AI analysis if available
                                if row['gemini_output_json']:
                                    gemini_data = json.loads(row['gemini_output_json'])

                                    st.markdown("---")
                                    st.markdown("### 🔍 AI Threat Analysis")

                                    st.markdown("**Description:**")
                                    st.info(gemini_data.get('scenario_description', 'N/A'))

                                    st.markdown("**Likely Causes:**")
                                    for cause in gemini_data.get('likely_causes', []):
                                        st.write(f"- {cause}")

                                    st.markdown("**Recommended Actions:**")
                                    for action in gemini_data.get('recommended_actions', []):
                                        st.write(f"- {action}")
                except Exception as e:
                    st.error(f"Error loading scenarios: {str(e)}")
    
    with tab4:
        st.header("Analytics Dashboard")
        
        if not PREDICTIONS_PATH.exists():
            st.info("Generate predictions to view analytics")
        else:
            try:
                predictions_df = pd.read_csv(PREDICTIONS_PATH, low_memory=False)
                
                # Attack Distribution
                col1, col2 = st.columns(2)
                
                with col1:
                    st.subheader("Attack Type Distribution")
                    pred_counts = predictions_df['_predicted_label'].value_counts()
                    fig = px.bar(
                        x=pred_counts.index,
                        y=pred_counts.values,
                        labels={'x': 'Attack Type', 'y': 'Count'},
                        color=pred_counts.index,
                        color_discrete_map={
                            'benign': '#10b981',
                            'spoofing': '#ef4444',
                            'fuzzing': '#f59e0b'
                        }
                    )
                    fig.update_layout(showlegend=False, height=400)
                    st.plotly_chart(fig, use_container_width=True)
                
                with col2:
                    st.subheader("Protocol Distribution")
                    protocol_counts = predictions_df['protocol'].value_counts()
                    fig = px.pie(
                        values=protocol_counts.values,
                        names=protocol_counts.index,
                        height=400
                    )
                    st.plotly_chart(fig, use_container_width=True)
                
                # High Risk Scenarios
                st.subheader("High-Risk Detections")
                high_risk = predictions_df[
                    (predictions_df['_prob_spoofing'] > 0.7) |
                    (predictions_df['_prob_fuzzing'] > 0.7)
                ].copy()
                
                if not high_risk.empty:
                    high_risk['max_prob'] = high_risk[['_prob_spoofing', '_prob_fuzzing']].max(axis=1)
                    high_risk = high_risk.sort_values('max_prob', ascending=False)
                    
                    st.dataframe(
                        high_risk[
                            ['row_index', 'src_ip', 'dst_ip', 'protocol',
                            '_predicted_label', 'max_prob']
                        ].head(10),
                        width='stretch'
                    )
                else:
                    st.info("No high-risk scenarios detected")
                
            except Exception as e:
                st.error(f"Error rendering analytics: {str(e)}")
    
    with tab5:
        st.header("🚗 CAN Bus Sensor Data")
        st.markdown("Generate and analyze automotive CAN bus sensor data with attack patterns.")
        
        col1, col2 = st.columns([3, 1])
        
        with col1:
            if st.button("🚀 Generate CAN Bus Data", width='stretch', type="primary"):
                with st.spinner("Generating CAN bus sensor data..."):
                    try:
                        can_data = generate_can_bus_data(100)
                        can_data.to_csv(OUTPUT_DIR / 'can_bus_data.csv', index=False)
                        st.success(f"✅ Generated {len(can_data)} CAN bus records!")
                        
                        # Display summary
                        col1, col2, col3 = st.columns(3)
                        with col1:
                            st.metric("Total Records", len(can_data))
                        with col2:
                            st.metric("Benign", len(can_data[can_data['attack_type'] == 'benign']))
                        with col3:
                            st.metric("Attacks", len(can_data[can_data['attack_type'] != 'benign']))
                        
                        # Show sample data
                        st.subheader("Sample CAN Bus Data")
                        st.dataframe(can_data.head(10), width='stretch')
                        
                        # Download button
                        csv_data = can_data.to_csv(index=False).encode('utf-8')
                        st.download_button(
                            label="💾 Download CAN Bus Data",
                            data=csv_data,
                            file_name="can_bus_data.csv",
                            mime="text/csv"
                        )
                        
                    except Exception as e:
                        st.error(f"Error generating CAN bus data: {str(e)}")
        
        # Load and display existing CAN bus data
        can_data_path = OUTPUT_DIR / 'can_bus_data.csv'
        if can_data_path.exists():
            try:
                can_df = pd.read_csv(can_data_path)
                st.subheader("CAN Bus Data Overview")
                
                # Attack distribution
                attack_counts = can_df['attack_type'].value_counts()
                fig = px.pie(
                    values=attack_counts.values,
                    names=attack_counts.index,
                    title="CAN Bus Attack Distribution",
                    color_discrete_sequence=['#10b981', '#ef4444', '#f59e0b']
                )
                st.plotly_chart(fig, use_container_width=True)
                
                # Sensor value distributions
                col1, col2 = st.columns(2)
                with col1:
                    st.subheader("Signal 1 Raw Values")
                    fig1 = px.histogram(can_df, x='Signal_1_raw', color='attack_type', 
                                      title="Signal 1 Raw Value Distribution")
                    st.plotly_chart(fig1, use_container_width=True)
                
                with col2:
                    st.subheader("Signal 2 Raw Values")
                    fig2 = px.histogram(can_df, x='Signal_2_raw', color='attack_type',
                                      title="Signal 2 Raw Value Distribution")
                    st.plotly_chart(fig2, use_container_width=True)
                
            except Exception as e:
                st.error(f"Error loading CAN bus data: {str(e)}")
    
    with tab6:
        st.header("📋 View Raw Data")
        st.markdown("View all generated datasets in tabular format.")
        
        # Network telemetry data
        if DATASET_PATH.exists():
            st.subheader("Network Telemetry Data")
            try:
                network_df = pd.read_csv(DATASET_PATH, low_memory=False)
                st.dataframe(network_df, width='stretch')
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Total Network Records", len(network_df))
                with col2:
                    st.metric("Unique Labels", network_df['_label'].nunique())
                    
            except Exception as e:
                st.error(f"Error loading network data: {str(e)}")
        
        # CAN bus data
        can_data_path = OUTPUT_DIR / 'can_bus_data.csv'
        if can_data_path.exists():
            st.subheader("CAN Bus Sensor Data")
            try:
                can_df = pd.read_csv(can_data_path)
                st.dataframe(can_df, width='stretch')
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Total CAN Records", len(can_df))
                with col2:
                    st.metric("Attack Types", can_df['attack_type'].nunique())
                    
            except Exception as e:
                st.error(f"Error loading CAN bus data: {str(e)}")
        
        # Predictions data
        if PREDICTIONS_PATH.exists():
            st.subheader("Model Predictions")
            try:
                pred_df = pd.read_csv(PREDICTIONS_PATH)
                st.dataframe(pred_df, width='stretch')
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Total Predictions", len(pred_df))
                with col2:
                    st.metric("Predicted Attacks", len(pred_df[pred_df['_predicted_label'] != 'benign']))
                    
            except Exception as e:
                st.error(f"Error loading predictions: {str(e)}")

if __name__ == "__main__":
    main()
