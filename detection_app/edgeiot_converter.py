# detection_app/edgeiot_converter.py
import pandas as pd
import numpy as np
import os
import json
from django.conf import settings
from datetime import datetime

class EdgeIoTConverter:
    """Convertisseur pour Edge-IIoTset vers différents formats"""
    
    ATTACK_MAPPING = {
        'Normal': 'Normal',
        'DDoS_UDP': 'DoS', 'DDoS_TCP': 'DoS', 'DDoS_HTTP': 'DoS', 'DDoS_ICMP': 'DoS',
        'Backdoor': 'Backdoor', 'Ransomware': 'Generic', 'SQL_injection': 'Exploits',
        'XSS': 'Exploits', 'Password': 'Generic', 'Port_Scanning': 'Reconnaissance',
        'Vulnerability_scanner': 'Reconnaissance', 'Uploading': 'Generic',
        'Fingerprinting': 'Reconnaissance', 'MITM': 'Generic'
    }
    
    @classmethod
    def convert_to_unswnb_format(cls, df_edgeiot):
        """Convertit un DataFrame Edge-IIoTset au format UNSW-NB15"""
        result_data = []
        
        for idx, row in df_edgeiot.iterrows():
            unswnb_row = {
                'srcip': cls._safe_str(row.get('src_ip', '0.0.0.0')),
                'sport': cls._safe_int(row.get('src_port', 0)),
                'dstip': cls._safe_str(row.get('dst_ip', '0.0.0.0')),
                'dsport': cls._safe_int(row.get('dst_port', 0)),
                'proto': cls._safe_str(row.get('protocol', 'tcp')),
                'state': 'CON',
                'dur': cls._safe_float(row.get('duration', 0)),
                'sbytes': cls._safe_int(row.get('bytes', 0)),
                'dbytes': cls._safe_int(row.get('bytes', 0)),
                'sttl': 64, 'dttl': 128, 'sloss': 0, 'dloss': 0,
                'service': cls._determine_service(row),
                'sload': 0, 'dload': 0, 'spkts': 1, 'dpkts': 1,
                'swin': 0, 'dwin': 0, 'stcpb': 0, 'dtcpb': 0,
                'smeansz': 0, 'dmeansz': 0, 'trans_depth': 1, 'res_bdy_len': 0,
                'sjit': 0, 'djit': 0, 'stime': 0, 'ltime': 0,
                'sintpkt': 0, 'dintpkt': 0, 'tcprtt': 0, 'synack': 0, 'ackdat': 0,
                'is_sm_ips_ports': 0, 'ct_state_ttl': 1, 'ct_flw_http_mthd': 0,
                'is_ftp_login': 0, 'ct_ftp_cmd': 0, 'ct_srv_src': 1, 'ct_srv_dst': 1,
                'ct_dst_ltm': 1, 'ct_src_ltm': 1, 'ct_src_dport_ltm': 1,
                'ct_dst_sport_ltm': 1, 'ct_dst_src_ltm': 1,
            }
            
            original_attack = cls._safe_str(row.get('Attack_type', 'Normal'))
            unswnb_row['attack_cat'] = cls.ATTACK_MAPPING.get(original_attack, 'Generic')
            unswnb_row['label'] = 0 if unswnb_row['attack_cat'] == 'Normal' else 1
            
            result_data.append(unswnb_row)
        
        return pd.DataFrame(result_data)
    
    @classmethod
    def convert_to_log_format(cls, df_edgeiot, output_format='zeek'):
        """Convertit Edge-IIoTset en format log (Zeek-like)"""
        log_dir = os.path.join(settings.MEDIA_ROOT, 'logs')
        os.makedirs(log_dir, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if output_format == 'json':
            log_file = os.path.join(log_dir, f'edgeiot_log_{timestamp}.json')
            logs = [cls._create_zeek_log_entry(row) for idx, row in df_edgeiot.iterrows()]
            with open(log_file, 'w', encoding='utf-8') as f:
                json.dump(logs, f, indent=2, ensure_ascii=False)
        else:
            log_file = os.path.join(log_dir, f'edgeiot_zeek_{timestamp}.log')
            with open(log_file, 'w', encoding='utf-8') as f:
                f.write("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tattack_type\n")
                for idx, row in df_edgeiot.iterrows():
                    entry = cls._create_zeek_log_entry(row)
                    line = "\t".join([str(entry.get(k, '-')) for k in ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'local_orig', 'local_resp', 'missed_bytes', 'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes', 'tunnel_parents', 'attack_type']])
                    f.write(line + "\n")
        
        print(f"✅ Fichier log créé: {log_file}")
        return log_file
    
    @classmethod
    def save_to_csv(cls, df, prefix='converted'):
        """Sauvegarde le DataFrame en CSV"""
        output_dir = os.path.join(settings.MEDIA_ROOT, 'converted')
        os.makedirs(output_dir, exist_ok=True)
        file_path = os.path.join(output_dir, f'{prefix}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv')
        df.to_csv(file_path, index=False)
        return file_path
    
    @classmethod
    def _determine_service(cls, row):
        proto = cls._safe_str(row.get('protocol', ''))
        if proto in ['http', 'https']: return 'http'
        if proto in ['dns']: return 'dns'
        if proto in ['mqtt']: return 'mqtt'
        if proto in ['modbus']: return 'modbus'
        return 'unknown'
    
    @classmethod
    def _create_zeek_log_entry(cls, row):
        return {
            'ts': cls._safe_float(row.get('timestamp', 0)),
            'uid': f"C{abs(hash(str(row.get('src_ip', ''))))}",
            'id.orig_h': cls._safe_str(row.get('src_ip', '0.0.0.0')),
            'id.orig_p': cls._safe_int(row.get('src_port', 0)),
            'id.resp_h': cls._safe_str(row.get('dst_ip', '0.0.0.0')),
            'id.resp_p': cls._safe_int(row.get('dst_port', 0)),
            'proto': cls._safe_str(row.get('protocol', 'tcp')),
            'service': cls._determine_service(row),
            'duration': cls._safe_float(row.get('duration', 0)),
            'orig_bytes': cls._safe_int(row.get('bytes', 0)),
            'resp_bytes': cls._safe_int(row.get('bytes', 0)),
            'conn_state': 'S1', 'local_orig': False, 'local_resp': False,
            'missed_bytes': 0, 'history': 'ShADadFf',
            'orig_pkts': 1, 'orig_ip_bytes': 0, 'resp_pkts': 1, 'resp_ip_bytes': 0,
            'tunnel_parents': '-',
            'attack_type': cls._safe_str(row.get('Attack_type', 'Normal'))
        }
    
    @staticmethod
    def _safe_int(value): return int(value) if pd.notna(value) else 0
    @staticmethod
    def _safe_float(value): return float(value) if pd.notna(value) else 0.0
    @staticmethod
    def _safe_str(value): return str(value) if pd.notna(value) else 'unknown'