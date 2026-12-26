# -*- coding: utf-8 -*-
import pandas as pd
import numpy as np
import time
import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP
from django.conf import settings
import os

class NetworkCapture:
    def __init__(self, capture_duration=60, max_packets=16000):
        self.capture_duration = capture_duration
        self.max_packets = max_packets
        self.packets = []
        self.capturing = False
        self.df_network = None
        
    def packet_handler(self, packet):
        """Traite chaque paquet capturé"""
        if len(self.packets) >= self.max_packets:
            return False  # Arrête la capture
        
        packet_data = self.extract_packet_features(packet)
        if packet_data:
            self.packets.append(packet_data)
            
    def extract_packet_features(self, packet):
        """Extrait les features d'un paquet réseau"""
        try:
            # Features de base
            features = {
                'timestamp': time.time(),
                'proto': 'unknown',
                'sbytes': 0,
                'dbytes': 0,
                'spkts': 1,
                'dpkts': 1,
                'dur': 0,
                'dsport': 0,
                'state': 'UNK',
                'service': 'unknown',
                'true_attack_cat': 'Normal'  # Par défaut normal
            }
            
            # IP layer
            if packet.haslayer(IP):
                ip = packet[IP]
                features['sbytes'] = len(ip)
                
                # TCP layer
                if packet.haslayer(TCP):
                    tcp = packet[TCP]
                    features['proto'] = 'tcp'
                    features['dsport'] = tcp.dport
                    features['state'] = self.get_tcp_state(tcp.flags)
                    features['service'] = self.get_service(tcp.dport)
                    features['dur'] = 0.1  # Estimation
                    
                # UDP layer  
                elif packet.haslayer(UDP):
                    udp = packet[UDP]
                    features['proto'] = 'udp'
                    features['dsport'] = udp.dport
                    features['state'] = 'CON'
                    features['service'] = self.get_service(udp.dport)
                    features['dur'] = 0.05
                    
                # ICMP layer
                elif packet.haslayer(ICMP):
                    features['proto'] = 'icmp'
                    features['state'] = 'ECO'
                    features['service'] = 'icmp'
                    features['dur'] = 0.01
                    
                # Détection d'anomalies basique
                features = self.detect_anomalies(features, packet)
                
            return features
            
        except Exception as e:
            print(f"Erreur extraction paquet: {e}")
            return None
    
    def get_tcp_state(self, flags):
        """Détermine l'état TCP"""
        if flags & 0x02:  # SYN
            if flags & 0x10:  # ACK
                return 'SA'
            else:
                return 'S0'
        elif flags & 0x10:  # ACK
            return 'SF'
        elif flags & 0x04:  # RST
            return 'REJ'
        else:
            return 'UNK'
    
    def get_service(self, port):
        """Retourne le service basé sur le port"""
        service_map = {
            80: 'http', 443: 'https', 21: 'ftp', 22: 'ssh',
            25: 'smtp', 53: 'dns', 110: 'pop3', 143: 'imap',
            993: 'imaps', 995: 'pop3s', 3389: 'rdp',
            4444: 'shell', 5555: 'shell', 6666: 'shell'
        }
        return service_map.get(port, 'unknown')
    
    def detect_anomalies(self, features, packet):
        """Détection basique d'anomalies"""
        # Détection DoS (paquets très grands)
        if features['sbytes'] > 1000000:
            features['true_attack_cat'] = 'DoS'
            
        # Détection Scanning (beaucoup de petits paquets)
        elif features['spkts'] > 1000 and features['sbytes'] < 100:
            features['true_attack_cat'] = 'Reconnaissance'
            
        # Détection Backdoor (ports suspects)
        elif features['dsport'] in [4444, 5555, 6666]:
            features['true_attack_cat'] = 'Backdoor'
            
        # Détection Exploits (comportement TCP anormal)
        elif features['state'] == 'REJ' and features['sbytes'] > 50000:
            features['true_attack_cat'] = 'Exploits'
            
        return features
    
    def start_capture(self):
        """Démarre la capture réseau"""
        print(f"🎯 Démarrage capture réseau: {self.capture_duration}s, max {self.max_packets} paquets")
        self.capturing = True
        self.packets = []
        
        try:
            # Capture avec Scapy
            sniff(prn=self.packet_handler, 
                  timeout=self.capture_duration,
                  store=False)
                  
        except Exception as e:
            print(f"Erreur capture: {e}")
            # Fallback: génération de données simulées
            self.generate_simulated_data()
            
        self.capturing = False
        self.process_captured_data()
        
    def generate_simulated_data(self):
        """Génère des données simulées si la capture échoue"""
        print("🔄 Génération de données réseau simulées...")
        from .network_analyzer import create_network_data
        self.df_network = create_network_data(self.max_packets)
        
    def process_captured_data(self):
        """Traite les données capturées"""
        if self.packets:
            # Convertir en DataFrame
            self.df_network = pd.DataFrame(self.packets)
            print(f"✅ Capture terminée: {len(self.packets)} paquets capturés")
        else:
            # Utiliser les données simulées
            self.generate_simulated_data()
            
        # Sauvegarder les données
        self.save_captured_data()
        
    def save_captured_data(self):
        """Sauvegarde les données capturées"""
        if self.df_network is not None:
            output_path = os.path.join(settings.DATA_DIR, 'network', 'captured_data.csv')
            self.df_network.to_csv(output_path, index=False)
            print(f"💾 Données sauvegardées: {output_path}")
            
    def get_captured_data(self):
        """Retourne les données capturées"""
        return self.df_network

def capture_network_traffic(capture_duration=60, max_packets=16000):
    """Fonction pour capturer le trafic réseau"""
    capture = NetworkCapture(capture_duration, max_packets)
    capture.start_capture()
    return capture.get_captured_data()