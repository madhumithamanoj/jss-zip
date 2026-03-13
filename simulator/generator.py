import random
import time

# New Device Mappings
DEVICE_MAP = {
    "Nest_Thermostat_Hub": {"name": "Nest Thermostat Hub", "type": "Smart thermostat"},
    "Ring_Security_Camera": {"name": "Ring Security Camera", "type": "Surveillance camera"},
    "Philips_Hue_Bridge": {"name": "Philips Hue Bridge", "type": "Smart lighting controller"},
    "Amazon_Echo_Node": {"name": "Amazon Echo Node", "type": "Smart assistant hub"},
    "TP_Link_Smart_Plug": {"name": "TP-Link Smart Plug", "type": "Smart power switch"},
}

DEVICES = list(DEVICE_MAP.keys())

class TelemetrySimulator:
    def __init__(self):
        self.attack_mode = False
        # Set of devices currently under attack
        self.targeted_devices = set()

    def enable_attack_mode(self, enable: bool):
        self.attack_mode = enable
        if enable:
            # Targeted: Thermostat (001) and Lighting (003)
            self.targeted_devices = {"Nest_Thermostat_Hub", "Philips_Hue_Bridge"}
        else:
            self.targeted_devices.clear()

    def stop_attack_on_device(self, device_id: str):
        """Specifically used for the 'Rectify' feature to stop simulated malicious traffic."""
        if device_id in self.targeted_devices:
            self.targeted_devices.remove(device_id)

    def generate_telemetry(self):
        telemetry_data = []
        for device in DEVICES:
            # Baseline normal behavior
            packet_size = random.uniform(50, 200)
            payload_entropy = random.uniform(2.0, 4.0)
            dns_query_rate = random.uniform(0.1, 1.0)
            inter_arrival_time = random.uniform(0.5, 2.0)
            destination_ip_frequency = random.uniform(1, 5)

            # Attack mode adds malicious noise
            is_attack = self.attack_mode and (device in self.targeted_devices)
            
            if is_attack:
                # Exfiltration
                if random.random() > 0.5:
                    packet_size = random.uniform(800, 1500)
                    destination_ip_frequency = random.uniform(10, 50)
                # DNS Tunneling
                else:
                    payload_entropy = random.uniform(6.0, 8.0)
                    dns_query_rate = random.uniform(10.0, 30.0)
                    inter_arrival_time = random.uniform(0.01, 0.1)
                
            data = {
                "device_id": device,
                "name": DEVICE_MAP[device]["name"],
                "type": DEVICE_MAP[device]["type"],
                "timestamp": time.time(),
                "packet_size": packet_size,
                "payload_entropy": payload_entropy,
                "dns_query_rate": dns_query_rate,
                "inter_arrival_time": inter_arrival_time,
                "destination_ip_frequency": destination_ip_frequency,
                "is_attack_simulated": is_attack
            }
            telemetry_data.append(data)
        
        return telemetry_data

simulator = TelemetrySimulator()
