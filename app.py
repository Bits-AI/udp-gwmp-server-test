import socket
import json
import base64
import time
import threading
import binascii
from Crypto.Cipher import AES
from Crypto.Hash import CMAC

# --- 1. CONFIGURATION ---
TARGET_DEV_EUI = "FFFFFF2511210011" 
APP_KEY = "00000000000000000000000000000000" # Must match your device firmware

UDP_IP = "0.0.0.0"
UDP_PORT = 1700

# Semtech UDP Identifiers
PUSH_DATA = 0x00
PUSH_ACK  = 0x01
PULL_DATA = 0x02
PULL_RESP = 0x03
PULL_ACK  = 0x04

# --- 2. CRYPTOGRAPHY ---

def calculate_join_accept(app_key_hex):
    """Generates encrypted Join-Accept. Uses AES-CMAC for MIC and AES-ECB for encryption."""
    key = binascii.unhexlify(app_key_hex)
    
    # Static parameters for manual test
    app_nonce = binascii.unhexlify("00000A")[::-1] # Increment this if join fails
    net_id = binascii.unhexlify("000001")[::-1]    
    dev_addr = binascii.unhexlify("01020304")[::-1] 
    
    mhdr = b'\x20'
    dl_settings = b'\x00'
    rx_delay = b'\x01'
    
    msg = mhdr + app_nonce + net_id + dev_addr + dl_settings + rx_delay
    
    # Calculate MIC
    cobj = CMAC.new(key, ciphermod=AES)
    cobj.update(msg)
    mic = cobj.digest()[:4]
    
    full_payload = msg + mic
    
    # Pad to 32 bytes for AES alignment
    padded = full_payload + (b'\x00' * (32 - len(full_payload)))
    cipher = AES.new(key, AES.MODE_ECB)
    
    # Join-Accept uses AES decrypt to encrypt (LoRaWAN 1.0.x spec)
    return cipher.decrypt(padded)[:17]

# --- 3. NETWORK LOGIC ---

def send_heartbeat(sock, addr, g_id):
    """Required to keep the Gateway's NAT/Firewall open for downlinks."""
    print(f"DEBUG: Starting Heartbeat for Gateway {g_id.hex().upper()}")
    while True:
        # [Protocol 0x02, Token 2-bytes, PULL_DATA 0x02, Gateway ID 8-bytes]
        packet = bytearray([0x02, 0x12, 0x34, PULL_DATA]) + g_id
        sock.sendto(packet, addr)
        time.sleep(10)

def start_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((UDP_IP, UDP_PORT))
    sock.settimeout(1.0)
    
    gateway_id = None
    hb_started = False

    print(f"🚀 Manual Join Server Listening on {UDP_PORT}...")

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) < 12: continue

            version = data[0]
            token = data[1:3]  # The specific token for this transaction
            id_byte = data[3]

            if gateway_id is None:
                gateway_id = data[4:12]
                print(f"✅ Gateway Detected: {gateway_id.hex().upper()}")

            if not hb_started and gateway_id:
                threading.Thread(target=send_heartbeat, args=(sock, addr, gateway_id), daemon=True).start()
                hb_started = True

            # Process Uplinks
            if id_byte == PUSH_DATA:
                # Acknowledge Gateway
                sock.sendto(bytearray([version, token[0], token[1], PUSH_ACK]), addr)

                try:
                    raw_json = json.loads(data[12:].decode('utf-8'))
                    if 'rxpk' in raw_json:
                        for rx in raw_json['rxpk']:
                            raw_lora = base64.b64decode(rx['data'])
                            
                            # Join Request check
                            if raw_lora[0] == 0x00:
                                dev_eui = raw_lora[9:17][::-1].hex().upper()
                                print(f"📥 Join-Request: {dev_eui} ({rx['datr']} @ {rx['freq']}MHz)")

                                if dev_eui == TARGET_DEV_EUI:
                                    print("🎯 Match! Formatting Downlink...")
                                    
                                    accept_blob = calculate_join_accept(APP_KEY)
                                    b64_data = base64.b64encode(accept_blob).decode('utf-8')

                                    # RX1 Window: 5 seconds. Subtracting 50ms for network latency
                                    tx_tmst = rx['tmst'] + 4950000
                                    
                                    txpk = {
                                        "txpk": {
                                            "imme": False,
                                            "tmst": tx_tmst,
                                            "freq": rx['freq'],
                                            "rfch": 0,
                                            "powe": 14,
                                            "modu": "LORA",
                                            "datr": rx['datr'],
                                            "codr": "4/5",
                                            "ipol": True,  # MUST be true for device to hear it
                                            "size": 17,
                                            "data": b64_data
                                        }
                                    }

                                    # Respond with PULL_RESP (0x03) using the original token
                                    resp_header = bytearray([version, token[0], token[1], PULL_RESP])
                                    sock.sendto(resp_header + json.dumps(txpk).encode(), addr)
                                    print(f"📤 PULL_RESP sent to gateway (Target Tmst: {tx_tmst})")

                except Exception as e:
                    print(f"JSON Error: {e}")

            elif id_byte == PULL_ACK:
                # This confirms the gateway is actually talking back to us
                pass 

        except socket.timeout: continue
        except KeyboardInterrupt: break

    sock.close()

if __name__ == "__main__":
    start_server()