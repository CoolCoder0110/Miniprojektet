import io
import subprocess
import threading
import time
from datetime import datetime, timedelta
from flask import Flask, request, render_template, send_file, redirect, url_for
from ldap3 import Server, Connection, ALL_ATTRIBUTES, SUBTREE

# --- Konfiguration (Brandvägg & WireGuard) ---
WG_INTERFACE_NAME = "wg0"
WG_SERVER_PUBLIC_KEY = "9BHeP22L54fA7yGIfO3XU/Qk/e9/N0d1B+eD8pL1/UA=" # Härledd från din private key
WG_SERVER_ENDPOINT = "95.216.204.34:51820" # <-- !! FYLL I DENNA !! (t.ex. 88.12.33.44:51820)

# Målet som team8 ska nå (servern själv)
TARGET_SERVER_IP = "192.168.199.1"

# --- Konfiguration (LDAP) ---
LDAP_SERVER_IP = "172.20.1.11"
LDAP_PORT = 636 
LDAP_BASE_DN = "dc=sec,dc=chas-lab,dc=dev"
SERVICE_ACCOUNT_DN = "uid=search,cn=sysaccounts,cn=etc," + LDAP_BASE_DN
SERVICE_ACCOUNT_PASSWORD = "chas1725"
LDAP_USER_SEARCH_BASE = "cn=users,cn=accounts," + LDAP_BASE_DN
REQUIRED_GROUP_DN = "cn=team8,cn=groups,cn=accounts," + LDAP_BASE_DN
# --- Slut på konfiguration ---

app = Flask(__name__)

# --- Status-hantering & IP-Pool ---
active_connections = {}
# IP-pool som börjar efter din befintliga peer (.2)
IP_POOL = [f"192.168.199.{i}" for i in range(10, 20)] # Ger oss 10 adresser
ip_pool_lock = threading.Lock()
# --- Slut på status-hantering ---


def check_ldap_and_group(username, password):
    # (Denna funktion är oförändrad)
    server = Server(LDAP_SERVER_IP, port=LDAP_PORT, use_ssl=True, get_info=ALL_ATTRIBUTES)
    try:
        conn_service = Connection(server, user=SERVICE_ACCOUNT_DN, password=SERVICE_ACCOUNT_PASSWORD, auto_bind=True)
        search_filter = f"(uid={username})"
        conn_service.search(
            search_base=LDAP_USER_SEARCH_BASE,
            search_filter=search_filter,
            attributes=['dn']
        )
        if not conn_service.entries:
            return (False, f"Användaren '{username}' hittades inte i LDAP.")
        user_dn = conn_service.entries[0].entry_dn
        conn_service.unbind()
        conn_user = Connection(server, user=user_dn, password=password, auto_bind=True)
        conn_user.unbind()
        conn_service_check = Connection(server, user=SERVICE_ACCOUNT_DN, password=SERVICE_ACCOUNT_PASSWORD, auto_bind=True)
        conn_service_check.search(
            search_base=user_dn,
            search_filter=search_filter,
            attributes=['memberOf'] 
        )
        if not conn_service_check.entries:
             return (False, "Kunde inte hämta användardata efter validering.")
        user_groups = conn_service_check.entries[0].memberOf.values
        conn_service_check.unbind()
        
        if REQUIRED_GROUP_DN in user_groups:
            return (True, "OK")
        else:
            return (False, f"Åtkomst nekad: Användaren tillhör inte gruppen 'team8'.")
    except Exception as e:
        print(f"LDAP Error: {e}")
        return (False, "Fel användarnamn eller lösenord.")
    finally:
        if 'conn_service' in locals() and conn_service.bound: conn_service.unbind()
        if 'conn_user' in locals() and conn_user.bound: conn_user.unbind()
        if 'conn_service_check' in locals() and conn_service_check.bound: conn_service_check.unbind()

# --- FW & WG-FUNKTIONER ---

def generate_wg_keys():
    """Genererar ett WG-nyckelpar med 'wg'"""
    private_key_proc = subprocess.run(['wg', 'genkey'], capture_output=True, text=True, check=True)
    private_key = private_key_proc.stdout.strip()
    
    public_key_proc = subprocess.run(['wg', 'pubkey'], input=private_key, capture_output=True, text=True, check=True)
    public_key = public_key_proc.stdout.strip()
    
    return private_key, public_key

def add_wg_peer(public_key, allowed_ip):
    """Lägger till en ny peer på servern via 'sudo wg'"""
    try:
        cmd = ['sudo', 'wg', 'set', WG_INTERFACE_NAME, 'peer', public_key, 'allowed-ips', f"{allowed_ip}/32"]
        subprocess.run(cmd, check=True)
        print(f"WG: Lade till peer {public_key} med IP {allowed_ip}")
        return True
    except Exception as e:
        print(f"WG: Kunde inte lägga till peer: {e}")
        return False

def remove_wg_peer(public_key):
    """Tar bort en peer från servern"""
    try:
        cmd = ['sudo', 'wg', 'set', WG_INTERFACE_NAME, 'peer', public_key, 'remove']
        subprocess.run(cmd, check=True)
        print(f"WG: Tog bort peer {public_key}")
        return True
    except Exception as e:
        print(f"WG: Kunde inte ta bort peer: {e}")
        return False

def create_firewall_rule(username, client_ip):
    """
    Skapar en UFW-regel som tillåter trafik
    från 'client_ip' (källan) till 'TARGET_SERVER_IP' (destinationen).
    """
    try:
        # ufw allow from <klient-ip> to <server-ip> comment "WG-User <username>"
        cmd = ['sudo', 'ufw', 'allow', 'from', client_ip, 'to', TARGET_SERVER_IP,
               'comment', f"WG-User-{username}"]
        subprocess.run(cmd, check=True)
        print(f"UFW: Skapade regel för {client_ip} -> {TARGET_SERVER_IP}")
        return True
    except Exception as e:
        print(f"UFW: API-fel vid create_firewall_rule: {e}")
        return False

def delete_firewall_rule(client_ip, username):
    """Tar bort UFW-regeln. Vi tar bort den genom att ange exakt samma regel."""
    try:
        # ufw delete allow from <klient-ip> to <server-ip>
        cmd = ['sudo', 'ufw', 'delete', 'allow', 'from', client_ip, 'to', TARGET_SERVER_IP]
        subprocess.run(cmd, check=True)
        print(f"UFW: Tog bort regel för {client_ip} (Användare: {username})")
        return True
    except Exception as e:
        print(f"UFW: API-fel vid delete_firewall_rule: {e}")
        return False

def cleanup_connection(username):
    """Städar bort allt som har med sessionen att göra."""
    print(f"CLEANUP: Startar städning för {username}...")
    
    if username not in active_connections:
        print(f"CLEANUP: {username} hittades inte i aktiva anslutningar.")
        return

    session = active_connections[username]
    
    # 1. Ta bort brandväggsregeln
    if 'ip' in session:
        delete_firewall_rule(session['ip'], username)
    
    # 2. Ta bort WG-peern
    if 'pubkey' in session:
        remove_wg_peer(session['pubkey'])
    
    # 3. Lämna tillbaka IP-adressen till poolen
    with ip_pool_lock:
        IP_POOL.append(session['ip'])
    
    # 4. Ta bort från status-databasen
    del active_connections[username]
    
    print(f"CLEANUP: Städning klar för {username}.")

def generate_client_config(private_key, client_ip):
    """Genererar .conf-strängen som ska skickas till klienten"""
    return f"""
[Interface]
# Genererad för användare, 1 timmes giltighet
PrivateKey = {private_key}
Address = {client_ip}/32
DNS = 1.1.1.1 # Kan bytas mot er interna DNS

[Peer]
PublicKey = {WG_SERVER_PUBLIC_KEY}
Endpoint = {WG_SERVER_ENDPOINT}

# Zero Trust-princip: Tillåt ENDAST trafik till målet.
AllowedIPs = {TARGET_SERVER_IP}/32
"""

# --- UPPDATERAD LOGIN-ROUTE ---

@app.route('/', methods=['GET', 'POST'])
def login_page():
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        if not username or not password:
            error = "Användarnamn och lösenord krävs."
            return render_template('login.html', error=error)
            
        if username in active_connections:
            error = "Du har redan en aktiv session. Vänta tills den går ut."
            return render_template('login.html', error=error)

        is_ok, message = check_ldap_and_group(username, password)
        if not is_ok:
            error = message
            return render_template('login.html', error=error)

        with ip_pool_lock:
            if not IP_POOL:
                error = "Inga lediga IP-adresser. Försök igen senare."
                return render_template('login.html', error=error)
            client_ip = IP_POOL.pop()

        try:
            client_private_key, client_public_key = generate_wg_keys()
            
            # Skapa brandväggsregel (UFW)
            if not create_firewall_rule(username, client_ip):
                raise Exception("Kunde inte skapa brandväggsregel.")
            
            # Lägg till WG-peer
            if not add_wg_peer(client_public_key, client_ip):
                # ROLLBACK: Ta bort brandväggsregeln om WG misslyckas
                delete_firewall_rule(client_ip, username)
                raise Exception("Kunde inte lägga till WireGuard-peer.")
            
            # Allt lyckades! Spara sessionen
            expiry_time = datetime.now() + timedelta(hours=1)
            active_connections[username] = {
                'ip': client_ip,
                'pubkey': client_public_key,
                'expiry': expiry_time.isoformat()
                # rule_uuid behövs inte längre
            }
            
            # Starta nedkopplingstimern (3600 sekunder = 1 timme)
            timer = threading.Timer(3600, cleanup_connection, args=[username])
            timer.daemon = True 
            timer.start()
            
            # Skapa och skicka .conf-filen
            wg_config_str = generate_client_config(client_private_key, client_ip)
            mem_file = io.BytesIO()
            mem_file.write(wg_config_str.encode('utf-8'))
            mem_file.seek(0)

            return send_file(
                mem_file,
                as_attachment=True,
                download_name=f"{username}_wg.conf",
                mimetype='text/plain'
            )
        
        except Exception as e:
            print(f"Transaktionen misslyckades: {e}")
            with ip_pool_lock: # Lämna tillbaka IP:n
                IP_POOL.append(client_ip)
            error = f"Kunde inte provisionera anslutning: {e}"
            return render_template('login.html', error=error)

    return render_template('login.html', error=error)


@app.route('/dashboard')
def dashboard():
    live_peers = {}
    try:
        cmd = ['sudo', 'wg', 'show', WG_INTERFACE_NAME, 'dump']
        dump_proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        lines = dump_proc.stdout.strip().split('\n')
        
        for line in lines[1:]: 
            parts = line.split('\t')
            if len(parts) > 4:
                pubkey = parts[0]
                latest_handshake = int(parts[4])
                handshake_time = datetime.fromtimestamp(latest_handshake).isoformat() if latest_handshake > 0 else "Never"
                live_peers[pubkey] = {'handshake': handshake_time}

    except Exception as e:
        print(f"Kunde inte hämta live WG-data: {e}")

    dashboard_data = {}
    for username, session in active_connections.items():
        pubkey = session['pubkey']
        dashboard_data[username] = {
            'ip': session['ip'],
            'expiry': session['expiry'],
            'status': "Aktiv" if pubkey in live_peers else "Provisionerad (ej ansluten)",
            'latest_handshake': live_peers.get(pubkey, {}).get('handshake', "N/A")
        }
        
    return render_template('dashboard.html', connections=dashboard_data)


if __name__ == '__main__':
    print("Policy Engine startar...")
    app.run(host='0.0.0.0', port=5000, debug=True)
